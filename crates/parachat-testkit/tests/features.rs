//! Feature acceptance tests: encrypted attachments, local PIN rotation and
//! panic wipe, relay recovery backups, and relay-side Admin authorization.

use parachat_client::api::Relay;
use parachat_client::app;
use parachat_client::lock::{self, Gate, GRACE_SECS, ROTATION_SECS};
use parachat_proto::{AccountId, AdminAccount, UploadAttachmentResponse};
use parachat_server::example_config;
use parachat_testkit::{account, client_dir, node, verify_pair, TestRelay, PASSPHRASE};
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_attachment_roundtrip_and_history() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");

    let mut alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let mut bob = node(&relay, dir.path(), "bob").await.expect("bob");
    verify_pair(&mut alice, &mut bob).await.expect("verify");

    let payload: Vec<u8> = (0..4096u32).map(|value| (value % 251) as u8).collect();
    let source = dir.path().join("report.bin");
    std::fs::write(&source, &payload).expect("write source");

    let bob_id = account(&bob);
    let sent = app::send_file(&mut alice, &bob_id, &source, "quarterly report")
        .await
        .expect("send file");
    assert_eq!(sent, 1);

    let received = app::recv(&mut bob).await.expect("recv");
    assert_eq!(received.invalid, 0);
    assert_eq!(received.locked, 0);

    let file = bob
        .state
        .history
        .iter()
        .rev()
        .find_map(|entry| entry.file.clone())
        .expect("file history entry");
    assert_eq!(file.name, "report.bin");
    assert_eq!(file.size, payload.len() as u64);
    assert_eq!(file.mime, "application/octet-stream");
    assert!(bob
        .state
        .history
        .iter()
        .any(|entry| entry.text == "quarterly report"));

    let destination = dir.path().join("restored.bin");
    let saved = app::save_attachment(&bob, &file.attachment, &destination)
        .await
        .expect("save attachment");
    assert_eq!(saved, destination);
    assert_eq!(std::fs::read(&saved).expect("read saved"), payload);

    // The relay never stores plaintext: the opaque blob differs from the file.
    let blob = Relay::new(relay.url.clone())
        .get_attachment(&file.attachment)
        .await
        .expect("fetch ciphertext");
    assert_eq!(blob.len(), payload.len() + 16, "AEAD tag appended");
    assert_ne!(blob, payload);

    // Overwriting an existing file is refused rather than silently replacing it.
    assert!(app::save_attachment(&bob, &file.attachment, &destination)
        .await
        .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_limit_is_enforced_server_side() {
    let mut config = example_config();
    config.limits.standard.max_upload_bytes = 1024;
    config.limits.standard.quota_bytes = 1024 * 1024;
    let relay = TestRelay::start_with(config).await.expect("relay");
    let dir = client_dir().expect("client dir");
    let alice = node(&relay, dir.path(), "alice").await.expect("alice");

    let http = reqwest::Client::new();
    let url = format!("{}/v1/attachment", relay.url);

    let too_big = http
        .post(&url)
        .bearer_auth(&alice.state.auth_token)
        .header("content-type", "application/octet-stream")
        .body(vec![0xAAu8; 4096])
        .send()
        .await
        .expect("big upload");
    assert_eq!(too_big.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);

    let body = vec![0x55u8; 512];
    let accepted = http
        .post(&url)
        .bearer_auth(&alice.state.auth_token)
        .header("content-type", "application/octet-stream")
        .body(body.clone())
        .send()
        .await
        .expect("small upload");
    assert_eq!(accepted.status(), reqwest::StatusCode::OK);
    let uploaded: UploadAttachmentResponse = accepted.json().await.expect("upload json");

    let fetched = http
        .get(format!(
            "{}/v1/attachment/{}",
            relay.url,
            uploaded.attachment.to_hex()
        ))
        .send()
        .await
        .expect("download");
    assert_eq!(fetched.status(), reqwest::StatusCode::OK);
    assert_eq!(
        fetched.bytes().await.expect("bytes").as_ref(),
        body.as_slice()
    );

    // Uploading without an account token is rejected.
    let anonymous = http
        .post(&url)
        .header("content-type", "application/octet-stream")
        .body(vec![0u8; 16])
        .send()
        .await
        .expect("anonymous upload");
    assert_eq!(anonymous.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_restores_a_wiped_profile() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");

    let mut alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let mut bob = node(&relay, dir.path(), "bob").await.expect("bob");
    verify_pair(&mut alice, &mut bob).await.expect("verify");

    let bob_id = account(&bob);
    app::send_text(&mut alice, &bob_id, "remember this after the wipe")
        .await
        .expect("send");
    app::recv(&mut bob).await.expect("recv");

    app::publish_recovery(&mut bob).await.expect("publish");
    let uid = bob.state.account;
    let key = bob.state.recovery_key.to_hex();

    lock::panic_wipe(dir.path(), "bob").expect("panic wipe");
    assert!(!parachat_testkit::state_file(dir.path(), "bob").exists());

    let restored = app::restore_from_recovery(
        dir.path(),
        "bob-restored",
        &uid,
        &key,
        &relay.url,
        PASSPHRASE.as_bytes().to_vec(),
    )
    .await
    .expect("restore");

    assert_eq!(restored.state.account, uid);
    assert_eq!(restored.state.server, relay.url);
    assert_eq!(restored.state.recovery_key.to_hex(), key);
    assert!(!restored.state.contacts.is_empty());
    assert!(restored
        .state
        .history
        .iter()
        .any(|entry| entry.text == "remember this after the wipe"));

    // A wrong recovery key must not decrypt the blob.
    assert!(app::restore_from_recovery(
        dir.path(),
        "bob-wrong",
        &uid,
        &"00".repeat(32),
        &relay.url,
        PASSPHRASE.as_bytes().to_vec(),
    )
    .await
    .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missed_daily_rotation_wipes_local_profile() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");
    let profile = "main";
    let _client = node(&relay, dir.path(), profile).await.expect("profile");

    let now = now();
    lock::initialize(dir.path(), profile, now - ROTATION_SECS - GRACE_SECS - 5)
        .expect("age the lock");

    let err = match parachat_client::state::Client::open(
        profile,
        dir.path(),
        PASSPHRASE.as_bytes().to_vec(),
    ) {
        Ok(_) => panic!("missed rotation must panic-wipe"),
        Err(err) => err,
    };
    assert!(format!("{err}").contains("panic-wiped"), "{err}");
    assert!(!parachat_testkit::state_file(dir.path(), profile).exists());
    assert!(lock::load(dir.path(), profile)
        .expect("load lock")
        .is_none());
}

#[test]
fn admin_profile_is_exempt_from_rotation() {
    let dir = client_dir().expect("client dir");
    let ancient = now() - 4 * ROTATION_SECS;
    lock::initialize(dir.path(), "admin", ancient).expect("init");
    assert_eq!(lock::inspect(dir.path(), "admin", now()).unwrap(), Gate::Ok);
    lock::initialize(dir.path(), "main-user", ancient).expect("init");
    assert!(matches!(
        lock::inspect(dir.path(), "main-user", now()).unwrap(),
        Gate::PanicWipe { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn due_rotation_is_flagged_and_clears_after_rotate() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");
    let _client = node(&relay, dir.path(), "rotate").await.expect("profile");
    lock::initialize(dir.path(), "rotate", now() - ROTATION_SECS - 60).expect("age");

    let mut client =
        parachat_client::state::Client::open("rotate", dir.path(), PASSPHRASE.as_bytes().to_vec())
            .expect("open inside grace");
    assert!(client.pin_rotation_due);

    client
        .rotate_pin(b"a-brand-new-pin".to_vec())
        .expect("rotate");
    assert!(!client.pin_rotation_due);
    drop(client);

    let reopened =
        parachat_client::state::Client::open("rotate", dir.path(), b"a-brand-new-pin".to_vec())
            .expect("reopen with new pin");
    assert!(!reopened.pin_rotation_due);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_tier_changes_require_a_relay_session() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");
    let alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let alice_id = alice.state.account;

    let api = Relay::new(relay.url.clone());
    assert!(!api.admin_status().await.expect("status").initialized);

    let http = reqwest::Client::new();
    let tier_url = format!("{}/v1/admin/tier", relay.url);
    let body = serde_json::json!({ "uid": alice_id.to_hex(), "tier": "premium" });

    // A modified client cannot grant itself Premium without the Admin session.
    let anonymous = http
        .post(&tier_url)
        .json(&body)
        .send()
        .await
        .expect("anonymous tier");
    assert_eq!(anonymous.status(), reqwest::StatusCode::UNAUTHORIZED);

    let session = api
        .admin_setup("relay-admin-password")
        .await
        .expect("admin setup");
    assert!(api.admin_status().await.expect("status").initialized);

    // Setup can only run once.
    let second_setup = http
        .post(format!("{}/v1/admin/setup", relay.url))
        .json(&serde_json::json!({ "password": "another-password" }))
        .send()
        .await
        .expect("second setup");
    assert_eq!(second_setup.status(), reqwest::StatusCode::CONFLICT);

    // Wrong password fails; correct password opens a session.
    let wrong = http
        .post(format!("{}/v1/admin/login", relay.url))
        .json(&serde_json::json!({ "password": "not-the-password" }))
        .send()
        .await
        .expect("wrong login");
    assert_eq!(wrong.status(), reqwest::StatusCode::UNAUTHORIZED);
    let login = api
        .admin_login("relay-admin-password")
        .await
        .expect("admin login");
    assert!(!login.token.is_empty());

    // A bogus bearer token is not accepted.
    let forged = http
        .post(&tier_url)
        .bearer_auth("forged-admin-token")
        .json(&body)
        .send()
        .await
        .expect("forged tier");
    assert_eq!(forged.status(), reqwest::StatusCode::UNAUTHORIZED);

    let accounts = api
        .admin_accounts(&session.token)
        .await
        .expect("admin accounts");
    assert!(accounts
        .accounts
        .iter()
        .any(|AdminAccount { uid, tier, .. }| *uid == alice_id && tier.to_string() == "standard"));

    let changed = api
        .admin_set_tier(&session.token, &alice_id, parachat_proto::Tier::Premium)
        .await
        .expect("set tier");
    assert!(changed.updated);

    let accounts = api
        .admin_accounts(&session.token)
        .await
        .expect("admin accounts");
    assert!(accounts
        .accounts
        .iter()
        .any(|AdminAccount { uid, tier, .. }| *uid == alice_id && tier.to_string() == "premium"));

    // Unknown UIDs are reported as not found, not silently created.
    let unknown: AccountId = AccountId::random();
    let missing = api
        .admin_set_tier(&session.token, &unknown, parachat_proto::Tier::Premium)
        .await;
    assert!(missing.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleting_a_contact_removes_local_history_and_sessions() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");

    let mut alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let mut bob = node(&relay, dir.path(), "bob").await.expect("bob");
    verify_pair(&mut alice, &mut bob).await.expect("verify");
    let bob_id = account(&bob);

    app::send_text(&mut alice, &bob_id, "secret one")
        .await
        .expect("send");
    app::send_text(&mut alice, &bob_id, "secret two")
        .await
        .expect("send");
    assert!(!alice.state.sessions.is_empty(), "Olm sessions exist");

    let removed = app::contact_delete(&mut alice, &bob_id).expect("delete contact");
    assert_eq!(removed, 2);
    assert!(!alice.state.contacts.contains_key(&bob_id));
    assert!(alice
        .state
        .sessions
        .keys()
        .all(|key| !key.starts_with(&format!("{bob_id}:"))));
    assert!(alice.state.history.iter().all(|entry| {
        entry.group.is_some() || (entry.from != bob_id && entry.to != Some(bob_id))
    }));

    // The other side keeps its copy; only this profile forgot the contact.
    assert!(bob.state.contacts.contains_key(&alice.state.account));

    // Sending to a removed contact does not silently use the old verified
    // state: the contact is re-discovered as unverified and sending is refused.
    assert!(app::send_text(&mut alice, &bob_id, "after delete")
        .await
        .is_err());
    assert!(alice
        .state
        .contacts
        .get(&bob_id)
        .map_or(true, |contact| !contact.verified));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaving_a_group_removes_it_locally_but_not_for_the_creator() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");

    let mut alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let mut bob = node(&relay, dir.path(), "bob").await.expect("bob");
    verify_pair(&mut alice, &mut bob).await.expect("verify");
    let bob_id = account(&bob);

    app::group_create(&mut alice, "Team", &[bob_id])
        .await
        .expect("group create");
    app::recv(&mut bob).await.expect("bob receives group key");
    assert!(bob.state.group_by_name("Team").is_some());

    app::group_send(&mut alice, "Team", "hello team")
        .await
        .expect("group send");
    app::recv(&mut bob).await.expect("bob recv");
    assert!(bob
        .state
        .history
        .iter()
        .any(|entry| entry.text == "hello team"));

    let removed = app::group_leave(&mut bob, "Team").expect("leave group");
    assert_eq!(removed, 1);
    assert!(bob.state.group_by_name("Team").is_none());
    assert!(bob.state.history.iter().all(|entry| entry.group.is_none()));

    // The creator is not notified and keeps the group.
    assert!(alice.state.group_by_name("Team").is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_hosted_relay_reports_no_tiers_and_rejects_tier_changes() {
    let mut config = example_config();
    config.limits.tiers_enabled = false;
    config.limits.premium = None;
    let relay = TestRelay::start_with(config).await.expect("relay");
    let api = Relay::new(relay.url.clone());

    let info = api.info().await.expect("relay info");
    assert!(!info.tiers_enabled);

    let session = api
        .admin_setup("self-hosted-admin-password")
        .await
        .expect("admin setup");
    let target: AccountId = AccountId::random();
    let rejected = api
        .admin_set_tier(&session.token, &target, parachat_proto::Tier::Premium)
        .await;
    assert!(rejected.is_err(), "self-hosted relays reject storage tiers");
}

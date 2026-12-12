//! Multi-device account linking: a second profile joins the same account
//! with its own device keys/mailbox/credential, receives fan-out copies,
//! sends with self-sync back to the primary device, inherits verified
//! contacts and group keys, and can be revoked.

use parachat_client::app;
use parachat_client::state::Client;
use parachat_proto::MsgId;
use parachat_server::example_config;
use parachat_testkit::{account, client_dir, node, verify_pair, TestRelay, PASSPHRASE};

fn history_count(client: &Client, text: &str) -> usize {
    client
        .state
        .history
        .iter()
        .filter(|entry| entry.text == text)
        .count()
}

fn history_to(client: &Client, text: &str) -> Option<parachat_proto::AccountId> {
    client
        .state
        .history
        .iter()
        .rev()
        .find(|entry| entry.text == text)
        .and_then(|entry| entry.to)
}

async fn link(
    dir: &std::path::Path,
    source: &Client,
    profile: &str,
    relay_url: &str,
) -> anyhow::Result<Client> {
    let exported = app::export_device_link(source)?;
    app::import_device_link(
        dir,
        profile,
        &exported.code,
        &exported.key,
        relay_url,
        PASSPHRASE.as_bytes().to_vec(),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linked_device_receives_sends_and_syncs() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");

    let mut alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let mut bob = node(&relay, dir.path(), "bob").await.expect("bob");
    let alice_id = account(&alice);
    let bob_id = account(&bob);
    verify_pair(&mut alice, &mut bob).await.expect("verify");

    // Baseline single-device delivery works before linking.
    app::send_text(&mut alice, &bob_id, "before link")
        .await
        .expect("send before link");
    let received = app::recv(&mut bob).await.expect("bob recv");
    assert!(received.messages.iter().any(|l| l.contains("before link")));

    // The old plaintext MSK format and a wrong link key must both fail.
    let exported = app::export_device_link(&alice).expect("export");
    assert!(exported.code.starts_with("PCL1-"));
    let wrong_key = "00".repeat(32);
    assert!(app::import_device_link(
        dir.path(),
        "alice-bad",
        &exported.code,
        &wrong_key,
        &relay.url,
        PASSPHRASE.as_bytes().to_vec(),
    )
    .await
    .is_err());
    assert!(app::import_device_link(
        dir.path(),
        "alice-bad",
        "MSK-deadbeef",
        &exported.key,
        &relay.url,
        PASSPHRASE.as_bytes().to_vec(),
    )
    .await
    .is_err());

    // Link a second device/profile of Alice's account.
    let mut alice_phone = link(dir.path(), &alice, "alice-phone", &relay.url)
        .await
        .expect("link phone");
    assert_eq!(alice_phone.state.account, alice_id);
    assert_ne!(alice_phone.state.device_id, alice.state.device_id);
    assert_ne!(alice_phone.state.mailbox, alice.state.mailbox);
    assert_ne!(alice_phone.state.auth_token, alice.state.auth_token);
    // Verified contacts carry over; the person does not re-verify.
    let bob_on_phone = alice_phone
        .state
        .contacts
        .get(&bob_id)
        .expect("bob contact transferred");
    assert!(bob_on_phone.verified);
    // History up to linking carries over, so the linked device does not
    // open on blank chats.
    assert_eq!(history_count(&alice_phone, "before link"), 1);
    // The account recovery key is shared, so a backup published from either
    // device restores with the same saved UID+key.
    assert_eq!(alice_phone.state.recovery_key, alice.state.recovery_key);

    // The published account bundle now lists both devices, and the relay
    // has a credential row for the phone.
    let devices = app::list_devices(&alice_phone).await.expect("list devices");
    assert!(devices
        .iter()
        .any(|d| d.device_id == alice_phone.state.device_id));
    let bob_view = app::fetch_contact_bundle(&mut bob, &alice_id, None)
        .await
        .expect("bob fetches alice bundle");
    assert_eq!(bob_view.devices.len(), 2, "both devices in the bundle");

    // Bob's message fans out to both mailboxes; both receive it.
    let sent = app::send_text(&mut bob, &alice_id, "for both alices")
        .await
        .expect("bob send");
    assert_eq!(sent, 2);
    for client in [&mut alice, &mut alice_phone] {
        let received = app::recv(client).await.expect("alice recv");
        assert_eq!(received.invalid, 0);
        assert!(
            received
                .messages
                .iter()
                .any(|l| l.contains("for both alices")),
            "messages: {:?}",
            received.messages
        );
    }

    // The linked device can send, and its primary device gets the self-sync
    // copy exactly once in its history.
    app::send_text(&mut alice_phone, &bob_id, "from phone")
        .await
        .expect("phone send");
    let received = app::recv(&mut alice).await.expect("primary recv sync");
    assert!(received.messages.iter().any(|l| l.contains("from phone")));
    assert_eq!(history_count(&alice, "from phone"), 1);
    let received = app::recv(&mut bob).await.expect("bob recv phone");
    assert_eq!(received.invalid, 0);
    assert!(
        received.messages.iter().any(|l| l.contains("from phone")),
        "messages: {:?}",
        received.messages
    );
    // The synced copy is filed under Bob (the real recipient), not under
    // Alice herself — otherwise the GUI chat filter hides it on this device.
    assert_eq!(history_to(&alice, "from phone"), Some(bob_id));

    // And the other direction: a message sent on the primary device appears
    // in Bob's chat on the linked device, filed under Bob there too.
    app::send_text(&mut alice, &bob_id, "from primary")
        .await
        .expect("primary send");
    let received = app::recv(&mut bob).await.expect("bob recv primary");
    assert!(received.messages.iter().any(|l| l.contains("from primary")));
    let received = app::recv(&mut alice_phone).await.expect("phone recv sync");
    assert!(received.messages.iter().any(|l| l.contains("from primary")));
    assert_eq!(history_count(&alice_phone, "from primary"), 1);
    assert_eq!(history_to(&alice_phone, "from primary"), Some(bob_id));

    // Groups created now are usable from the linked device, and a device
    // linked later inherits the group record and inbound keys.
    app::group_create(&mut alice, "Crew", &[bob_id])
        .await
        .expect("group create");
    app::group_send(&mut alice, "Crew", "crew before tablet")
        .await
        .expect("group send");
    let received = app::recv(&mut bob).await.expect("bob group recv");
    assert!(received
        .messages
        .iter()
        .any(|l| l.contains("crew before tablet")));

    let mut alice_tablet = link(dir.path(), &alice, "alice-tablet", &relay.url)
        .await
        .expect("link tablet");
    let crew = alice_tablet
        .state
        .group_by_name("Crew")
        .expect("group transferred to tablet");
    assert!(
        crew.outbound.is_none(),
        "outbound sessions are never shared"
    );
    assert!(!alice_tablet.state.inbound_groups.is_empty());

    // Every member device can send; the other account devices receive one
    // self-sync copy.
    app::group_send(&mut alice_tablet, "Crew", "tablet hello")
        .await
        .expect("tablet group send");
    let received = app::recv(&mut bob).await.expect("bob recv tablet group");
    assert!(received.messages.iter().any(|l| l.contains("tablet hello")));
    let received = app::recv(&mut alice)
        .await
        .expect("primary recv tablet group");
    assert!(received.messages.iter().any(|l| l.contains("tablet hello")));
    assert_eq!(history_count(&alice, "tablet hello"), 1);

    app::group_send(&mut bob, "Crew", "bob to all alices")
        .await
        .expect("bob group send");
    for client in [&mut alice, &mut alice_phone, &mut alice_tablet] {
        let received = app::recv(client).await.expect("group fanout recv");
        assert_eq!(received.invalid, 0);
        assert!(
            received
                .messages
                .iter()
                .any(|l| l.contains("bob to all alices")),
            "messages: {:?}",
            received.messages
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_via_link_uri() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");
    let alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let alice_id = account(&alice);

    let exported = app::export_device_link(&alice).expect("export");
    let uri = app::device_link_uri(&exported.code, &exported.key);
    assert!(uri.starts_with("parachat://link/v1?code=PCL1-"));
    assert_eq!(
        app::parse_device_link_uri(&uri),
        Some((exported.code.clone(), exported.key.clone()))
    );

    // Import with the URI as the code and no separate key argument.
    let linked = app::import_device_link(
        dir.path(),
        "alice-qr",
        &uri,
        "",
        &relay.url,
        PASSPHRASE.as_bytes().to_vec(),
    )
    .await
    .expect("import via QR URI");
    assert_eq!(linked.state.account, alice_id);
    assert_ne!(linked.state.device_id, alice.state.device_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_send_after_reopen_heals_diverged_session() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");
    let mut alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let mut bob = node(&relay, dir.path(), "bob").await.expect("bob");
    let mut carol = node(&relay, dir.path(), "carol").await.expect("carol");
    let alice_id = account(&alice);
    let bob_id = account(&bob);
    let carol_id = account(&carol);
    verify_pair(&mut alice, &mut bob).await.expect("alice/bob");
    verify_pair(&mut alice, &mut carol)
        .await
        .expect("alice/carol");
    verify_pair(&mut bob, &mut carol).await.expect("bob/carol");

    // Establish sessions alice<->bob and alice<->carol.
    app::send_text(&mut alice, &bob_id, "first to bob")
        .await
        .expect("send bob 1");
    app::send_text(&mut alice, &carol_id, "first to carol")
        .await
        .expect("send carol 1");
    let _ = app::recv(&mut bob).await.expect("bob recv");
    let _ = app::recv(&mut carol).await.expect("carol recv");

    // Diverge alice's stored session for bob by swapping in her carol
    // session pickle (simulates a clobbered/corrupted save). Persist it.
    let bob_key = format!("{bob_id}:{}", bob.state.device_id);
    let carol_key = format!("{carol_id}:{}", carol.state.device_id);
    let carol_pickle = alice
        .state
        .sessions
        .get(&carol_key)
        .expect("alice-carol session exists")
        .clone();
    alice.state.sessions.insert(bob_key, carol_pickle);
    alice.save().expect("save diverged state");
    drop(alice);

    // Reopen alice: her first send to bob must rotate to a fresh pre-key
    // session (healing), which bob's fallback accepts.
    let mut alice =
        parachat_client::state::Client::open("alice", dir.path(), PASSPHRASE.as_bytes().to_vec())
            .expect("reopen alice");
    app::send_text(&mut alice, &bob_id, "healed message")
        .await
        .expect("send healed");
    app::send_text(&mut alice, &bob_id, "second after heal")
        .await
        .expect("send second");
    let received = app::recv(&mut bob).await.expect("bob recv healed");
    assert_eq!(received.invalid, 0, "bob invalid: {:?}", received.messages);
    assert!(
        received
            .messages
            .iter()
            .any(|l| l.contains("healed message")),
        "bob missing healed message: {:?}",
        received.messages
    );
    assert!(
        received
            .messages
            .iter()
            .any(|l| l.contains("second after heal")),
        "bob missing second message: {:?}",
        received.messages
    );

    // And the reverse direction still works after bob's fallback replaced
    // his diverged-by-swap counterpart session.
    app::send_text(&mut bob, &alice_id, "bob reply after heal")
        .await
        .expect("bob reply");
    let received = app::recv(&mut alice).await.expect("alice recv reply");
    assert_eq!(
        received.invalid, 0,
        "alice invalid: {:?}",
        received.messages
    );
    assert!(
        received
            .messages
            .iter()
            .any(|l| l.contains("bob reply after heal")),
        "alice missing reply: {:?}",
        received.messages
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quota_is_account_wide_across_devices() {
    let mut config = example_config();
    config.limits.standard.max_upload_bytes = 4096;
    config.limits.standard.quota_bytes = 4096;
    if let Some(premium) = config.limits.premium.as_mut() {
        premium.max_upload_bytes = 4096;
        premium.quota_bytes = 4096;
    }
    let relay = TestRelay::start_with(config).await.expect("relay");
    let dir = client_dir().expect("client dir");

    let alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let alice_phone = link(dir.path(), &alice, "alice-phone", &relay.url)
        .await
        .expect("link phone");

    // 3000 bytes queued for the primary mailbox leave only 1096 of the
    // account quota, even though the phone mailbox itself is empty.
    for (mailbox, expect_ok) in [
        (alice.state.mailbox, true),
        (alice_phone.state.mailbox, false),
    ] {
        let challenge = alice.relay.get_pow("deposit").await.expect("pow");
        let solution = alice.relay.solve(&challenge).await.expect("solve");
        let result = alice
            .relay
            .deposit(&mailbox, &MsgId::random(), vec![7u8; 3000], &solution)
            .await;
        assert_eq!(result.is_ok(), expect_ok, "deposit to {mailbox}");
    }

    // Attachments count queued mailbox mail against the same account quota:
    // 3000 used leaves no room for a 2000-byte attachment.
    assert!(alice
        .relay
        .upload_attachment(&alice.state.auth_token, vec![9u8; 2000])
        .await
        .is_err());
    assert!(alice
        .relay
        .upload_attachment(&alice.state.auth_token, vec![9u8; 100])
        .await
        .is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlinking_a_device_revokes_it() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");

    let mut alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let mut bob = node(&relay, dir.path(), "bob").await.expect("bob");
    let alice_id = account(&alice);
    verify_pair(&mut alice, &mut bob).await.expect("verify");

    let mut alice_phone = link(dir.path(), &alice, "alice-phone", &relay.url)
        .await
        .expect("link phone");
    let phone_device = alice_phone.state.device_id;

    app::send_text(&mut bob, &alice_id, "before revoke")
        .await
        .expect("bob send");
    let received = app::recv(&mut alice_phone).await.expect("phone recv");
    assert!(received
        .messages
        .iter()
        .any(|l| l.contains("before revoke")));

    // Revoking from the primary device kills the phone's credential.
    app::unlink_device(&mut alice, &phone_device)
        .await
        .expect("unlink phone");
    assert!(alice_phone
        .relay
        .inbox(&alice_phone.state.auth_token)
        .await
        .is_err());
    assert!(app::recv(&mut alice_phone).await.is_err());

    // The account bundle drops the revoked device and delivery continues
    // to the remaining device only.
    let bob_view = app::fetch_contact_bundle(&mut bob, &alice_id, None)
        .await
        .expect("bob fetches alice bundle");
    assert_eq!(bob_view.devices.len(), 1);
    let sent = app::send_text(&mut bob, &alice_id, "after revoke")
        .await
        .expect("bob send after revoke");
    assert_eq!(sent, 1);
    let received = app::recv(&mut alice).await.expect("alice recv");
    assert!(received.messages.iter().any(|l| l.contains("after revoke")));
}

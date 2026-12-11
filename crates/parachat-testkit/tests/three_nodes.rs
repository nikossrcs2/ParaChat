//! End-to-end acceptance tests for the Day-1 flow: three independent nodes,
//! a real in-process relay, verification, 1:1, multi-sender groups, locked
//! unverified traffic, replay rejection, and tamper rejection.

use parachat_client::app;
use parachat_proto::{AccountBundle, MsgId};
use parachat_server::example_config;
use parachat_testkit::{account, client_dir, node, verify_pair, TestRelay};

async fn pow_status(relay: &TestRelay, ip: &str) -> reqwest::StatusCode {
    reqwest::Client::new()
        .post(format!("{}/v1/pow", relay.url))
        .header("x-real-ip", ip)
        .json(&serde_json::json!({ "purpose": "deposit" }))
        .send()
        .await
        .expect("pow request")
        .status()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_proxy_uses_real_ip_for_rate_limits() {
    let mut config = example_config();
    config.trust_proxy = true;
    config.rate.deposit_per_min = 1;
    let relay = TestRelay::start_with(config).await.expect("relay");

    assert_eq!(
        pow_status(&relay, "203.0.113.1").await,
        reqwest::StatusCode::OK
    );
    assert_eq!(
        pow_status(&relay, "203.0.113.1").await,
        reqwest::StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        pow_status(&relay, "203.0.113.2").await,
        reqwest::StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_and_multi_sender_group() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");

    let mut alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let mut bob = node(&relay, dir.path(), "bob").await.expect("bob");
    let mut carol = node(&relay, dir.path(), "carol").await.expect("carol");

    let bob_id = account(&bob);
    let carol_id = account(&carol);

    verify_pair(&mut alice, &mut bob).await.expect("alice/bob");
    verify_pair(&mut alice, &mut carol)
        .await
        .expect("alice/carol");
    verify_pair(&mut bob, &mut carol).await.expect("bob/carol");

    // 1:1
    let sent = app::send_text(&mut alice, &bob_id, "hello bob")
        .await
        .expect("send");
    assert_eq!(sent, 1);
    let received = app::recv(&mut bob).await.expect("recv");
    assert_eq!(received.invalid, 0);
    assert_eq!(received.locked, 0);
    assert!(received
        .messages
        .iter()
        .any(|line| line.contains("hello bob")));

    // Group created by alice, all three members.
    let group = app::group_create(&mut alice, "Team", &[bob_id, carol_id])
        .await
        .expect("group create");
    assert_eq!(group.members.len(), 3);

    assert_eq!(
        app::group_send(&mut alice, "Team", "hello team")
            .await
            .expect("alice group send"),
        2
    );
    for client in [&mut bob, &mut carol] {
        let received = app::recv(client).await.expect("group recv");
        assert_eq!(received.invalid, 0);
        assert!(received
            .messages
            .iter()
            .any(|line| line.contains("[Team]") && line.contains("hello team")));
    }

    // Every member can send because each one starts its own Megolm session.
    assert_eq!(
        app::group_send(&mut bob, "Team", "hi from bob")
            .await
            .expect("bob group send"),
        2
    );
    for client in [&mut alice, &mut carol] {
        let received = app::recv(client).await.expect("group recv");
        assert_eq!(received.invalid, 0);
        assert!(received
            .messages
            .iter()
            .any(|line| line.contains("hi from bob")));
    }

    assert_eq!(
        app::group_send(&mut carol, "Team", "hi from carol")
            .await
            .expect("carol group send"),
        2
    );
    for client in [&mut alice, &mut bob] {
        let received = app::recv(client).await.expect("group recv");
        assert_eq!(received.invalid, 0);
        assert!(received
            .messages
            .iter()
            .any(|line| line.contains("hi from carol")));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unverified_sender_is_locked_then_unlocked() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");

    let mut alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let mut dave = node(&relay, dir.path(), "dave").await.expect("dave");
    let alice_id = account(&alice);
    let dave_id = account(&dave);

    // Dave verifies alice, so he is allowed to send. Alice has not verified
    // dave yet, so she must lock the message rather than display it.
    let dave_view = app::fetch_contact_bundle(&mut dave, &alice_id, Some("Alice".into()))
        .await
        .expect("dave adds alice");
    app::contact_confirm(&mut dave, &alice_id, &dave_view.sas).expect("dave verifies alice");
    app::send_text(&mut dave, &alice_id, "early message")
        .await
        .expect("dave send");

    let received = app::recv(&mut alice).await.expect("alice recv");
    assert_eq!(received.locked, 1);
    assert_eq!(received.invalid, 0);
    assert!(received
        .messages
        .iter()
        .any(|line| line.contains("LOCKED") && line.contains(&dave_id.to_hex())));
    assert!(!received
        .messages
        .iter()
        .any(|line| line.contains("early message")));

    // Alice adds and verifies dave; the buffered message unlocks exactly once.
    let alice_view = app::fetch_contact_bundle(&mut alice, &dave_id, Some("Dave".into()))
        .await
        .expect("alice adds dave");
    let unlocked =
        app::contact_confirm(&mut alice, &dave_id, &alice_view.sas).expect("alice verifies dave");
    assert!(unlocked.iter().any(|line| line.contains("early message")));

    let received = app::recv(&mut alice).await.expect("alice recv again");
    assert_eq!(received.locked, 0);
    assert_eq!(received.invalid, 0);
    assert!(!received
        .messages
        .iter()
        .any(|line| line.contains("early message")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_and_tamper_are_rejected() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");

    let alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let mut bob = node(&relay, dir.path(), "bob").await.expect("bob");

    // Duplicate msg_id is rejected by the relay, even with a fresh PoW.
    let msg_id = MsgId::random();
    let first = {
        let challenge = alice.relay.get_pow("deposit").await.expect("pow");
        let solution = alice.relay.solve(&challenge).await.expect("solve");
        alice
            .relay
            .deposit(&bob.state.mailbox, &msg_id, vec![0xAA; 128], &solution)
            .await
            .expect("first deposit")
    };
    assert!(first.stored);
    let second = {
        let challenge = alice.relay.get_pow("deposit").await.expect("pow");
        let solution = alice.relay.solve(&challenge).await.expect("solve");
        alice
            .relay
            .deposit(&bob.state.mailbox, &msg_id, vec![0xBB; 128], &solution)
            .await
            .expect("second deposit")
    };
    assert!(!second.stored);

    // A body that is not a valid sealed envelope must never become plaintext
    // and must stay unacknowledged.
    let bad_id = MsgId::random();
    let challenge = alice.relay.get_pow("deposit").await.expect("pow");
    let solution = alice.relay.solve(&challenge).await.expect("solve");
    let response = alice
        .relay
        .deposit(
            &bob.state.mailbox,
            &bad_id,
            b"this is not a sealed envelope".to_vec(),
            &solution,
        )
        .await
        .expect("tampered deposit");
    assert!(response.stored);

    let received = app::recv(&mut bob).await.expect("bob recv");
    assert!(received.invalid >= 1);
    assert!(received
        .messages
        .iter()
        .any(|line| line.contains("REJECTED")));
    assert!(!received
        .messages
        .iter()
        .any(|line| line.contains("not a sealed envelope")));

    // The invalid object is still in the inbox: fail closed, never ack.
    let inbox = bob.relay.inbox(&bob.state.auth_token).await.expect("inbox");
    assert!(inbox.items.iter().any(|item| item.msg_id == bad_id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_rejects_tampered_bundle() {
    let relay = TestRelay::start().await.expect("relay");
    let dir = client_dir().expect("client dir");

    let alice = node(&relay, dir.path(), "alice").await.expect("alice");
    let bytes = alice
        .relay
        .get_bundle(&alice.state.account)
        .await
        .expect("get bundle");
    let mut bundle: AccountBundle = parachat_proto::from_cbor(&bytes).expect("decode");
    bundle.sig_master.0[0] ^= 1;
    let bytes = bundle.encode().expect("encode");
    let result = alice
        .relay
        .put_bundle(&alice.state.account, &alice.state.auth_token, &bytes)
        .await;
    assert!(result.is_err(), "relay accepted a tampered bundle");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_ip_header_ignored_without_trust_proxy() {
    let mut config = example_config();
    config.rate.deposit_per_min = 1;
    let relay = TestRelay::start_with(config).await.expect("relay");

    // Both requests come from the same actual peer. The forged header must not
    // create a second rate-limit bucket.
    assert_eq!(
        pow_status(&relay, "203.0.113.1").await,
        reqwest::StatusCode::OK
    );
    assert_eq!(
        pow_status(&relay, "203.0.113.9").await,
        reqwest::StatusCode::TOO_MANY_REQUESTS
    );
}

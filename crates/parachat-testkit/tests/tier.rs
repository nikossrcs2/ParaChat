use parachat_client::app::{self, InitOptions};
use parachat_proto::Tier;
use parachat_server::db;
use parachat_testkit::{client_dir, PASSPHRASE};

/// Accounts always start on Standard. A client cannot select Premium during
/// registration; only the relay operator can activate it.
#[tokio::test]
async fn registration_starts_on_standard_and_operator_can_upgrade() -> anyhow::Result<()> {
    let relay = parachat_testkit::TestRelay::start().await?;
    let dir = client_dir()?;

    let mut client = app::init(
        InitOptions {
            profile: "alice".into(),
            server: relay.url.clone(),
        },
        dir.path(),
        PASSPHRASE.as_bytes().to_vec(),
    )
    .await?;

    let row = db::authenticate(&relay.state.db, &client.state.auth_token)
        .await?
        .expect("registered account");
    assert_eq!(row.tier, Tier::Standard);

    let changed =
        db::set_account_tier(&relay.state.db, &client.state.account, Tier::Premium).await?;
    assert!(changed);

    let row = db::authenticate(&relay.state.db, &client.state.auth_token)
        .await?
        .expect("registered account");
    assert_eq!(row.tier, Tier::Premium);

    // The client picks the operator upgrade up from /v1/me.
    let tier = app::refresh_tier(&mut client).await?;
    assert_eq!(tier, Tier::Premium);
    assert_eq!(client.state.tier, Tier::Premium);

    Ok(())
}

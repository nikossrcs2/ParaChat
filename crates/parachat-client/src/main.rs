use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use parachat_client::app::{self, InitOptions};
use parachat_client::paths;
use parachat_client::state::Client;
use parachat_proto::{AccountId, MsgId, Tier};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "parachat",
    version,
    about = "ParaChat — security-first end-to-end messaging",
    long_about = None
)]
struct Cli {
    /// Directory that holds encrypted profiles. Defaults to the platform
    /// application-data directory (for example %LOCALAPPDATA%\ParaChat).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    /// Profile (account) name.
    #[arg(long, global = true, default_value = "alice")]
    profile: String,

    #[command(subcommand)]
    command: Command,
}

impl Cli {
    fn data_dir(&self) -> PathBuf {
        self.data_dir
            .clone()
            .unwrap_or_else(paths::default_data_dir)
    }
}

#[derive(Subcommand)]
enum Command {
    /// Create a new identity. Uses the public relay unless --server is given.
    Init {
        #[arg(long)]
        server: Option<String>,
    },
    /// Show the account UID, master fingerprint and relay.
    Whoami,
    /// Manage contacts and verification.
    Contact {
        #[command(subcommand)]
        command: ContactCommand,
    },
    /// Send a 1:1 message to a verified contact.
    Send { to: AccountId, text: String },
    /// Fetch, authenticate and display new messages.
    Recv,
    /// Manage groups.
    Group {
        #[command(subcommand)]
        command: GroupCommand,
    },
    /// Send an encrypted file to a verified contact.
    SendFile {
        to: AccountId,
        path: PathBuf,
        #[arg(long, default_value = "")]
        caption: String,
    },
    /// Download and decrypt an attachment into a directory or file.
    SaveFile { attachment: MsgId, out: PathBuf },
    /// Rotate the local PIN now. Required once per day at launch.
    RotatePin,
    /// Recovery backup and restore.
    Recovery {
        #[command(subcommand)]
        command: RecoveryCommand,
    },
    /// Link/unlink another device or profile of this account.
    Device {
        #[command(subcommand)]
        command: DeviceCommand,
    },
    /// Relay Admin account management (server-side authentication).
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
}

#[derive(Subcommand)]
enum RecoveryCommand {
    /// Show this profile's recovery key (save it offline).
    Show,
    /// Re-publish the encrypted recovery blob to the relay.
    Publish,
    /// Restore a wiped profile from the relay using UID + recovery key.
    Restore {
        uid: AccountId,
        #[arg(long)]
        key: String,
        #[arg(long)]
        server: Option<String>,
        #[arg(long, default_value = "restored")]
        profile: String,
    },
}

#[derive(Subcommand)]
enum DeviceCommand {
    /// Generate a one-time PCL1 link code + key for a new device/profile.
    Export,
    /// Link this (new) profile as a device of the account in a link code.
    Import {
        /// Link code text, or a file containing it.
        #[arg(long)]
        code: Option<String>,
        #[arg(long)]
        code_file: Option<PathBuf>,
        /// Image file containing a parachat://link/v1 QR code.
        #[arg(long)]
        qr_image: Option<PathBuf>,
        /// 64 hex character one-time link key (not needed for QR URIs).
        #[arg(long, default_value = "")]
        key: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// List devices registered for this account on the relay.
    List,
    /// Revoke another linked device (e.g. a lost phone) by device id.
    Unlink { device_id: parachat_proto::DeviceId },
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Report whether the relay Admin password has been set.
    Status,
    /// Set the Admin password for the first time.
    Setup,
    /// Verify the Admin password and open a session (diagnostics).
    Login,
    /// List registered accounts and tiers.
    Accounts,
    /// Enable Standard or Premium for a UID.
    SetTier { uid: AccountId, tier: String },
}

#[derive(Subcommand)]
enum ContactCommand {
    /// Fetch a contact bundle (unverified until SAS is confirmed).
    Add {
        uid: AccountId,
        #[arg(long)]
        alias: Option<String>,
    },
    /// List contacts and verification status.
    List,
    /// Show the SAS and, with --confirm, mark the contact verified.
    Verify {
        uid: AccountId,
        #[arg(long)]
        confirm: Option<String>,
    },
    /// Show the verification QR for a contact.
    Qr { uid: AccountId },
    /// Import a verification QR from a still image.
    ImportQr { path: PathBuf },
    /// Show a single contact.
    Show { uid: AccountId },
    /// Delete a contact and its local 1:1 history from this profile.
    Remove { uid: AccountId },
}

#[derive(Subcommand)]
enum GroupCommand {
    /// Create a group with the given contacts.
    Create {
        name: String,
        members: Vec<AccountId>,
    },
    List,
    Info {
        name: String,
    },
    Send {
        name: String,
        text: String,
    },
    Add {
        name: String,
        member: AccountId,
    },
    Remove {
        name: String,
        member: AccountId,
    },
    /// Leave a group and delete its local history.
    Leave {
        name: String,
    },
    /// Send an encrypted file to a group.
    SendFile {
        name: String,
        path: PathBuf,
        #[arg(long, default_value = "")]
        caption: String,
    },
}

fn passphrase(confirm: bool) -> anyhow::Result<Vec<u8>> {
    if let Ok(value) = std::env::var("PARACHAT_PASSPHRASE") {
        if value.is_empty() {
            bail!("PARACHAT_PASSPHRASE is empty");
        }
        return Ok(value.into_bytes());
    }
    let first = rpassword::prompt_password("ParaChat passphrase: ")?;
    if first.len() < 8 {
        bail!("passphrase must be at least 8 characters");
    }
    if confirm {
        let second = rpassword::prompt_password("Repeat passphrase: ")?;
        if first != second {
            bail!("passphrases do not match");
        }
    }
    Ok(first.into_bytes())
}

fn open(cli: &Cli) -> anyhow::Result<Client> {
    let pass = passphrase(false).context("read passphrase")?;
    Client::open(&cli.profile, &cli.data_dir(), pass)
}

fn print_identity(client: &Client, tiers_enabled: bool) {
    let (account, master, mailbox, tier) = app::whoami(client);
    println!("UID:        {account}");
    println!("Master key: {master}");
    println!("Mailbox:    {mailbox}");
    println!("Relay:      {}", client.state.server);
    if tiers_enabled {
        println!("Tier:       {tier}");
    } else {
        println!("Storage:    uniform limits (self-hosted relay, no tiers)");
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();

    let result = run(cli).await;
    if let Err(err) = result {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
    Ok(())
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    match &cli.command {
        Command::Init { server } => {
            let server = server.clone().unwrap_or_else(paths::default_relay);
            let pass = passphrase(true).context("read passphrase")?;
            let data_dir = cli.data_dir();
            let client = app::init(
                InitOptions {
                    profile: cli.profile.clone(),
                    server,
                },
                &data_dir,
                pass,
            )
            .await?;
            println!("ParaChat profile '{}' created.\n", cli.profile);
            let tiers = client
                .relay
                .info()
                .await
                .map(|info| info.tiers_enabled)
                .unwrap_or(false);
            print_identity(&client, tiers);
            println!();
            println!("Share your UID, verify in person, then chat.");
            if tiers {
                println!("New public-relay accounts start on the 7-day Standard tier.");
            } else {
                println!("This self-hosted relay uses uniform limits and has no tiers.");
            }
            println!("The passphrase is never stored; losing it loses this identity.");
        }
        Command::Whoami => {
            let mut client = open(&cli)?;
            // Best effort: whoami should still work offline.
            let _ = app::refresh_tier(&mut client).await;
            let tiers = client
                .relay
                .info()
                .await
                .map(|info| info.tiers_enabled)
                .unwrap_or(false);
            print_identity(&client, tiers);
            println!("State:      {}", client.state_file()?.display());
            if client.epoch_skipped > 0 {
                println!(
                    "Note:       advanced {} hourly epoch(s) since last use",
                    client.epoch_skipped
                );
            }
        }
        Command::Contact { command } => {
            let mut client = open(&cli)?;
            match command {
                ContactCommand::Add { uid, alias } => {
                    let contact =
                        app::fetch_contact_bundle(&mut client, uid, alias.clone()).await?;
                    println!("{}", app::contact_summary(&client, &contact));
                    println!("\nNot verified yet. Compare this code in person:");
                    println!("  {}", contact.sas);
                    println!("Then run: parachat contact verify {} --confirm <code>", uid);
                }
                ContactCommand::List => {
                    if client.state.contacts.is_empty() {
                        println!("no contacts");
                    } else {
                        let mut entries: Vec<_> = client.state.contacts.values().collect();
                        entries.sort_by_key(|contact| {
                            (contact.alias.clone(), contact.account.to_hex())
                        });
                        for contact in entries {
                            println!("{}", app::contact_summary(&client, contact));
                        }
                    }
                }
                ContactCommand::Verify { uid, confirm } => {
                    let contact = app::contact_verify_start(&mut client, uid).await?;
                    if let Some(code) = confirm {
                        let unlocked = app::contact_confirm(&mut client, uid, code)?;
                        println!("{} is now VERIFIED.", uid);
                        for line in unlocked {
                            println!("{line}");
                        }
                    } else {
                        println!(
                            "Contact: {}  ({})",
                            contact.account,
                            if contact.alias.is_empty() {
                                "-"
                            } else {
                                &contact.alias
                            }
                        );
                        println!("Master:  {}", contact.master_pub.to_hex());
                        println!("SAS:     {}", contact.sas);
                        println!();
                        println!("Compare this SAS with the other person in person.");
                        println!("If it matches, run:");
                        println!(
                            "  parachat contact verify {} --confirm {}",
                            uid, contact.sas
                        );
                    }
                }
                ContactCommand::Qr { uid } => {
                    let contact = app::fetch_contact_bundle(&mut client, uid, None).await?;
                    let uri = app::contact_qr_uri(&contact);
                    println!("{uri}\n");
                    parachat_client::qr::print_qr(&uri)?;
                    println!("QR is display/import only; no camera access.");
                }
                ContactCommand::ImportQr { path } => {
                    let payload = parachat_client::qr::decode_qr_image(path)?;
                    let (uid, master) = app::import_qr_payload(&payload)?;
                    let contact = app::fetch_contact_bundle(&mut client, &uid, None).await?;
                    if contact.master_pub != master {
                        bail!("QR master key does not match the relay bundle for {uid}; refusing");
                    }
                    if let Some(entry) = client.state.contacts.get_mut(&uid) {
                        entry.verified = true;
                    }
                    client.save()?;
                    println!("{} is now VERIFIED via imported QR.", uid);
                    println!("SAS: {}", contact.sas);
                    for line in app::retry_pending_public(&mut client) {
                        println!("{line}");
                    }
                }
                ContactCommand::Show { uid } => {
                    let contact = client
                        .state
                        .contacts
                        .get(uid)
                        .ok_or_else(|| anyhow::anyhow!("unknown contact"))?;
                    println!("{}", app::contact_summary(&client, contact));
                }
                ContactCommand::Remove { uid } => {
                    let removed = app::contact_delete(&mut client, uid)?;
                    println!("deleted contact {uid}.");
                    println!("removed {removed} local 1:1 message(s) and its Olm sessions.");
                    println!("The relay copy and the other person's profile are unchanged.");
                }
            }
        }
        Command::Send { to, text } => {
            let mut client = open(&cli)?;
            let devices = app::send_text(&mut client, to, text).await?;
            println!("sent to {devices} device(s)");
        }
        Command::Recv => {
            let mut client = open(&cli)?;
            let received = app::recv(&mut client).await?;
            if received.messages.is_empty() {
                println!("no new messages");
            } else {
                for line in received.messages {
                    println!("{line}");
                }
            }
            if received.locked > 0 {
                println!(
                    "\n{} message(s) locked pending verification or a group key.",
                    received.locked
                );
            }
            if received.invalid > 0 {
                println!(
                    "{} message(s) failed authentication and were NOT acknowledged.",
                    received.invalid
                );
            }
        }
        Command::Group { command } => {
            let mut client = open(&cli)?;
            match command {
                GroupCommand::Create { name, members } => {
                    let group = app::group_create(&mut client, name, members).await?;
                    println!("group '{}' created.", group.name);
                    println!("{}", app::group_summary(&client, &group));
                }
                GroupCommand::List => {
                    if client.state.groups.is_empty() {
                        println!("no groups");
                    } else {
                        for group in client.state.groups.values() {
                            println!("{}", app::group_summary(&client, group));
                        }
                    }
                }
                GroupCommand::Info { name } => {
                    let group = client
                        .state
                        .group_by_name(name)
                        .ok_or_else(|| anyhow::anyhow!("unknown group '{name}'"))?;
                    println!("{}", app::group_summary(&client, group));
                }
                GroupCommand::Send { name, text } => {
                    let devices = app::group_send(&mut client, name, text).await?;
                    println!("sent to {devices} device(s)");
                }
                GroupCommand::Add { name, member } => {
                    let notes = app::group_add(&mut client, name, member).await?;
                    for note in notes {
                        println!("{note}");
                    }
                }
                GroupCommand::Remove { name, member } => {
                    let notes = app::group_remove(&mut client, name, member).await?;
                    for note in notes {
                        println!("{note}");
                    }
                }
                GroupCommand::Leave { name } => {
                    let removed = app::group_leave(&mut client, name)?;
                    println!("left group '{name}'.");
                    println!("removed {removed} local group message(s).");
                    println!(
                        "No leave message is sent; the creator still lists this UID until they \
                         remove it."
                    );
                }
                GroupCommand::SendFile {
                    name,
                    path,
                    caption,
                } => {
                    let devices = app::group_send_file(&mut client, name, path, caption).await?;
                    println!("sent file to {devices} device(s)");
                }
            }
        }
        Command::SendFile { to, path, caption } => {
            let mut client = open(&cli)?;
            let devices = app::send_file(&mut client, to, path, caption).await?;
            println!("sent file to {devices} device(s)");
        }
        Command::SaveFile { attachment, out } => {
            let client = open(&cli)?;
            let path = app::save_attachment(&client, attachment, out).await?;
            println!("saved {}", path.display());
        }
        Command::RotatePin => {
            let mut client = open(&cli)?;
            let pin = passphrase(true).context("read new PIN")?;
            client.rotate_pin(pin)?;
            println!("PIN rotated. Next rotation is due in 24 hours.");
        }
        Command::Recovery { command } => match command {
            RecoveryCommand::Show => {
                let mut client = open(&cli)?;
                println!("UID:          {}", client.state.account);
                println!("Recovery key: {}", client.state.recovery_key.to_hex());
                println!();
                println!("Save these offline. Without both, a wiped profile cannot be restored.");
                app::publish_recovery(&mut client).await?;
                println!("Encrypted recovery backup published to the relay.");
            }
            RecoveryCommand::Publish => {
                let mut client = open(&cli)?;
                app::publish_recovery(&mut client).await?;
                println!("Encrypted recovery backup published to the relay.");
            }
            RecoveryCommand::Restore {
                uid,
                key,
                server,
                profile,
            } => {
                let server = server.clone().unwrap_or_else(paths::default_relay);
                let pin = passphrase(true).context("read new PIN")?;
                let client =
                    app::restore_from_recovery(&cli.data_dir(), profile, uid, key, &server, pin)
                        .await?;
                println!("restored profile '{profile}'.");
                let tiers = client
                    .relay
                    .info()
                    .await
                    .map(|info| info.tiers_enabled)
                    .unwrap_or(false);
                print_identity(&client, tiers);
            }
        },
        Command::Device { command } => match command {
            DeviceCommand::Export => {
                let client = open(&cli)?;
                let exported = app::export_device_link(&client)?;
                println!("Device link code (paste on the new device):");
                println!("{}", exported.code);
                println!();
                println!("Link key (enter on the new device; treat both as secrets):");
                println!("{}", exported.key);
                println!();
                println!(
                    "Generate a fresh pair per device, and destroy both after linking. \
                     The new device gets its own mailbox/credential and your verified \
                     contacts; it does not overwrite the recovery backup."
                );
                let uri = app::device_link_uri(&exported.code, &exported.key);
                match parachat_client::qr::print_qr(&uri) {
                    Ok(()) => println!("Scan this QR with the mobile app (Link a device → Scan QR), or paste the URI above."),
                    Err(err) => {
                        let parts = app::device_link_qr_parts(&exported.code, &exported.key);
                        eprintln!("(link too large for a single QR code: {err:#} — printing {} parts; scan each with the mobile app, it keeps scanning until all parts are captured)", parts.parts.len());
                        for (index, part) in parts.parts.iter().enumerate() {
                            println!("--- part {} of {} ---", index + 1, parts.parts.len());
                            parachat_client::qr::print_qr(part)?;
                        }
                    }
                }
            }
            DeviceCommand::Import {
                code,
                code_file,
                qr_image,
                key,
                server,
            } => {
                let provided = [code.is_some(), code_file.is_some(), qr_image.is_some()]
                    .iter()
                    .filter(|present| **present)
                    .count();
                if provided != 1 {
                    bail!("pass exactly one of --code, --code-file or --qr-image");
                }
                let code = if let Some(code) = code {
                    code.clone()
                } else if let Some(path) = code_file {
                    std::fs::read_to_string(path)
                        .with_context(|| format!("read link code file {}", path.display()))?
                } else if let Some(path) = qr_image {
                    parachat_client::qr::decode_qr_image(path)?
                } else {
                    unreachable!("exactly one import source checked above")
                };
                let server = server.clone().unwrap_or_else(paths::default_relay);
                let pin = passphrase(true).context("read new PIN")?;
                let client = app::import_device_link(
                    &cli.data_dir(),
                    &cli.profile,
                    &code,
                    key,
                    &server,
                    pin,
                )
                .await?;
                println!("linked profile '{}' as a new device.", cli.profile);
                let tiers = client
                    .relay
                    .info()
                    .await
                    .map(|info| info.tiers_enabled)
                    .unwrap_or(false);
                print_identity(&client, tiers);
                println!("Device:     {}", client.state.device_id);
            }
            DeviceCommand::List => {
                let client = open(&cli)?;
                println!(
                    "this device: {} (mailbox {})",
                    client.state.device_id, client.state.mailbox
                );
                let devices = app::list_devices(&client).await?;
                if devices.is_empty() {
                    println!("no linked devices registered on the relay");
                } else {
                    for device in devices {
                        println!(
                            "{}  mailbox {}  registered {}",
                            device.device_id, device.mailbox, device.created_at
                        );
                    }
                }
            }
            DeviceCommand::Unlink { device_id } => {
                let mut client = open(&cli)?;
                app::unlink_device(&mut client, device_id).await?;
                println!("device {device_id} revoked. Its credential and queued mail are gone.");
            }
        },
        Command::Admin { command } => {
            let server = paths::default_relay();
            let relay = parachat_client::api::Relay::new(server.clone());
            match command {
                AdminCommand::Status => {
                    let status = relay.admin_status().await?;
                    if status.initialized {
                        println!("Admin is initialized on {server}.");
                    } else {
                        println!("Admin is NOT initialized on {server}. Run: parachat admin setup");
                    }
                }
                AdminCommand::Setup => {
                    let password = prompt_new_password()?;
                    let session = relay.admin_setup(&password).await?;
                    println!(
                        "Admin password set. Session expires at {}.",
                        session.expires_at
                    );
                    println!("Use 'parachat admin accounts' to list accounts.");
                }
                AdminCommand::Login => {
                    let password = prompt_password("Admin password: ")?;
                    let session = relay.admin_login(&password).await?;
                    println!(
                        "Admin login OK on {server}. Session expires at {}.",
                        session.expires_at
                    );
                }
                AdminCommand::Accounts => {
                    let password = prompt_password("Admin password: ")?;
                    let session = relay.admin_login(&password).await?;
                    let accounts = relay.admin_accounts(&session.token).await?;
                    if accounts.accounts.is_empty() {
                        println!("no accounts");
                    }
                    for account in accounts.accounts {
                        println!(
                            "{}  {}  created {}",
                            account.uid, account.tier, account.created_at
                        );
                    }
                }
                AdminCommand::SetTier { uid, tier } => {
                    let tier: Tier = tier
                        .parse()
                        .map_err(|_| anyhow::anyhow!("tier must be 'standard' or 'premium'"))?;
                    let password = prompt_password("Admin password: ")?;
                    let session = relay.admin_login(&password).await?;
                    let result = relay.admin_set_tier(&session.token, uid, tier).await?;
                    if result.updated {
                        println!("{uid} is now {tier}.");
                    } else {
                        println!("no such account: {uid}");
                    }
                }
            }
        }
    }
    Ok(())
}

fn prompt_password(label: &str) -> anyhow::Result<String> {
    let value = rpassword::prompt_password(label)?;
    if value.is_empty() {
        bail!("password must not be empty");
    }
    Ok(value)
}

fn prompt_new_password() -> anyhow::Result<String> {
    let first = rpassword::prompt_password("New Admin password (min 8 chars): ")?;
    if first.len() < 8 {
        bail!("password must be at least 8 characters");
    }
    let second = rpassword::prompt_password("Repeat Admin password: ")?;
    if first != second {
        bail!("passwords do not match");
    }
    Ok(first)
}

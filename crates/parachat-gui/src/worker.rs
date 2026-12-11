//! Background worker that owns the unlocked client and serializes all network
//! and crypto operations away from the UI thread.
//!
//! The passphrase and the decrypted state never leave this worker; the UI only
//! receives display snapshots and status lines.

use parachat_client::app::{self, InitOptions};
use parachat_client::state::Client;
use parachat_proto::{AccountId, GroupId, MsgId, Tier};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender};
use std::thread;

pub enum Command {
    Open {
        profile: String,
        server: String,
        data_dir: PathBuf,
        passphrase: String,
    },
    Init {
        profile: String,
        server: String,
        data_dir: PathBuf,
        passphrase: String,
    },
    Restore {
        profile: String,
        server: String,
        uid: String,
        recovery_key: String,
        data_dir: PathBuf,
        passphrase: String,
    },
    Link {
        profile: String,
        server: String,
        code: String,
        key: String,
        data_dir: PathBuf,
        passphrase: String,
    },
    ExportLink,
    ListDevices,
    UnlinkDevice {
        device_id: String,
    },
    Refresh,
    Receive,
    RotatePin {
        new_pin: String,
    },
    PublishRecovery,
    AddContact {
        uid: String,
        alias: String,
    },
    RefreshContact {
        uid: String,
    },
    VerifyContact {
        uid: String,
        code: String,
    },
    SendDirect {
        uid: String,
        text: String,
    },
    SendFile {
        uid: String,
        path: String,
        caption: String,
    },
    SaveFile {
        attachment: String,
        out: String,
    },
    CreateGroup {
        name: String,
        members: String,
    },
    SendGroup {
        name: String,
        text: String,
    },
    SendGroupFile {
        name: String,
        path: String,
        caption: String,
    },
    AddGroupMember {
        group: String,
        uid: String,
    },
    RemoveGroupMember {
        group: String,
        uid: String,
    },
    DeleteContact {
        uid: String,
    },
    LeaveGroup {
        group: String,
    },
    AdminStatus {
        relay: String,
    },
    AdminSetup {
        relay: String,
        password: String,
    },
    AdminLogin {
        relay: String,
        password: String,
    },
    AdminAccounts,
    AdminSetTier {
        uid: String,
        tier: String,
    },
    Lock,
}

pub enum Event {
    Busy(bool),
    Snapshot(Box<Snapshot>),
    Admin(Box<AdminView>),
    /// A freshly generated device-link code + key, for display in the UI.
    /// Deliberately not routed through the text log: these are secrets the
    /// user must copy from a dedicated panel.
    LinkGenerated {
        code: String,
        key: String,
    },
    /// Linked devices registered for this account, for the Identity panel.
    Devices(Vec<DeviceView>),
    Locked,
    Info(String),
    Error(String),
}

#[derive(Clone)]
pub struct DeviceView {
    pub device_id: String,
    pub mailbox: String,
    pub created_at: u64,
    pub this_device: bool,
}

#[derive(Clone)]
pub struct Snapshot {
    pub profile: String,
    pub server: String,
    pub account: AccountId,
    pub device: String,
    pub master: String,
    pub mailbox: String,
    pub tier: String,
    /// False on self-hosted relays: one uniform storage limit set, no
    /// Standard/Premium distinction.
    pub tiers_enabled: bool,
    pub state_file: String,
    pub epoch_skipped: u32,
    pub pending: usize,
    pub pin_rotation_due: bool,
    pub recovery_key: String,
    pub recovery_published_at: u64,
    pub contacts: Vec<ContactView>,
    pub groups: Vec<GroupView>,
    pub history: Vec<HistoryView>,
}

#[derive(Clone)]
pub struct ContactView {
    pub account: AccountId,
    pub label: String,
    pub verified: bool,
    pub sas: String,
    pub master: String,
    pub devices: usize,
}

#[derive(Clone)]
pub struct GroupView {
    pub id: GroupId,
    pub name: String,
    pub creator: AccountId,
    pub is_creator: bool,
    pub members: Vec<MemberView>,
}

#[derive(Clone)]
pub struct MemberView {
    pub account: AccountId,
    pub label: String,
    pub verified: bool,
    pub is_creator: bool,
}

#[derive(Clone)]
pub struct HistoryView {
    /// Local time the entry was recorded (sent or received).
    pub at: u64,
    /// Authenticated sender timestamp from the encrypted payload.
    pub sent_at: u64,
    pub from: AccountId,
    pub from_label: String,
    pub to: Option<AccountId>,
    pub group: Option<GroupId>,
    pub text: String,
    pub warning: Option<String>,
    pub outgoing: bool,
    pub file: Option<FileView>,
}

#[derive(Clone)]
pub struct FileView {
    pub attachment: MsgId,
    pub name: String,
    pub size: u64,
}

#[derive(Clone)]
pub struct AdminView {
    pub relay: String,
    pub initialized: Option<bool>,
    pub logged_in: bool,
    pub accounts: Vec<AdminAccountView>,
}

#[derive(Clone)]
pub struct AdminAccountView {
    pub uid: AccountId,
    pub tier: String,
    pub created_at: u64,
}

/// Messages can arrive out of order and a delayed inbound message must still be
/// shown before messages that were authored after it. Sort by the authenticated
/// sender timestamp; `at` is only a stable tie-breaker for same-second messages.
fn sort_history(history: &mut [HistoryView]) {
    history.sort_by_key(|entry| (entry.sent_at, entry.at));
}

pub fn spawn(events: Sender<Event>) -> Sender<Command> {
    let (commands, incoming) = std::sync::mpsc::channel();
    thread::Builder::new()
        .name("parachat-gui-worker".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(err) => {
                    let _ = events.send(Event::Error(format!("start async runtime: {err}")));
                    return;
                }
            };
            let mut worker = Worker {
                commands: incoming,
                events,
                runtime,
                client: None,
                admin: AdminSession::default(),
            };
            worker.run();
        })
        .expect("spawn GUI worker thread");
    commands
}

struct Worker {
    commands: Receiver<Command>,
    events: Sender<Event>,
    runtime: tokio::runtime::Runtime,
    client: Option<Client>,
    admin: AdminSession,
}

#[derive(Default)]
struct AdminSession {
    relay: String,
    token: Option<String>,
    initialized: Option<bool>,
    accounts: Vec<AdminAccountView>,
    /// Relay capability flag; false until `/v1/info` confirms tiers are on.
    tiers_enabled: bool,
}

impl AdminSession {
    fn view(&self) -> AdminView {
        AdminView {
            relay: self.relay.clone(),
            initialized: self.initialized,
            logged_in: self.token.is_some(),
            accounts: self.accounts.clone(),
        }
    }

    fn relay_client(&mut self, relay: &str) -> parachat_client::api::Relay {
        self.relay = relay.trim_end_matches('/').to_string();
        parachat_client::api::Relay::new(self.relay.clone())
    }
}

impl Worker {
    fn run(&mut self) {
        while let Ok(command) = self.commands.recv() {
            let _ = self.events.send(Event::Busy(true));
            let result = {
                let events = self.events.clone();
                self.runtime
                    .block_on(handle(&mut self.client, &mut self.admin, events, command))
            };
            match result {
                Ok(Some(note)) if !note.trim().is_empty() => {
                    let _ = self.events.send(Event::Info(note));
                }
                Ok(_) => {}
                Err(err) => {
                    let _ = self.events.send(Event::Error(format!("{err:#}")));
                }
            }
            let _ = self.events.send(Event::Admin(Box::new(self.admin.view())));
            match self.client.as_ref() {
                Some(client) => match snapshot(client, self.admin.tiers_enabled) {
                    Ok(snapshot) => {
                        let _ = self.events.send(Event::Snapshot(Box::new(snapshot)));
                    }
                    Err(err) => {
                        let _ = self.events.send(Event::Error(format!("{err:#}")));
                    }
                },
                None => {
                    let _ = self.events.send(Event::Locked);
                }
            }
            let _ = self.events.send(Event::Busy(false));
        }
    }
}

/// Ask the relay whether storage tiers are enabled. Self-hosted relays answer
/// false and the UI then hides all Standard/Premium controls.
async fn refresh_capabilities(admin: &mut AdminSession, client: &Client) {
    match client.relay.info().await {
        Ok(info) => admin.tiers_enabled = info.tiers_enabled,
        Err(err) => {
            admin.tiers_enabled = false;
            tracing::warn!(error = %err, "could not read relay capabilities");
        }
    }
}

async fn handle(
    slot: &mut Option<Client>,
    admin: &mut AdminSession,
    events: Sender<Event>,
    command: Command,
) -> anyhow::Result<Option<String>> {
    match command {
        Command::Open {
            profile,
            server,
            data_dir,
            passphrase,
        } => {
            let passphrase = passphrase_bytes(passphrase)?;
            let mut client = Client::open(&profile, &data_dir, passphrase)?;
            client.set_server(&server)?;
            if let Err(err) = app::refresh_tier(&mut client).await {
                tracing::warn!(error = %err, "tier refresh failed; keeping stored tier");
            }
            admin.relay = client.state.server.clone();
            refresh_capabilities(admin, &client).await;
            let note = if client.epoch_skipped > 0 {
                format!(
                    "Opened '{}' on {}. Advanced {} hourly epoch(s) since last use.",
                    client.state.profile, client.state.server, client.epoch_skipped
                )
            } else {
                format!(
                    "Opened '{}' on {}.",
                    client.state.profile, client.state.server
                )
            };
            *slot = Some(client);
            Ok(Some(note))
        }
        Command::Init {
            profile,
            server,
            data_dir,
            passphrase,
        } => {
            let passphrase = passphrase_bytes(passphrase)?;
            let client = app::init(
                InitOptions {
                    profile: profile.clone(),
                    server,
                },
                &data_dir,
                passphrase,
            )
            .await?;
            admin.relay = client.state.server.clone();
            refresh_capabilities(admin, &client).await;
            *slot = Some(client);
            Ok(Some(format!(
                "Created profile '{profile}'. Share your UID, verify in person, then chat. \
                     Your passphrase is never stored."
            )))
        }
        Command::Restore {
            profile,
            server,
            uid,
            recovery_key,
            data_dir,
            passphrase,
        } => {
            let passphrase = passphrase_bytes(passphrase)?;
            let uid = parse_account(&uid)?;
            let client = app::restore_from_recovery(
                &data_dir,
                &profile,
                &uid,
                &recovery_key,
                &server,
                passphrase,
            )
            .await?;
            admin.relay = client.state.server.clone();
            refresh_capabilities(admin, &client).await;
            *slot = Some(client);
            Ok(Some(format!(
                "Restored '{profile}' from the encrypted relay backup. Rotate your PIN and \
                 save the recovery key again."
            )))
        }
        Command::Link {
            profile,
            server,
            code,
            key,
            data_dir,
            passphrase,
        } => {
            let passphrase = passphrase_bytes(passphrase)?;
            let client =
                app::import_device_link(&data_dir, &profile, &code, &key, &server, passphrase)
                    .await?;
            admin.relay = client.state.server.clone();
            refresh_capabilities(admin, &client).await;
            *slot = Some(client);
            Ok(Some(format!(
                "Linked '{profile}' as a new device of this account. It has its own mailbox \
                 and credential, shares your verified contacts, and receives copies of \
                 messages sent on your other devices. The account recovery backup was not \
                 changed."
            )))
        }
        Command::ExportLink => {
            let client = current(slot)?;
            let exported = app::export_device_link(client)?;
            // Secrets go to the dedicated Identity panel, never the log.
            let _ = events.send(Event::LinkGenerated {
                code: exported.code,
                key: exported.key,
            });
            Ok(Some(
                "Generated a one-time device link code. It is shown in Identity → \
                 Device link — copy the code and the key, then clear them from the screen."
                    .into(),
            ))
        }
        Command::ListDevices => {
            let client = current(slot)?;
            let devices = devices_view(client).await;
            let _ = events.send(Event::Devices(devices));
            Ok(None)
        }
        Command::UnlinkDevice { device_id } => {
            let device_id: parachat_proto::DeviceId = device_id
                .trim()
                .parse()
                .map_err(|err| anyhow::anyhow!("invalid device id: {err}"))?;
            let client = current(slot)?;
            app::unlink_device(client, &device_id).await?;
            let devices = devices_view(client).await;
            let _ = events.send(Event::Devices(devices));
            Ok(Some(format!(
                "Device {device_id} revoked. Its credential and queued mail are gone; \
                 other devices are unaffected."
            )))
        }
        Command::Refresh => {
            let client = current(slot)?;
            app::refresh_bundle(client).await?;
            client.save()?;
            Ok(Some(
                "Published a fresh signed bundle and one-time keys.".into(),
            ))
        }
        Command::Receive => {
            let client = current(slot)?;
            let received = app::recv(client).await?;
            if let Err(err) = app::refresh_tier(client).await {
                tracing::warn!(error = %err, "tier refresh failed; keeping stored tier");
            }
            let mut note = Vec::new();
            if received.messages.is_empty() {
                note.push("No new messages.".to_string());
            } else {
                note.extend(received.messages);
            }
            if received.locked > 0 {
                note.push(format!(
                    "{} message(s) locked pending verification or a group key.",
                    received.locked
                ));
            }
            if received.invalid > 0 {
                note.push(format!(
                    "{} message(s) failed authentication and were not acknowledged.",
                    received.invalid
                ));
            }
            Ok(Some(note.join("\n")))
        }
        Command::AddContact { uid, alias } => {
            let uid = parse_account(&uid)?;
            let alias = trim_option(alias);
            let client = current(slot)?;
            let contact = app::fetch_contact_bundle(client, &uid, alias).await?;
            Ok(Some(format!(
                "Added {}. Compare the SAS in person, then confirm it.\nSAS: {}",
                contact.account, contact.sas
            )))
        }
        Command::RefreshContact { uid } => {
            let uid = parse_account(&uid)?;
            let client = current(slot)?;
            let contact = app::fetch_contact_bundle(client, &uid, None).await?;
            Ok(Some(format!(
                "Refreshed {} ({} device(s)).\nSAS: {}",
                contact.account,
                contact.devices.len(),
                contact.sas
            )))
        }
        Command::VerifyContact { uid, code } => {
            let uid = parse_account(&uid)?;
            let client = current(slot)?;
            let unlocked = app::contact_confirm(client, &uid, &code)?;
            let mut note = format!("{uid} is now VERIFIED.");
            if !unlocked.is_empty() {
                note.push('\n');
                note.push_str(&unlocked.join("\n"));
            }
            Ok(Some(note))
        }
        Command::SendDirect { uid, text } => {
            let uid = parse_account(&uid)?;
            let client = current(slot)?;
            let devices = app::send_text(client, &uid, &text).await?;
            Ok(Some(format!("Sent to {devices} device(s).")))
        }
        Command::SendFile { uid, path, caption } => {
            let uid = parse_account(&uid)?;
            if path.trim().is_empty() {
                anyhow::bail!("file path is empty");
            }
            let client = current(slot)?;
            let devices =
                app::send_file(client, &uid, std::path::Path::new(path.trim()), &caption).await?;
            Ok(Some(format!("Sent file to {devices} device(s).")))
        }
        Command::SaveFile { attachment, out } => {
            let attachment: MsgId = attachment
                .trim()
                .parse()
                .map_err(|err| anyhow::anyhow!("invalid attachment id: {err}"))?;
            if out.trim().is_empty() {
                anyhow::bail!("destination path is empty");
            }
            let client = current(slot)?;
            let saved =
                app::save_attachment(client, &attachment, std::path::Path::new(out.trim())).await?;
            Ok(Some(format!("Saved attachment to {}.", saved.display())))
        }
        Command::RotatePin { new_pin } => {
            let client = current(slot)?;
            client.rotate_pin(passphrase_bytes(new_pin)?)?;
            Ok(Some(
                "PIN rotated. The local state is re-encrypted under the new PIN.".into(),
            ))
        }
        Command::PublishRecovery => {
            let client = current(slot)?;
            app::publish_recovery(client).await?;
            Ok(Some(
                "Encrypted recovery backup published to the relay.".into(),
            ))
        }
        Command::CreateGroup { name, members } => {
            let name = name.trim();
            if name.is_empty() {
                anyhow::bail!("group name is empty");
            }
            let mut ids = Vec::new();
            for part in split_uids(&members) {
                ids.push(parse_account(part)?);
            }
            let client = current(slot)?;
            let group = app::group_create(client, name, &ids).await?;
            Ok(Some(format!(
                "Group '{}' created with {} member(s).",
                group.name,
                group.members.len()
            )))
        }
        Command::SendGroup { name, text } => {
            let client = current(slot)?;
            let devices = app::group_send(client, &name, &text).await?;
            Ok(Some(format!("Sent to {devices} device(s).")))
        }
        Command::SendGroupFile {
            name,
            path,
            caption,
        } => {
            if path.trim().is_empty() {
                anyhow::bail!("file path is empty");
            }
            let client = current(slot)?;
            let devices =
                app::group_send_file(client, &name, std::path::Path::new(path.trim()), &caption)
                    .await?;
            Ok(Some(format!("Sent file to {devices} device(s).")))
        }
        Command::AddGroupMember { group, uid } => {
            let uid = parse_account(&uid)?;
            let client = current(slot)?;
            let notes = app::group_add(client, &group, &uid).await?;
            Ok(Some(join_notes(notes)))
        }
        Command::RemoveGroupMember { group, uid } => {
            let uid = parse_account(&uid)?;
            let client = current(slot)?;
            let notes = app::group_remove(client, &group, &uid).await?;
            Ok(Some(join_notes(notes)))
        }
        Command::DeleteContact { uid } => {
            let uid = parse_account(&uid)?;
            let client = current(slot)?;
            let removed = app::contact_delete(client, &uid)?;
            Ok(Some(format!(
                "Deleted contact {uid} and {removed} local 1:1 message(s). \
                 The other person's profile and the relay are unchanged."
            )))
        }
        Command::LeaveGroup { group } => {
            let client = current(slot)?;
            let removed = app::group_leave(client, &group)?;
            Ok(Some(format!(
                "Left group '{group}' and removed {removed} local message(s). \
                 No leave message is sent; the creator still lists this UID until they remove it."
            )))
        }
        Command::AdminStatus { relay } => {
            let client = admin.relay_client(&relay);
            let status = client.admin_status().await?;
            if let Ok(info) = client.info().await {
                admin.tiers_enabled = info.tiers_enabled;
            }
            admin.initialized = Some(status.initialized);
            admin.token = None;
            admin.accounts.clear();
            Ok(Some(if status.initialized {
                format!("Relay {} has an Admin account.", admin.relay)
            } else {
                format!(
                    "Relay {} has no Admin account yet. Set a password to create it.",
                    admin.relay
                )
            }))
        }
        Command::AdminSetup { relay, password } => {
            if password.len() < 8 {
                anyhow::bail!("Admin password must be at least 8 characters");
            }
            let client = admin.relay_client(&relay);
            let session = client.admin_setup(&password).await?;
            admin.token = Some(session.token);
            admin.initialized = Some(true);
            let accounts = client
                .admin_accounts(admin.token.as_deref().unwrap_or_default())
                .await?;
            admin.accounts = to_admin_accounts(accounts.accounts);
            Ok(Some("Admin password set and session opened.".into()))
        }
        Command::AdminLogin { relay, password } => {
            let client = admin.relay_client(&relay);
            let session = client.admin_login(&password).await?;
            admin.token = Some(session.token);
            admin.initialized = Some(true);
            let accounts = client
                .admin_accounts(admin.token.as_deref().unwrap_or_default())
                .await?;
            admin.accounts = to_admin_accounts(accounts.accounts);
            Ok(Some(format!(
                "Admin session opened on {}. {} account(s).",
                admin.relay,
                admin.accounts.len()
            )))
        }
        Command::AdminAccounts => {
            let client = parachat_client::api::Relay::new(admin.relay.clone());
            let token = admin
                .token
                .clone()
                .ok_or_else(|| anyhow::anyhow!("not logged in as Admin"))?;
            let accounts = client.admin_accounts(&token).await?;
            admin.accounts = to_admin_accounts(accounts.accounts);
            Ok(Some(format!("{} account(s).", admin.accounts.len())))
        }
        Command::AdminSetTier { uid, tier } => {
            let uid = parse_account(&uid)?;
            let tier: Tier = tier
                .parse()
                .map_err(|_| anyhow::anyhow!("tier must be 'standard' or 'premium'"))?;
            let client = parachat_client::api::Relay::new(admin.relay.clone());
            let token = admin
                .token
                .clone()
                .ok_or_else(|| anyhow::anyhow!("not logged in as Admin"))?;
            let result = client.admin_set_tier(&token, &uid, tier).await?;
            if !result.updated {
                anyhow::bail!("no account with UID {uid} on this relay");
            }
            let accounts = client.admin_accounts(&token).await?;
            admin.accounts = to_admin_accounts(accounts.accounts);
            Ok(Some(format!("{uid} is now {tier}.")))
        }
        Command::Lock => {
            *slot = None;
            Ok(Some(
                "Locked. The passphrase and decrypted keys were cleared.".into(),
            ))
        }
    }
}

fn current(slot: &mut Option<Client>) -> anyhow::Result<&mut Client> {
    slot.as_mut()
        .ok_or_else(|| anyhow::anyhow!("no profile is open"))
}

fn passphrase_bytes(passphrase: String) -> anyhow::Result<Vec<u8>> {
    if passphrase.len() < 8 {
        anyhow::bail!("passphrase must be at least 8 characters");
    }
    Ok(passphrase.into_bytes())
}

fn parse_account(value: &str) -> anyhow::Result<AccountId> {
    let value = value.trim();
    if value.is_empty() {
        anyhow::bail!("UID is empty");
    }
    value
        .parse()
        .map_err(|err| anyhow::anyhow!("invalid UID '{value}': {err}"))
}

fn split_uids(value: &str) -> Vec<&str> {
    value
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|part| !part.is_empty())
        .collect()
}

fn trim_option(value: String) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn join_notes(notes: Vec<String>) -> String {
    if notes.is_empty() {
        "Done.".to_string()
    } else {
        notes.join("\n")
    }
}

fn to_admin_accounts(accounts: Vec<parachat_proto::AdminAccount>) -> Vec<AdminAccountView> {
    accounts
        .into_iter()
        .map(|account| AdminAccountView {
            uid: account.uid,
            tier: account.tier.to_string(),
            created_at: account.created_at,
        })
        .collect()
}

/// Linked-device registrations from the relay, tagged so the UI can mark
/// (and refuse to unlink) the device this profile is running on.
async fn devices_view(client: &Client) -> Vec<DeviceView> {
    match app::list_devices(client).await {
        Ok(devices) => devices
            .into_iter()
            .map(|device| DeviceView {
                this_device: device.device_id == client.state.device_id,
                device_id: device.device_id.to_hex(),
                mailbox: device.mailbox.to_hex(),
                created_at: device.created_at,
            })
            .collect(),
        Err(err) => {
            tracing::warn!(error = %err, "could not list linked devices");
            Vec::new()
        }
    }
}

fn snapshot(client: &Client, tiers_enabled: bool) -> anyhow::Result<Snapshot> {
    let (account, master, mailbox, tier) = app::whoami(client);

    let mut contacts: Vec<ContactView> = client
        .state
        .contacts
        .values()
        .map(|contact| ContactView {
            account: contact.account,
            label: if contact.alias.is_empty() {
                app::short_id(&contact.account)
            } else {
                contact.alias.clone()
            },
            verified: contact.verified,
            sas: contact.sas.clone(),
            master: contact.master_pub.to_hex(),
            devices: contact.devices.len(),
        })
        .collect();
    contacts.sort_by_key(|contact| (contact.label.to_lowercase(), contact.account));

    let mut groups: Vec<GroupView> = client
        .state
        .groups
        .values()
        .map(|group| GroupView {
            id: group.id,
            name: group.name.clone(),
            creator: group.creator,
            is_creator: group.creator == account,
            members: group
                .members
                .iter()
                .map(|member| MemberView {
                    account: *member,
                    label: if *member == account {
                        "You".to_string()
                    } else {
                        app::display_name(client, member)
                    },
                    verified: *member == account
                        || client
                            .state
                            .contacts
                            .get(member)
                            .is_some_and(|contact| contact.verified),
                    is_creator: *member == group.creator,
                })
                .collect(),
        })
        .collect();
    groups.sort_by_key(|group| group.name.to_lowercase());

    let mut history: Vec<HistoryView> = client
        .state
        .history
        .iter()
        .map(|entry| HistoryView {
            at: entry.at,
            sent_at: entry.sent_at,
            from: entry.from,
            from_label: if entry.from == account {
                "You".to_string()
            } else {
                app::display_name(client, &entry.from)
            },
            to: entry.to,
            group: entry.group,
            text: entry.text.clone(),
            warning: entry.warning.clone(),
            outgoing: entry.from == account,
            file: entry.file.as_ref().map(|file| FileView {
                attachment: file.attachment,
                name: file.name.clone(),
                size: file.size,
            }),
        })
        .collect();
    sort_history(&mut history);
    if history.len() > 1000 {
        history.drain(0..history.len() - 1000);
    }

    Ok(Snapshot {
        profile: client.state.profile.clone(),
        server: client.state.server.clone(),
        account,
        device: client.state.device_id.to_hex(),
        master,
        mailbox,
        tier: tier.to_string(),
        tiers_enabled,
        state_file: client
            .state_file()
            .map(|path| path.display().to_string())
            .unwrap_or_default(),
        epoch_skipped: client.epoch_skipped,
        pending: client.state.pending.len(),
        pin_rotation_due: client.pin_rotation_due,
        recovery_key: client.state.recovery_key.to_hex(),
        recovery_published_at: client.state.recovery_published_at,
        contacts,
        groups,
        history,
    })
}

#[cfg(test)]
mod tests {
    use super::{sort_history, HistoryView};
    use parachat_proto::AccountId;

    fn entry(sent_at: u64, at: u64, text: &str) -> HistoryView {
        HistoryView {
            at,
            sent_at,
            from: AccountId::default(),
            from_label: "peer".into(),
            to: Some(AccountId::default()),
            group: None,
            text: text.into(),
            warning: None,
            outgoing: false,
            file: None,
        }
    }

    #[test]
    fn delayed_message_is_sorted_before_later_authored_message() {
        // Arrival order: Bob's later reply first, then Alice's earlier message.
        let mut history = vec![entry(200, 10, "reply"), entry(100, 20, "original")];
        sort_history(&mut history);
        let texts: Vec<&str> = history.iter().map(|entry| entry.text.as_str()).collect();
        assert_eq!(texts, ["original", "reply"]);
    }

    #[test]
    fn same_second_messages_use_local_record_time_as_tie_breaker() {
        let mut history = vec![entry(100, 20, "second"), entry(100, 10, "first")];
        sort_history(&mut history);
        let texts: Vec<&str> = history.iter().map(|entry| entry.text.as_str()).collect();
        assert_eq!(texts, ["first", "second"]);
    }
}

//! ParaChat mobile core: a JSON dispatch layer over `parachat-client`.
//!
//! The Android app reaches this code through JNI and the iOS app through a
//! small C ABI (`pm_new` / `pm_call` / `pm_free`); both funnel into
//! [`dispatch`], so the protocol, PIN policy, panic wipe, sealed sender and
//! multi-device logic are exactly the audited desktop implementations.
//! One `Core` holds at most one unlocked profile. Every call returns a JSON
//! envelope: `{"ok": true, "data": ...}` or `{"ok": false, "error": "..."}`.
//! Async client operations run on a shared multi-threaded Tokio runtime;
//! callers must invoke from a background thread (Kotlin coroutine IO /
//! Swift detached task), never the UI thread.

use anyhow::{bail, Context, Result};
use parachat_client::api::Relay;
use parachat_client::app::{self, InitOptions};
use parachat_client::state::Client;
use parachat_proto::{AccountId, DeviceId, MsgId, Tier};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::OnceLock;

pub struct Core {
    client: Option<Client>,
    /// Relay Admin session token (kept core-side only, never returned to UI).
    admin_token: Option<String>,
    /// Serializes C-ABI calls: pm_call requires exclusive access to the
    /// Client behind the raw pointer. Callers that already serialize (JNI
    /// via Kotlin's synchronized block) are unaffected.
    call_lock: std::sync::Arc<std::sync::Mutex<()>>,
}

impl Core {
    pub fn new() -> Self {
        Self {
            client: None,
            admin_token: None,
            call_lock: std::sync::Arc::new(std::sync::Mutex::new(())),
        }
    }
}

impl Default for Core {
    fn default() -> Self {
        Self::new()
    }
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    runtime().block_on(future)
}

fn current(core: &mut Core) -> Result<&mut Client> {
    core.client
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("no profile is open; unlock or create one first"))
}

#[derive(Serialize)]
struct AccountInfo {
    profile: String,
    server: String,
    account: String,
    master_pub: String,
    mailbox: String,
    device_id: String,
    tier: String,
    pin_rotation_due: bool,
    recovery_key: String,
    recovery_published_at: u64,
}

fn account_info(client: &Client) -> AccountInfo {
    AccountInfo {
        profile: client.state.profile.clone(),
        server: client.state.server.clone(),
        account: client.state.account.to_hex(),
        master_pub: client.state.master_pub.to_hex(),
        mailbox: client.state.mailbox.to_hex(),
        device_id: client.state.device_id.to_hex(),
        tier: client.state.tier.to_string(),
        pin_rotation_due: client.pin_rotation_due,
        recovery_key: client.state.recovery_key.to_hex(),
        recovery_published_at: client.state.recovery_published_at,
    }
}

#[derive(Serialize)]
struct ContactInfo {
    account: String,
    alias: String,
    verified: bool,
    sas: String,
    master_pub: String,
    devices: usize,
}

fn contact_info(contact: &parachat_client::state::Contact) -> ContactInfo {
    ContactInfo {
        account: contact.account.to_hex(),
        alias: contact.alias.clone(),
        verified: contact.verified,
        sas: contact.sas.clone(),
        master_pub: contact.master_pub.to_hex(),
        devices: contact.devices.len(),
    }
}

#[derive(Serialize)]
struct GroupInfo {
    id: String,
    name: String,
    creator: String,
    is_creator: bool,
    members: Vec<String>,
}

fn group_info(client: &Client, group: &parachat_client::state::Group) -> GroupInfo {
    GroupInfo {
        id: group.id.to_hex(),
        name: group.name.clone(),
        creator: group.creator.to_hex(),
        is_creator: group.creator == client.state.account,
        members: group.members.iter().map(|m| m.to_hex()).collect(),
    }
}

#[derive(Serialize)]
struct HistoryInfo {
    at: u64,
    sent_at: u64,
    from: String,
    to: Option<String>,
    group: Option<String>,
    text: String,
    outgoing: bool,
    warning: Option<String>,
    file_name: Option<String>,
    file_size: Option<u64>,
    file_attachment: Option<String>,
}

fn req_str<'a>(req: &'a Value, key: &str) -> Result<&'a str> {
    req.get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("missing or invalid '{key}'"))
}

fn req_opt_str<'a>(req: &'a Value, key: &str) -> Option<&'a str> {
    req.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn parse_account(text: &str) -> Result<AccountId> {
    text.trim()
        .parse()
        .with_context(|| format!("invalid account UID '{text}'"))
}

fn parse_device(text: &str) -> Result<DeviceId> {
    text.trim()
        .parse()
        .with_context(|| format!("invalid device id '{text}'"))
}

/// Run one request against `core`. Always returns a JSON envelope string.
pub fn dispatch(core: &mut Core, method: &str, request_json: &str) -> String {
    let envelope = (|| -> Result<Value> {
        let req: Value = if request_json.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(request_json).context("request is not valid JSON")?
        };
        handle(core, method, &req)
    })();
    match envelope {
        Ok(data) => json!({ "ok": true, "data": data }).to_string(),
        Err(err) => json!({ "ok": false, "error": format!("{err:#}") }).to_string(),
    }
}

fn handle(core: &mut Core, method: &str, req: &Value) -> Result<Value> {
    match method {
        "init" => {
            let profile = req_str(req, "profile")?.to_string();
            let data_dir = PathBuf::from(req_str(req, "data_dir")?);
            let server = req_str(req, "server")?.to_string();
            let pin = req_str(req, "pin")?.to_string();
            let client = block_on(app::init(
                InitOptions { profile, server },
                &data_dir,
                pin.into_bytes(),
            ))?;
            let info = account_info(&client);
            core.client = Some(client);
            Ok(json!(info))
        }
        "open" => {
            let profile = req_str(req, "profile")?.to_string();
            let data_dir = PathBuf::from(req_str(req, "data_dir")?);
            let pin = req_str(req, "pin")?.to_string();
            let mut client = Client::open(&profile, &data_dir, pin.into_bytes())?;
            if let Some(server) = req_opt_str(req, "server") {
                client.set_server(server)?;
            }
            if let Err(err) = block_on(app::refresh_tier(&mut client)) {
                tracing::warn!(error = %err, "tier refresh failed; keeping stored tier");
            }
            let info = account_info(&client);
            core.client = Some(client);
            Ok(json!(info))
        }
        "lock" => {
            core.client = None;
            Ok(json!({}))
        }
        "whoami" => Ok(json!(account_info(current(core)?))),
        "rotate_pin" => {
            let new_pin = req_str(req, "new_pin")?.to_string();
            current(core)?.rotate_pin(new_pin.into_bytes())?;
            Ok(json!(account_info(current(core)?)))
        }
        "add_contact" => {
            let uid = parse_account(req_str(req, "uid")?)?;
            let alias = req_opt_str(req, "alias").map(str::to_string);
            let client = current(core)?;
            let contact = block_on(app::fetch_contact_bundle(client, &uid, alias))?;
            Ok(json!(contact_info(&contact)))
        }
        "list_contacts" => {
            let client = current(core)?;
            let mut contacts: Vec<ContactInfo> =
                client.state.contacts.values().map(contact_info).collect();
            contacts.sort_by(|a, b| {
                a.alias
                    .to_lowercase()
                    .cmp(&b.alias.to_lowercase())
                    .then_with(|| a.account.cmp(&b.account))
            });
            Ok(json!(contacts))
        }
        "verify_contact" => {
            let uid = parse_account(req_str(req, "uid")?)?;
            let code = req_str(req, "code")?.to_string();
            let client = current(core)?;
            let unlocked = app::contact_confirm(client, &uid, &code)?;
            Ok(json!({ "unlocked": unlocked }))
        }
        "delete_contact" => {
            let uid = parse_account(req_str(req, "uid")?)?;
            let client = current(core)?;
            let removed = app::contact_delete(client, &uid)?;
            Ok(json!({ "removed": removed }))
        }
        "send_text" => {
            let uid = parse_account(req_str(req, "uid")?)?;
            let text = req_str(req, "text")?.to_string();
            let client = current(core)?;
            let sent = block_on(app::send_text(client, &uid, &text))?;
            Ok(json!({ "sent": sent }))
        }
        "send_file" => {
            let uid = parse_account(req_str(req, "uid")?)?;
            let path = PathBuf::from(req_str(req, "path")?);
            let caption = req_str(req, "caption").unwrap_or("").to_string();
            let client = current(core)?;
            let sent = block_on(app::send_file(client, &uid, &path, &caption))?;
            Ok(json!({ "sent": sent }))
        }
        "group_send_file" => {
            let name = req_str(req, "name")?.to_string();
            let path = PathBuf::from(req_str(req, "path")?);
            let caption = req_str(req, "caption").unwrap_or("").to_string();
            let client = current(core)?;
            let sent = block_on(app::group_send_file(client, &name, &path, &caption))?;
            Ok(json!({ "sent": sent }))
        }
        "save_attachment" => {
            let attachment_text = req_str(req, "attachment")?.trim().to_string();
            let attachment: MsgId = attachment_text
                .parse()
                .with_context(|| format!("invalid attachment id '{attachment_text}'"))?;
            let destination = PathBuf::from(req_str(req, "destination")?);
            let client = current(core)?;
            let saved = block_on(app::save_attachment(client, &attachment, &destination))?;
            Ok(json!({ "path": saved.to_string_lossy() }))
        }
        "recv" => {
            let client = current(core)?;
            let received = block_on(app::recv(client))?;
            Ok(json!({
                "messages": received.messages,
                "locked": received.locked,
                "invalid": received.invalid,
            }))
        }
        "history" => {
            let client = current(core)?;
            let me = client.state.account;
            let entries: Vec<HistoryInfo> = client
                .state
                .history
                .iter()
                .map(|entry| HistoryInfo {
                    at: entry.at,
                    sent_at: entry.sent_at,
                    from: entry.from.to_hex(),
                    to: entry.to.map(|to| to.to_hex()),
                    group: entry.group.map(|g| g.to_hex()),
                    text: entry.text.clone(),
                    outgoing: entry.from == me,
                    warning: entry.warning.clone(),
                    file_name: entry.file.as_ref().map(|f| f.name.clone()),
                    file_size: entry.file.as_ref().map(|f| f.size),
                    file_attachment: entry.file.as_ref().map(|f| f.attachment.to_hex()),
                })
                .collect();
            Ok(json!(entries))
        }
        "create_group" => {
            let name = req_str(req, "name")?.to_string();
            let members: Vec<AccountId> = req
                .get("members")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(parse_account)
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default();
            let client = current(core)?;
            let group = block_on(app::group_create(client, &name, &members))?;
            let client = current(core)?;
            let stored = client
                .state
                .groups
                .get(&group.id)
                .expect("created group is stored");
            Ok(json!(group_info(client, stored)))
        }
        "list_groups" => {
            let client = current(core)?;
            let mut groups: Vec<GroupInfo> = client
                .state
                .groups
                .values()
                .map(|group| group_info(client, group))
                .collect();
            groups.sort_by_key(|group| group.name.to_lowercase());
            Ok(json!(groups))
        }
        "group_send" => {
            let name = req_str(req, "name")?.to_string();
            let text = req_str(req, "text")?.to_string();
            let client = current(core)?;
            let sent = block_on(app::group_send(client, &name, &text))?;
            Ok(json!({ "sent": sent }))
        }
        "group_leave" => {
            let name = req_str(req, "name")?.to_string();
            let client = current(core)?;
            let removed = app::group_leave(client, &name)?;
            Ok(json!({ "removed": removed }))
        }
        "export_link" => {
            let client = current(core)?;
            let exported = app::export_device_link(client)?;
            Ok(json!({ "code": exported.code, "key": exported.key }))
        }
        "link_qr_parts" => {
            let code = req_str(req, "code")?.to_string();
            let key = req_str(req, "key")?.to_string();
            let parts = app::device_link_qr_parts(&code, &key);
            Ok(json!({
                "sid": parts.sid,
                "total": parts.parts.len(),
                "parts": parts.parts,
            }))
        }
        "import_link" => {
            if core.client.is_some() {
                bail!("a profile is already open; lock it before linking");
            }
            let profile = req_str(req, "profile")?.to_string();
            let data_dir = PathBuf::from(req_str(req, "data_dir")?);
            let server = req_str(req, "server")?.to_string();
            let code = req_str(req, "code")?.to_string();
            let key = req_str(req, "key")?.to_string();
            let pin = req_str(req, "pin")?.to_string();
            let client = block_on(app::import_device_link(
                &data_dir,
                &profile,
                &code,
                &key,
                &server,
                pin.into_bytes(),
            ))?;
            let info = account_info(&client);
            core.client = Some(client);
            Ok(json!(info))
        }
        "list_devices" => {
            let client = current(core)?;
            let me = client.state.device_id;
            let devices = block_on(app::list_devices(client))?;
            let views: Vec<Value> = devices
                .iter()
                .map(|d| {
                    json!({
                        "device_id": d.device_id.to_hex(),
                        "mailbox": d.mailbox.to_hex(),
                        "created_at": d.created_at,
                        "this_device": d.device_id == me,
                    })
                })
                .collect();
            Ok(json!(views))
        }
        "unlink_device" => {
            let device_id = parse_device(req_str(req, "device_id")?)?;
            let client = current(core)?;
            block_on(app::unlink_device(client, &device_id))?;
            Ok(json!({}))
        }
        "publish_recovery" => {
            let client = current(core)?;
            block_on(app::publish_recovery(client))?;
            Ok(json!(account_info(current(core)?)))
        }
        "admin_status" => {
            let relay = Relay::new(req_str(req, "relay")?.to_string());
            let status = block_on(relay.admin_status())?;
            let tiers_enabled = block_on(relay.info())
                .map(|info| info.tiers_enabled)
                .unwrap_or(false);
            Ok(json!({
                "initialized": status.initialized,
                "tiers_enabled": tiers_enabled,
                "logged_in": core.admin_token.is_some(),
            }))
        }
        "admin_setup" | "admin_login" => {
            let relay = Relay::new(req_str(req, "relay")?.to_string());
            let password = req_str(req, "password")?.to_string();
            let session = if method == "admin_setup" {
                block_on(relay.admin_setup(&password))?
            } else {
                block_on(relay.admin_login(&password))?
            };
            core.admin_token = Some(session.token);
            Ok(json!({ "logged_in": true, "expires_at": session.expires_at }))
        }
        "admin_accounts" => {
            let relay = Relay::new(req_str(req, "relay")?.to_string());
            let token = core
                .admin_token
                .clone()
                .ok_or_else(|| anyhow::anyhow!("not logged in as Admin"))?;
            let response = block_on(relay.admin_accounts(&token))?;
            let accounts: Vec<Value> = response
                .accounts
                .iter()
                .map(|a| {
                    json!({
                        "uid": a.uid.to_hex(),
                        "tier": a.tier.to_string(),
                        "created_at": a.created_at,
                    })
                })
                .collect();
            Ok(json!({ "accounts": accounts }))
        }
        "admin_set_tier" => {
            let relay = Relay::new(req_str(req, "relay")?.to_string());
            let uid = parse_account(req_str(req, "uid")?)?;
            let tier_text = req_str(req, "tier")?.trim().to_string();
            let tier: Tier = tier_text
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid tier '{tier_text}'"))?;
            let token = core
                .admin_token
                .clone()
                .ok_or_else(|| anyhow::anyhow!("not logged in as Admin"))?;
            let result = block_on(relay.admin_set_tier(&token, &uid, tier))?;
            Ok(json!({ "updated": result.updated }))
        }
        "admin_logout" => {
            core.admin_token = None;
            Ok(json!({ "logged_in": false }))
        }
        other => bail!("unknown method '{other}'"),
    }
}

// ---------------------------------------------------------------------------
// C ABI (iOS). The Swift side loads these three symbols through a module map.
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn pm_new() -> *mut Core {
    Box::into_raw(Box::new(Core::new()))
}

/// Free a core created by `pm_new`.
///
/// # Safety
/// `core` must be null or a pointer returned by `pm_new` that has not
/// been freed already, and no other thread may be calling `pm_call` on it.
#[no_mangle]
pub unsafe extern "C" fn pm_free(core: *mut Core) {
    if !core.is_null() {
        drop(unsafe { Box::from_raw(core) });
    }
}

/// Call `method` with a JSON request object. Returns a malloc'd JSON
/// envelope string owned by the caller; release it with `pm_free_string`.
///
/// # Safety
/// `core` must be a live handle from `pm_new` (or null, which yields an
/// error envelope), exclusive for the duration of the call. `method` and
/// `request_json` must be null or valid NUL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn pm_call(
    core: *mut Core,
    method: *const std::ffi::c_char,
    request_json: *const std::ffi::c_char,
) -> *mut std::ffi::c_char {
    let result = (|| -> String {
        if core.is_null() || method.is_null() || request_json.is_null() {
            return json!({ "ok": false, "error": "null argument" }).to_string();
        }
        let method = unsafe { std::ffi::CStr::from_ptr(method) }
            .to_str()
            .unwrap_or("");
        let request_json = unsafe { std::ffi::CStr::from_ptr(request_json) }
            .to_str()
            .unwrap_or("{}");
        let core = unsafe { &mut *core };
        let call_lock = core.call_lock.clone();
        let _guard = call_lock.lock().unwrap_or_else(|e| e.into_inner());
        dispatch(core, method, request_json)
    })();
    match std::ffi::CString::new(result) {
        Ok(cs) => cs.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Free a string returned by `pm_call`.
///
/// # Safety
/// `s` must be null or a pointer returned by `pm_call` that has not been
/// freed already.
#[no_mangle]
pub unsafe extern "C" fn pm_free_string(s: *mut std::ffi::c_char) {
    if !s.is_null() {
        drop(unsafe { std::ffi::CString::from_raw(s) });
    }
}

// ---------------------------------------------------------------------------
// JNI (Android). Declaring class: com.parachat.mobile.Native
// ---------------------------------------------------------------------------

#[cfg(target_os = "android")]
mod jni_bindings {
    use super::*;
    use jni::objects::{JObject, JString};
    use jni::sys::{jlong, jstring};
    use jni::JNIEnv;

    #[no_mangle]
    pub extern "system" fn Java_com_parachat_mobile_Native_newCore(
        _env: JNIEnv,
        _this: JObject,
    ) -> jlong {
        Box::into_raw(Box::new(Core::new())) as jlong
    }

    #[no_mangle]
    pub extern "system" fn Java_com_parachat_mobile_Native_freeCore(
        _env: JNIEnv,
        _this: JObject,
        core: jlong,
    ) {
        if core != 0 {
            drop(unsafe { Box::from_raw(core as *mut Core) });
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_parachat_mobile_Native_call(
        mut env: JNIEnv,
        _this: JObject,
        core: jlong,
        method: JString,
        request_json: JString,
    ) -> jstring {
        let result = (|| -> String {
            if core == 0 {
                return json!({ "ok": false, "error": "no core handle (newCore not called)" })
                    .to_string();
            }
            let method: String = match env.get_string(&method) {
                Ok(s) => s.to_string_lossy().into_owned(),
                Err(err) => {
                    return json!({ "ok": false, "error": format!("bad method string: {err}") })
                        .to_string()
                }
            };
            let request_json: String = match env.get_string(&request_json) {
                Ok(s) => s.to_string_lossy().into_owned(),
                Err(err) => {
                    return json!({ "ok": false, "error": format!("bad request string: {err}") })
                        .to_string()
                }
            };
            let core = unsafe { &mut *(core as *mut Core) };
            dispatch(core, &method, &request_json)
        })();
        match env.new_string(result) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(core: &mut Core, method: &str, req: Value) -> Value {
        let text = dispatch(core, method, &req.to_string());
        let envelope: Value = serde_json::from_str(&text).expect("envelope is JSON");
        assert_eq!(envelope["ok"], true, "call {method} failed: {envelope}");
        envelope["data"].clone()
    }

    #[test]
    fn dispatch_init_open_send_recv_roundtrip() {
        // Plain #[test]: dispatch() block_on()s its own runtime, which must
        // not be nested inside another Tokio runtime.
        let relay = runtime()
            .block_on(async { parachat_testkit::TestRelay::start().await })
            .expect("relay");
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().to_string_lossy().into_owned();
        let pin = "test-passphrase-1";

        // Two independent cores (two devices) on the same relay.
        let mut alice = Core::new();
        let info = call(
            &mut alice,
            "init",
            json!({ "profile": "alice", "data_dir": data_dir, "server": relay.url, "pin": pin }),
        );
        let alice_id = info["account"].as_str().expect("account").to_string();
        assert_eq!(info["profile"], "alice");

        let mut bob = Core::new();
        let bob_info = call(
            &mut bob,
            "init",
            json!({ "profile": "bob", "data_dir": data_dir, "server": relay.url, "pin": pin }),
        );
        let bob_id = bob_info["account"].as_str().expect("account").to_string();

        // Verify Alice<->Bob through the dispatch API.
        let bob_contact = call(
            &mut alice,
            "add_contact",
            json!({ "uid": bob_id, "alias": "Bob" }),
        );
        let sas = bob_contact["sas"].as_str().expect("sas").to_string();
        call(
            &mut alice,
            "verify_contact",
            json!({ "uid": bob_id, "code": sas }),
        );
        let alice_contact = call(
            &mut bob,
            "add_contact",
            json!({ "uid": alice_id, "alias": "Alice" }),
        );
        let sas2 = alice_contact["sas"].as_str().expect("sas");
        call(
            &mut bob,
            "verify_contact",
            json!({ "uid": alice_id, "code": sas2 }),
        );

        // Link a third core as Alice's second device via the JSON API. Done
        // after verification, so Bob's verified contact transfers with it.
        let link = call(&mut alice, "export_link", json!({}));
        let mut alice2 = Core::new();
        let info2 = call(
            &mut alice2,
            "import_link",
            json!({
                "profile": "alice-phone", "data_dir": data_dir, "server": relay.url,
                "code": link["code"], "key": link["key"], "pin": pin,
            }),
        );
        assert_eq!(info2["account"], alice_id);
        assert_ne!(info2["device_id"], info["device_id"]);

        // Bob -> both Alice devices.
        let sent = call(
            &mut bob,
            "send_text",
            json!({ "uid": alice_id, "text": "hello via ffi" }),
        );
        assert_eq!(sent["sent"], 2);
        for core in [&mut alice, &mut alice2] {
            let received = call(core, "recv", json!({}));
            let messages = received["messages"].as_array().expect("messages");
            assert!(
                messages
                    .iter()
                    .any(|m| m.as_str().is_some_and(|s| s.contains("hello via ffi"))),
                "recv result: {received:?}"
            );
            let history = call(core, "history", json!({}));
            assert!(history
                .as_array()
                .expect("history")
                .iter()
                .any(|e| e["text"] == "hello via ffi" && e["from"] == bob_id));
        }

        // Wrong PIN must fail the envelope, right PIN reopens.
        call(&mut alice, "lock", json!({}));
        let denied = dispatch(
            &mut alice,
            "open",
            &json!({ "profile": "alice", "data_dir": data_dir, "server": relay.url, "pin": "wrong-password" })
                .to_string(),
        );
        let denied: Value = serde_json::from_str(&denied).expect("envelope");
        assert_eq!(denied["ok"], false);
        let reopened = call(
            &mut alice,
            "open",
            json!({ "profile": "alice", "data_dir": data_dir, "server": relay.url, "pin": pin }),
        );
        assert_eq!(reopened["account"], alice_id);
    }

    #[test]
    fn dispatch_file_and_admin_roundtrip() {
        let relay = runtime()
            .block_on(async { parachat_testkit::TestRelay::start().await })
            .expect("relay");
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().to_string_lossy().into_owned();
        let pin = "test-passphrase-1";

        let mut alice = Core::new();
        let alice_info = call(
            &mut alice,
            "init",
            json!({ "profile": "alice", "data_dir": data_dir, "server": relay.url, "pin": pin }),
        );
        let alice_id = alice_info["account"].as_str().expect("account").to_string();
        let mut bob = Core::new();
        let bob_info = call(
            &mut bob,
            "init",
            json!({ "profile": "bob", "data_dir": data_dir, "server": relay.url, "pin": pin }),
        );
        let bob_id = bob_info["account"].as_str().expect("account").to_string();
        let bob_contact = call(
            &mut alice,
            "add_contact",
            json!({ "uid": bob_id, "alias": "Bob" }),
        );
        call(
            &mut alice,
            "verify_contact",
            json!({ "uid": bob_id, "code": bob_contact["sas"] }),
        );
        let alice_contact = call(
            &mut bob,
            "add_contact",
            json!({ "uid": alice_id, "alias": "Alice" }),
        );
        call(
            &mut bob,
            "verify_contact",
            json!({ "uid": alice_id, "code": alice_contact["sas"] }),
        );

        // File out on Alice, in on Bob, saved back out byte-identical.
        let src = dir.path().join("note.txt");
        std::fs::write(&src, b"hello file").expect("write fixture");
        let sent = call(
            &mut alice,
            "send_file",
            json!({ "uid": bob_id, "path": src.to_string_lossy(), "caption": "cap" }),
        );
        assert_eq!(sent["sent"], 1);
        let received = call(&mut bob, "recv", json!({}));
        assert!(received["messages"]
            .as_array()
            .expect("messages")
            .iter()
            .any(|m| m.as_str().is_some_and(|s| s.contains("[file] note.txt"))));
        let history = call(&mut bob, "history", json!({}));
        let attachment = history
            .as_array()
            .expect("history")
            .iter()
            .find_map(|e| e["file_attachment"].as_str())
            .expect("file attachment id")
            .to_string();
        let downloads = dir.path().join("downloads");
        let saved = call(
            &mut bob,
            "save_attachment",
            json!({ "attachment": attachment, "destination": downloads.to_string_lossy() }),
        );
        let saved_path = saved["path"].as_str().expect("saved path");
        assert_eq!(
            std::fs::read(saved_path).expect("read saved file"),
            b"hello file"
        );

        // Admin session: setup, list, upgrade Alice, logout revokes access.
        let mut admin = Core::new();
        let status = call(&mut admin, "admin_status", json!({ "relay": relay.url }));
        assert_eq!(status["initialized"], false);
        assert_eq!(status["tiers_enabled"], true);
        let login = call(
            &mut admin,
            "admin_setup",
            json!({ "relay": relay.url, "password": "admin-password-1" }),
        );
        assert_eq!(login["logged_in"], true);
        let before = call(&mut admin, "admin_accounts", json!({ "relay": relay.url }));
        let alice_row = before["accounts"]
            .as_array()
            .expect("accounts")
            .iter()
            .find(|a| a["uid"] == alice_id)
            .expect("alice listed");
        assert_eq!(alice_row["tier"], "standard");
        let updated = call(
            &mut admin,
            "admin_set_tier",
            json!({ "relay": relay.url, "uid": alice_id, "tier": "premium" }),
        );
        assert_eq!(updated["updated"], true);
        let after = call(&mut admin, "admin_accounts", json!({ "relay": relay.url }));
        assert_eq!(
            after["accounts"]
                .as_array()
                .expect("accounts")
                .iter()
                .find(|a| a["uid"] == alice_id)
                .expect("alice listed")["tier"],
            "premium"
        );
        call(&mut admin, "admin_logout", json!({}));
        let denied = dispatch(
            &mut admin,
            "admin_accounts",
            &json!({ "relay": relay.url }).to_string(),
        );
        let denied: Value = serde_json::from_str(&denied).expect("envelope");
        assert_eq!(denied["ok"], false);
    }
}

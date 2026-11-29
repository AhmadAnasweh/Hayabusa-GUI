//! Turns a parsed EVTX record into typed fields: entities (host, IP, user, logon session, process),
//! edges (who touched what, from one event), key events for narratives and linking, process records
//! for the tree. This is field mapping by event ID. It makes no judgement about maliciousness.

use crate::util::{clean_ip, host_key, is_empty_value, is_probable_broadcast, is_useful_ip};
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Clone, Debug, Serialize)]
pub struct NormEvent {
    pub uid: i64,
    pub file_id: i64,
    pub record_id: u64,
    pub ts: i64,
    pub computer: String,
    pub host: String,
    pub channel: String,
    pub provider: String,
    pub event_id: i64,
    /// EventData + UserData flattened to name -> value.
    pub data: Map<String, Value>,
}

fn attr<'a>(node: &'a Value, name: &str) -> Option<&'a Value> {
    node.get("#attributes").and_then(|a| a.get(name))
}
fn text_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Object(o) => o.get("#text").and_then(text_of),
        Value::Array(a) => Some(a.iter().filter_map(text_of).collect::<Vec<_>>().join(", ")),
        Value::Null => None,
    }
}

/// Build a NormEvent from the evtx crate's JSON (`{"Event": {"System": .., "EventData": ..}}`).
pub fn normalize(raw: &Value, file_id: i64, record_id: u64, ts: i64, path_host: Option<&str>) -> NormEvent {
    let ev = raw.get("Event").unwrap_or(raw);
    let sys = ev.get("System").cloned().unwrap_or(Value::Null);
    let computer = sys.get("Computer").and_then(text_of).unwrap_or_default();
    let channel = sys.get("Channel").and_then(text_of).unwrap_or_default();
    let provider = sys.get("Provider").and_then(|p| attr(p, "Name")).and_then(text_of).unwrap_or_default();
    let event_id = sys.get("EventID").and_then(text_of).and_then(|s| s.trim().parse().ok()).unwrap_or(-1);
    let mut data = Map::new();
    if let Some(ed) = ev.get("EventData") {
        flatten_into(ed, &mut data, 0);
    }
    if let Some(ud) = ev.get("UserData") {
        flatten_into(ud, &mut data, 0);
    }
    let host = if !computer.trim().is_empty() {
        host_key(&computer)
    } else {
        path_host.map(host_key).unwrap_or_else(|| "UNKNOWN".into())
    };
    NormEvent {
        uid: crate::util::make_uid(file_id, record_id),
        file_id,
        record_id,
        ts,
        computer,
        host,
        channel,
        provider,
        event_id,
        data,
    }
}

fn flatten_into(v: &Value, out: &mut Map<String, Value>, depth: usize) {
    match v {
        Value::Object(o) => {
            for (k, val) in o {
                if k == "#attributes" {
                    continue;
                }
                match val {
                    Value::Object(inner) if !inner.contains_key("#text") && depth < 4 => flatten_into(val, out, depth + 1),
                    _ => {
                        if k == "Data" || k == "#text" {
                            // Unnamed <Data> values: keep them as Data / Data[n].
                            out.entry("Data".to_string()).or_insert_with(|| val.clone());
                        } else {
                            out.entry(k.clone()).or_insert_with(|| match val {
                                Value::Object(inner) => inner.get("#text").cloned().unwrap_or(Value::Null),
                                o => o.clone(),
                            });
                        }
                    }
                }
            }
        }
        Value::Null => {}
        other => {
            out.entry("Data".to_string()).or_insert_with(|| other.clone());
        }
    }
}

/// Look a field up in flattened event data (case-insensitive fallback).
pub fn lookup(data: &Value, name: &str) -> Value {
    if let Some(v) = data.get(name) {
        return v.clone();
    }
    if let Some(o) = data.as_object() {
        for (k, v) in o {
            if k.eq_ignore_ascii_case(name) {
                return v.clone();
            }
        }
    }
    Value::Null
}

impl NormEvent {
    pub fn f(&self, k: &str) -> String {
        self.data.get(k).and_then(text_of).unwrap_or_default()
    }
    pub fn fv(&self, k: &str) -> Option<String> {
        let s = self.f(k);
        if is_empty_value(&s) { None } else { Some(s) }
    }
    pub fn is_security(&self) -> bool {
        self.channel.eq_ignore_ascii_case("Security")
    }
    pub fn is_sysmon(&self) -> bool {
        self.channel.eq_ignore_ascii_case("Microsoft-Windows-Sysmon/Operational")
    }
    pub fn text_blob(&self) -> String {
        let mut s = String::new();
        for (k, v) in &self.data {
            if let Some(t) = text_of(v) {
                s.push_str(k);
                s.push(' ');
                s.push_str(&t);
                s.push('\n');
            }
        }
        s
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq, Hash)]
pub struct EntRef {
    pub kind: &'static str,
    pub key: String,
    pub label: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct EdgeSpec {
    pub kind: String,
    pub src: EntRef,
    pub dst: EntRef,
    pub label: String,
    pub user: Option<String>,
    pub ip: Option<String>,
    pub logon_type: Option<String>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct KeyEvent {
    pub kind: String,
    pub user: Option<String>,
    pub ip: Option<String>,
    pub workstation: Option<String>,
    pub logon_type: Option<String>,
    pub logon_id: Option<String>,
    pub target_server: Option<String>,
    pub process_guid: Option<String>,
    pub image: Option<String>,
    pub cmdline: Option<String>,
    pub service: Option<String>,
    pub extra: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProcRec {
    pub pkey: String,
    pub guid: Option<String>,
    pub pid: Option<i64>,
    pub parent_key: Option<String>,
    pub parent_guid: Option<String>,
    pub ppid: Option<i64>,
    pub image: String,
    pub cmdline: String,
    pub parent_image: Option<String>,
    pub user: Option<String>,
    pub logon_id: Option<String>,
    pub integrity: Option<String>,
    pub hashes: Option<String>,
    pub source: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct NetConn {
    pub process_guid: Option<String>,
    pub image: Option<String>,
    pub src_ip: String,
    pub src_port: String,
    pub dst_ip: String,
    pub dst_port: String,
    pub dst_host: Option<String>,
    pub protocol: String,
    pub initiated: String,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct Extracted {
    pub entities: Vec<EntRef>,
    pub edges: Vec<EdgeSpec>,
    pub key_event: Option<KeyEvent>,
    pub process: Option<ProcRec>,
    pub netconn: Option<NetConn>,
    pub host_ips: Vec<(String, String, &'static str)>,
    pub time_change: Option<(String, String, &'static str)>,
}

pub fn host_ent(key: &str, label: &str) -> EntRef {
    EntRef { kind: "host", key: key.to_string(), label: if label.is_empty() { key.to_string() } else { label.to_string() } }
}
pub fn ip_ent(ip: &str) -> EntRef {
    let c = clean_ip(ip);
    EntRef { kind: "ip", key: c.clone(), label: c }
}
pub fn user_ent(domain: &str, user: &str) -> EntRef {
    let d = if is_empty_value(domain) { "" } else { domain.trim() };
    let label = if d.is_empty() { user.trim().to_string() } else { format!("{}\\{}", d, user.trim()) };
    EntRef { kind: "user", key: label.to_ascii_lowercase(), label }
}
pub fn logon_ent(host: &str, logon_id: &str) -> EntRef {
    let id = logon_id.trim().to_ascii_lowercase();
    EntRef { kind: "logon", key: format!("{host}:{id}"), label: format!("Logon {id} @ {host}") }
}
pub fn proc_ent(pkey: &str, image: &str, pid: Option<i64>) -> EntRef {
    let base = image.rsplit(['\\', '/']).next().unwrap_or(image);
    let label = match pid {
        Some(p) => format!("{base} ({p})"),
        None => base.to_string(),
    };
    EntRef { kind: "process", key: pkey.to_string(), label }
}

const SYSTEM_LOGON_IDS: [&str; 3] = ["0x3e7", "0x3e4", "0x3e5"];

pub fn is_system_account(user: &str) -> bool {
    // accept both "SYSTEM" and "NT AUTHORITY\SYSTEM"
    let u = user.trim().rsplit('\\').next().unwrap_or(user).trim().to_ascii_uppercase();
    matches!(u.as_str(), "SYSTEM" | "LOCAL SERVICE" | "NETWORK SERVICE" | "ANONYMOUS LOGON" | "-" | "")
        || u.starts_with("DWM-")
        || u.starts_with("UMFD-")
        || u.starts_with("FONT DRIVER HOST")
        || u.starts_with("WINDOW MANAGER")
}

fn parse_pid(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(h, 16).ok()
    } else {
        t.parse().ok()
    }
}
fn guid(s: &str) -> Option<String> {
    let g = s.trim().trim_matches(|c| c == '{' || c == '}').to_ascii_lowercase();
    if g.is_empty() || g == "00000000-0000-0000-0000-000000000000" { None } else { Some(g) }
}

fn logon_type_label(t: &str) -> &'static str {
    match t.trim() {
        "2" => "interactive",
        "3" => "network",
        "4" => "batch",
        "5" => "service",
        "7" => "unlock",
        "8" => "network cleartext",
        "9" => "new credentials",
        "10" => "remote interactive (RDP)",
        "11" => "cached interactive",
        _ => "other",
    }
}

pub fn extract(e: &NormEvent) -> Extracted {
    let mut x = Extracted::default();
    let me = host_ent(&e.host, &e.computer);
    let ch = e.channel.to_ascii_lowercase();
    match (ch.as_str(), e.event_id) {
        ("security", 4624) | ("security", 4625) => {
            let ok = e.event_id == 4624;
            let user = e.f("TargetUserName");
            let dom = e.f("TargetDomainName");
            let lt = e.f("LogonType");
            let ip = e.f("IpAddress");
            let ws = e.fv("WorkstationName");
            let lid = e.f("TargetLogonId");
            x.key_event = Some(KeyEvent {
                kind: if ok { "logon_success" } else { "logon_failed" }.into(),
                user: Some(user_ent(&dom, &user).label),
                ip: if is_useful_ip(&ip) { Some(clean_ip(&ip)) } else { None },
                workstation: ws.clone(),
                logon_type: Some(lt.clone()),
                logon_id: if ok { Some(lid.to_ascii_lowercase()) } else { None },
                extra: e.fv("AuthenticationPackageName").or(e.fv("LogonProcessName")),
                ..Default::default()
            });
            if lt.trim() == "5" || lt.trim() == "0" {
                return x;
            }
            let verb = if ok { "logon" } else { "failed logon" };
            let lbl = format!("{verb} type {} ({})", lt.trim(), logon_type_label(&lt));
            let u = user_ent(&dom, &user);
            let sys = is_system_account(&user);
            if is_useful_ip(&ip) {
                let ipe = ip_ent(&ip);
                x.edges.push(EdgeSpec { kind: verb.into(), src: ipe.clone(), dst: me.clone(), label: lbl.clone(), user: Some(u.label.clone()), ip: Some(ipe.key.clone()), logon_type: Some(lt.clone()) });
                x.entities.push(ipe);
            }
            if !sys {
                x.edges.push(EdgeSpec { kind: verb.into(), src: u.clone(), dst: me.clone(), label: lbl.clone(), user: Some(u.label.clone()), ip: if is_useful_ip(&ip) { Some(clean_ip(&ip)) } else { None }, logon_type: Some(lt.clone()) });
                if ok && !SYSTEM_LOGON_IDS.contains(&lid.to_ascii_lowercase().as_str()) && matches!(lt.trim(), "2" | "3" | "9" | "10" | "11") {
                    let l = logon_ent(&e.host, &lid);
                    x.edges.push(EdgeSpec { kind: "session".into(), src: u.clone(), dst: l.clone(), label: format!("session ({})", logon_type_label(&lt)), user: Some(u.label.clone()), ip: None, logon_type: Some(lt.clone()) });
                    x.edges.push(EdgeSpec { kind: "session on".into(), src: l.clone(), dst: me.clone(), label: "session on host".into(), user: Some(u.label.clone()), ip: None, logon_type: Some(lt.clone()) });
                    x.entities.push(l);
                }
                x.entities.push(u);
            }
            x.entities.push(me);
        }
        ("security", 4648) => {
            let tu = e.f("TargetUserName");
            let td = e.f("TargetDomainName");
            let srv = e.f("TargetServerName");
            let ip = e.f("IpAddress");
            x.key_event = Some(KeyEvent {
                kind: "explicit_creds".into(),
                user: Some(user_ent(&td, &tu).label),
                ip: if is_useful_ip(&ip) { Some(clean_ip(&ip)) } else { None },
                target_server: if is_empty_value(&srv) { None } else { Some(srv.clone()) },
                image: e.fv("ProcessName"),
                extra: Some(user_ent(&e.f("SubjectDomainName"), &e.f("SubjectUserName")).label),
                ..Default::default()
            });
            let u = user_ent(&td, &tu);
            let srv_l = srv.to_ascii_lowercase();
            if !is_empty_value(&srv) && srv_l != "localhost" && host_key(&srv) != e.host {
                let t = host_ent(&host_key(&srv), &srv);
                x.edges.push(EdgeSpec { kind: "explicit credentials".into(), src: me.clone(), dst: t.clone(), label: format!("explicit credentials as {}", u.label), user: Some(u.label.clone()), ip: if is_useful_ip(&ip) { Some(clean_ip(&ip)) } else { None }, logon_type: None });
                x.entities.push(t);
            } else if is_useful_ip(&ip) {
                let ipe = ip_ent(&ip);
                x.edges.push(EdgeSpec { kind: "explicit credentials".into(), src: me.clone(), dst: ipe.clone(), label: format!("explicit credentials as {}", u.label), user: Some(u.label.clone()), ip: Some(ipe.key.clone()), logon_type: None });
                x.entities.push(ipe);
            }
            if !is_system_account(&tu) {
                x.edges.push(EdgeSpec { kind: "credential used".into(), src: u.clone(), dst: me.clone(), label: "explicit credentials used on host".into(), user: Some(u.label.clone()), ip: None, logon_type: None });
                x.entities.push(u);
            }
            x.entities.push(me);
        }
        ("security", 4768) | ("security", 4769) | ("security", 4771) => {
            let user = e.f("TargetUserName");
            let ip = e.f("IpAddress");
            let svc = e.fv("ServiceName");
            let kind = match e.event_id { 4768 => "kerberos_tgt", 4769 => "kerberos_tgs", _ => "kerberos_preauth_failed" };
            x.key_event = Some(KeyEvent { kind: kind.into(), user: Some(user.clone()), ip: if is_useful_ip(&ip) { Some(clean_ip(&ip)) } else { None }, service: svc.clone(), extra: e.fv("TicketEncryptionType"), ..Default::default() });
            if is_useful_ip(&ip) {
                let ipe = ip_ent(&ip);
                let lbl = match (e.event_id, &svc) {
                    (4769, Some(s)) => format!("Kerberos service ticket for {s} as {user}"),
                    (4768, _) => format!("Kerberos TGT request as {user}"),
                    _ => format!("Kerberos pre-auth failure as {user}"),
                };
                x.edges.push(EdgeSpec { kind: "kerberos".into(), src: ipe.clone(), dst: me.clone(), label: lbl, user: Some(user.clone()), ip: Some(ipe.key.clone()), logon_type: None });
                x.entities.push(ipe);
                x.entities.push(me);
            }
        }
        ("security", 4776) => {
            let ws = e.f("Workstation");
            let user = e.f("TargetUserName");
            x.key_event = Some(KeyEvent { kind: "ntlm_validation".into(), user: Some(user.clone()), workstation: if is_empty_value(&ws) { None } else { Some(ws.clone()) }, extra: e.fv("Status"), ..Default::default() });
            if !is_empty_value(&ws) && host_key(&ws) != e.host {
                let w = host_ent(&host_key(&ws), &ws);
                x.edges.push(EdgeSpec { kind: "ntlm".into(), src: w.clone(), dst: me.clone(), label: format!("NTLM credential validation as {user}"), user: Some(user), ip: None, logon_type: None });
                x.entities.push(w);
                x.entities.push(me);
            }
        }
        ("security", 5140) | ("security", 5145) => {
            let ip = e.f("IpAddress");
            let share = e.f("ShareName");
            let user = user_ent(&e.f("SubjectDomainName"), &e.f("SubjectUserName"));
            x.key_event = Some(KeyEvent { kind: "share_access".into(), user: Some(user.label.clone()), ip: if is_useful_ip(&ip) { Some(clean_ip(&ip)) } else { None }, extra: Some(format!("{} {}", share, e.f("RelativeTargetName")).trim().to_string()), logon_id: e.fv("SubjectLogonId"), ..Default::default() });
            if is_useful_ip(&ip) {
                let ipe = ip_ent(&ip);
                x.edges.push(EdgeSpec { kind: "share access".into(), src: ipe.clone(), dst: me.clone(), label: format!("share access {share} as {}", user.label), user: Some(user.label.clone()), ip: Some(ipe.key.clone()), logon_type: None });
                x.entities.push(ipe);
                x.entities.push(me);
            }
        }
        ("security", 4688) => {
            let pid = parse_pid(&e.f("NewProcessId"));
            let ppid = parse_pid(&e.f("ProcessId"));
            let pkey = format!("p:{}:{}:{}", e.host, pid.unwrap_or(-1), e.ts);
            let image = e.f("NewProcessName");
            let user = user_ent(&e.f("SubjectDomainName"), &e.f("SubjectUserName"));
            let lid = e.fv("TargetLogonId").filter(|l| l != "0x0").or(e.fv("SubjectLogonId"));
            x.process = Some(ProcRec { pkey: pkey.clone(), guid: None, pid, parent_key: None, parent_guid: None, ppid, image: image.clone(), cmdline: e.f("CommandLine"), parent_image: e.fv("ParentProcessName"), user: Some(user.label.clone()), logon_id: lid.clone(), integrity: e.fv("MandatoryLabel"), hashes: None, source: "Security 4688" });
            x.key_event = Some(KeyEvent { kind: "process".into(), user: Some(user.label), image: Some(image.clone()), cmdline: e.fv("CommandLine"), logon_id: lid.clone(), extra: e.fv("ParentProcessName"), ..Default::default() });
            proc_session_edge(&mut x, e, &pkey, &image, pid, lid.as_deref());
        }
        ("security", 4697) | ("system", 7045) => {
            let svc = e.fv("ServiceName");
            let img = e.fv("ImagePath").or(e.fv("ServiceFileName"));
            x.key_event = Some(KeyEvent { kind: "service_install".into(), service: svc, image: img, user: e.fv("AccountName").or(e.fv("ServiceAccount")).or(e.fv("SubjectUserName")), ..Default::default() });
        }
        ("security", 1102) | ("system", 104) => {
            x.key_event = Some(KeyEvent { kind: "log_cleared".into(), user: e.fv("SubjectUserName"), extra: e.fv("Channel"), ..Default::default() });
        }
        ("security", 4698) | ("security", 4702) => {
            x.key_event = Some(KeyEvent { kind: "task_created".into(), user: e.fv("SubjectUserName"), service: e.fv("TaskName"), ..Default::default() });
        }
        ("security", 4720) => {
            x.key_event = Some(KeyEvent { kind: "account_created".into(), user: e.fv("TargetUserName"), extra: e.fv("SubjectUserName"), ..Default::default() });
        }
        ("security", 4728) | ("security", 4732) | ("security", 4756) => {
            x.key_event = Some(KeyEvent { kind: "group_member_added".into(), user: e.fv("MemberName").or(e.fv("MemberSid")), service: e.fv("TargetUserName"), extra: e.fv("SubjectUserName"), ..Default::default() });
        }
        ("security", 4616) => {
            x.time_change = Some((e.f("PreviousTime"), e.f("NewTime"), "Security 4616"));
            x.key_event = Some(KeyEvent { kind: "time_change".into(), user: e.fv("SubjectUserName"), extra: Some(format!("{} -> {}", e.f("PreviousTime"), e.f("NewTime"))), ..Default::default() });
        }
        ("security", 5156) => {
            let dir = e.f("Direction");
            let (local, remote) = if dir.contains("14593") || dir.eq_ignore_ascii_case("outbound") { (e.f("SourceAddress"), e.f("DestAddress")) } else { (e.f("DestAddress"), e.f("SourceAddress")) };
            if is_useful_ip(&local) && is_useful_ip(&remote) {
                x.host_ips.push((e.host.clone(), clean_ip(&local), "Security 5156 local address"));
            }
            // WFP "connection permitted": a real network connection record (same shape as Sysmon 3)
            let outbound = dir.contains("14593") || dir.eq_ignore_ascii_case("outbound");
            let proto = match e.f("Protocol").trim() {
                "6" => "tcp".to_string(),
                "17" => "udp".to_string(),
                o => o.to_string(),
            };
            let broadcast = proto == "udp" && is_probable_broadcast(&remote);
            if is_useful_ip(&remote) && !broadcast {
                let app = e.f("Application");
                x.netconn = Some(NetConn {
                    process_guid: None,
                    image: if app.is_empty() { None } else { Some(app.clone()) },
                    src_ip: clean_ip(&e.f("SourceAddress")),
                    src_port: e.f("SourcePort"),
                    dst_ip: clean_ip(&e.f("DestAddress")),
                    dst_port: e.f("DestPort"),
                    dst_host: None,
                    protocol: proto,
                    initiated: if outbound { "true".into() } else { "false".into() },
                });
                let ipe = ip_ent(&remote);
                let base = app.rsplit('\\').next().unwrap_or(&app).to_string();
                if outbound {
                    let lbl = format!("{base} connected to {}:{}", ipe.key, e.f("DestPort"));
                    x.edges.push(EdgeSpec { kind: "network connection".into(), src: me.clone(), dst: ipe.clone(), label: lbl, user: None, ip: Some(ipe.key.clone()), logon_type: None });
                } else {
                    let lbl = format!("inbound from {} to {base}:{}", ipe.key, e.f("DestPort"));
                    x.edges.push(EdgeSpec { kind: "network connection".into(), src: ipe.clone(), dst: me.clone(), label: lbl, user: None, ip: Some(ipe.key.clone()), logon_type: None });
                }
                x.entities.push(ipe);
                x.entities.push(me.clone());
            }
        }
        ("system", 1) if e.provider.eq_ignore_ascii_case("Microsoft-Windows-Kernel-General") => {
            let (o, n) = (e.f("OldTime"), e.f("NewTime"));
            if !o.is_empty() {
                x.time_change = Some((o.clone(), n.clone(), "Kernel-General 1"));
                x.key_event = Some(KeyEvent { kind: "time_change".into(), extra: Some(format!("{o} -> {n}")), ..Default::default() });
            }
        }
        _ if e.is_sysmon() => extract_sysmon(e, &mut x, &me),
        _ if ch == "microsoft-windows-terminalservices-remoteconnectionmanager/operational" && e.event_id == 1149 => {
            let user = e.f("Param1");
            let ip = e.f("Param3");
            x.key_event = Some(KeyEvent { kind: "rdp_auth".into(), user: Some(user.clone()), ip: if is_useful_ip(&ip) { Some(clean_ip(&ip)) } else { None }, ..Default::default() });
            if is_useful_ip(&ip) {
                let ipe = ip_ent(&ip);
                x.edges.push(EdgeSpec { kind: "rdp".into(), src: ipe.clone(), dst: me.clone(), label: format!("RDP network authentication as {user}"), user: Some(user), ip: Some(ipe.key.clone()), logon_type: Some("10".into()) });
                x.entities.push(ipe);
                x.entities.push(me);
            }
        }
        _ if ch == "microsoft-windows-terminalservices-localsessionmanager/operational" && matches!(e.event_id, 21 | 24 | 25) => {
            let user = e.f("User");
            let ip = e.f("Address");
            let what = match e.event_id { 21 => "RDP session logon", 24 => "RDP session disconnected", _ => "RDP session reconnected" };
            x.key_event = Some(KeyEvent { kind: "rdp_session".into(), user: Some(user.clone()), ip: if is_useful_ip(&ip) { Some(clean_ip(&ip)) } else { None }, extra: Some(what.into()), ..Default::default() });
            if is_useful_ip(&ip) {
                let ipe = ip_ent(&ip);
                x.edges.push(EdgeSpec { kind: "rdp".into(), src: ipe.clone(), dst: me.clone(), label: format!("{what} as {user}"), user: Some(user), ip: Some(ipe.key.clone()), logon_type: Some("10".into()) });
                x.entities.push(ipe);
                x.entities.push(me);
            }
        }
        _ => {}
    }
    x
}

fn proc_session_edge(x: &mut Extracted, e: &NormEvent, pkey: &str, image: &str, pid: Option<i64>, lid: Option<&str>) {
    let p = proc_ent(pkey, image, pid);
    if let Some(l) = lid {
        let ll = l.to_ascii_lowercase();
        if !SYSTEM_LOGON_IDS.contains(&ll.as_str()) && ll != "0x0" {
            let le = logon_ent(&e.host, l);
            x.edges.push(EdgeSpec { kind: "ran in session".into(), src: le.clone(), dst: p.clone(), label: "process started in logon session".into(), user: None, ip: None, logon_type: None });
            x.entities.push(le);
        }
    }
    x.entities.push(p);
}

fn extract_sysmon(e: &NormEvent, x: &mut Extracted, me: &EntRef) {
    match e.event_id {
        1 => {
            let g = guid(&e.f("ProcessGuid"));
            let pg = guid(&e.f("ParentProcessGuid"));
            let pkey = match &g { Some(g) => format!("g:{g}"), None => format!("p:{}:{}:{}", e.host, e.f("ProcessId"), e.ts) };
            let image = e.f("Image");
            let pid = parse_pid(&e.f("ProcessId"));
            let lid = e.fv("LogonId");
            x.process = Some(ProcRec {
                pkey: pkey.clone(),
                guid: g.clone(),
                pid,
                parent_key: pg.as_ref().map(|p| format!("g:{p}")),
                parent_guid: pg,
                ppid: parse_pid(&e.f("ParentProcessId")),
                image: image.clone(),
                cmdline: e.f("CommandLine"),
                parent_image: e.fv("ParentImage"),
                user: e.fv("User"),
                logon_id: lid.clone(),
                integrity: e.fv("IntegrityLevel"),
                hashes: e.fv("Hashes"),
                source: "Sysmon 1",
            });
            x.key_event = Some(KeyEvent { kind: "process".into(), user: e.fv("User"), image: Some(image.clone()), cmdline: e.fv("CommandLine"), process_guid: g, logon_id: lid.clone(), extra: e.fv("ParentImage"), ..Default::default() });
            proc_session_edge(x, e, &pkey, &image, pid, lid.as_deref());
        }
        3 => {
            let src = e.f("SourceIp");
            let dst = e.f("DestinationIp");
            let initiated = e.f("Initiated");
            let g = guid(&e.f("ProcessGuid"));
            let image = e.f("Image");
            x.netconn = Some(NetConn { process_guid: g.clone(), image: Some(image.clone()), src_ip: clean_ip(&src), src_port: e.f("SourcePort"), dst_ip: clean_ip(&dst), dst_port: e.f("DestinationPort"), dst_host: e.fv("DestinationHostname"), protocol: e.f("Protocol"), initiated: initiated.clone() });
            let outbound = initiated.eq_ignore_ascii_case("true");
            let (local, remote) = if outbound { (&src, &dst) } else { (&dst, &src) };
            if is_useful_ip(local) && is_useful_ip(remote) {
                x.host_ips.push((e.host.clone(), clean_ip(local), if outbound { "Sysmon 3 SourceIp (initiated)" } else { "Sysmon 3 DestinationIp (inbound)" }));
            }
            let broadcast = e.f("Protocol").eq_ignore_ascii_case("udp") && is_probable_broadcast(remote);
            if is_useful_ip(remote) && !broadcast {
                let ipe = ip_ent(remote);
                let port = if outbound { e.f("DestinationPort") } else { e.f("SourcePort") };
                let base = image.rsplit('\\').next().unwrap_or(&image).to_string();
                let lbl = if outbound { format!("{base} connected to {}:{port}", ipe.key) } else { format!("inbound from {} to {base}", ipe.key) };
                if outbound {
                    x.edges.push(EdgeSpec { kind: "network connection".into(), src: me.clone(), dst: ipe.clone(), label: lbl.clone(), user: e.fv("User"), ip: Some(ipe.key.clone()), logon_type: None });
                } else {
                    x.edges.push(EdgeSpec { kind: "network connection".into(), src: ipe.clone(), dst: me.clone(), label: lbl.clone(), user: e.fv("User"), ip: Some(ipe.key.clone()), logon_type: None });
                }
                if let Some(g) = &g {
                    let p = proc_ent(&format!("g:{g}"), &image, parse_pid(&e.f("ProcessId")));
                    x.edges.push(EdgeSpec { kind: "network connection".into(), src: p.clone(), dst: ipe.clone(), label: lbl, user: e.fv("User"), ip: Some(ipe.key.clone()), logon_type: None });
                    x.entities.push(p);
                }
                x.entities.push(ipe);
                x.entities.push(me.clone());
            }
        }
        8 | 10 => {
            let tgt_img = e.f("TargetImage");
            if e.event_id == 10 && !tgt_img.to_ascii_lowercase().ends_with("lsass.exe") {
                return;
            }
            let sg = guid(&e.f("SourceProcessGuid"));
            let tg = guid(&e.f("TargetProcessGuid"));
            if let (Some(sg), Some(tg)) = (sg, tg) {
                let s = proc_ent(&format!("g:{sg}"), &e.f("SourceImage"), parse_pid(&e.f("SourceProcessId")));
                let t = proc_ent(&format!("g:{tg}"), &tgt_img, parse_pid(&e.f("TargetProcessId")));
                let what = if e.event_id == 8 { "remote thread created in" } else { "opened process" };
                x.edges.push(EdgeSpec { kind: if e.event_id == 8 { "remote thread".into() } else { "process access".into() }, src: s.clone(), dst: t.clone(), label: format!("{what} {} (access {})", t.label, e.f("GrantedAccess")), user: None, ip: None, logon_type: None });
                x.entities.push(s);
                x.entities.push(t);
            }
        }
        22 => {
            x.key_event = Some(KeyEvent { kind: "dns_query".into(), image: e.fv("Image"), process_guid: guid(&e.f("ProcessGuid")), service: e.fv("QueryName"), extra: e.fv("QueryResults"), ..Default::default() });
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn ev(ch: &str, id: i64, data: Value) -> NormEvent {
        NormEvent { uid: 1, file_id: 1, record_id: 1, ts: 0, computer: "PC2.corp.local".into(), host: "PC2".into(), channel: ch.into(), provider: "".into(), event_id: id, data: data.as_object().unwrap().clone() }
    }
    #[test]
    fn network_logon_edges() {
        assert!(is_system_account("NT AUTHORITY\\SYSTEM") && is_system_account("LOCAL SERVICE") && !is_system_account("CORP\\jdoe"));
        let e = ev("Security", 4624, json!({"TargetUserName": "jdoe", "TargetDomainName": "CORP", "LogonType": "3", "IpAddress": "10.0.0.5", "TargetLogonId": "0x1234", "WorkstationName": "PC1"}));
        let x = extract(&e);
        assert!(x.edges.iter().any(|ed| ed.src.kind == "ip" && ed.src.key == "10.0.0.5" && ed.dst.key == "PC2"));
        assert!(x.edges.iter().any(|ed| ed.src.kind == "user" && ed.src.label == "CORP\\jdoe"));
        assert_eq!(x.key_event.unwrap().workstation.as_deref(), Some("PC1"));
    }
    #[test]
    fn normalize_evtx_shape() {
        let raw = json!({"Event": {"System": {"Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}}, "EventID": 4624, "Channel": "Security", "Computer": "pc1.corp"}, "EventData": {"TargetUserName": "a", "LogonType": 3}}});
        let n = normalize(&raw, 2, 9, 0, None);
        assert_eq!(n.host, "PC1");
        assert_eq!(n.event_id, 4624);
        assert_eq!(n.f("LogonType"), "3");
        let raw2 = json!({"Event": {"System": {"EventID": {"#attributes": {"Qualifiers": 16384}, "#text": 7045}, "Channel": "System", "Computer": "x"}, "UserData": {"LogFileCleared": {"#attributes": {"xmlns": "u"}, "SubjectUserName": "bob"}}}});
        let n2 = normalize(&raw2, 2, 9, 0, None);
        assert_eq!(n2.event_id, 7045);
        assert_eq!(n2.f("SubjectUserName"), "bob");
    }
}

//! Sigma → Hayabusa rule conversion (Rust port of Yamato Security's `sigma-to-hayabusa-converter.py`,
//! GPL-3.0, https://github.com/Yamato-Security/sigma-to-hayabusa-converter, mapping tables embedded
//! unmodified from `assets/sigma-mapping`).
//!
//! Upstream Sigma rules describe *where* to look abstractly (`logsource: category: process_creation`).
//! Hayabusa matches fields only, so a generic rule must be "de-abstracted": a Channel/EventID selector is
//! injected, and for built-in Windows auditing (Security 4688, 5156, 4657 …) the Sysmon field names are
//! renamed to the Security field names. One generic rule becomes a Sysmon variant and, where every field
//! exists in the built-in event, a built-in variant. Rules that already name their Channel, and rules with
//! no logsource, pass through unchanged. This is the same process that produced the Sigma part of the
//! pinned hayabusa-rules set, so user rules and bundled rules are treated alike.
//!
//! Conversion only rewrites where a rule looks; it never changes what a rule matches on.

use anyhow::{anyhow, bail, Result};
use md5::{Digest, Md5};
use serde_norway::{Mapping, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

const SYSMON_MAP: &str = include_str!("../assets/sigma-mapping/sysmon-category-mapping.yaml");
const BUILTIN_MAP: &str = include_str!("../assets/sigma-mapping/builtin-category-mapping.yaml");
const SERVICES_MAP: &str = include_str!("../assets/sigma-mapping/services-mapping.yaml");
const IGNORE_UUIDS: &str = include_str!("../assets/sigma-mapping/ignore-uuid-list.txt");

const DEFENDER_CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";
const SYSMON_CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";

const SYSMON_PROCESS_FIELDS: &[&str] = &["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "FileVersion", "Description", "Product", "Company", "OriginalFileName", "CommandLine", "CurrentDirectory", "User", "LogonGuid", "LogonId", "TerminalSessionId", "IntegrityLevel", "Hashes", "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine", "ParentUser"];
const SECURITY_PROCESS_FIELDS: &[&str] = &["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "NewProcessId", "NewProcessName", "TokenElevationType", "ProcessId", "CommandLine", "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "ParentProcessName", "MandatoryLabel"];
const SYSMON_REGISTRY_FIELDS: &[&str] = &["EventType", "UtcTime", "ProcessId", "ProcessGuid", "Image", "TargetObject", "Details", "NewName"];
const SECURITY_REGISTRY_FIELDS: &[&str] = &["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectName", "ObjectValueName", "HandleId", "OperationType", "OldValueType", "OldValue", "NewValueType", "NewValue", "ProcessId", "ProcessName"];
const SYSMON_NETWORK_FIELDS: &[&str] = &["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "User", "Protocol", "Initiated", "SourceIsIpv6", "SourceIp", "SourceHostname", "SourcePort", "SourcePortName", "DestinationIsIpv6", "DestinationIp", "DestinationHostname", "DestinationPort", "DestinationPortName", "CommandLine", "ParentImage"];
const SECURITY_NETWORK_FIELDS: &[&str] = &["ProcessID", "Application", "Protocol", "Direction", "SourceAddress", "SourcePort", "DestAddress", "DestPort", "FilterRTID", "LayerName", "LayerRTID", "RemoteUserID", "RemoteMachineID"];
const CONVERTIBLE_MODIFIERS: &[&str] = &["all", "base64", "base64offset", "cidr", "contains", "endswith", "endswithfield", "equalsfield", "cased", "exists", "expand", "re", "i", "m", "s", "startswith", "windash", "fieldref", "gt", "gte", "lt", "lte", "utf16", "utf16be", "utf16le", "wide"];

fn vs(s: &str) -> Value {
    Value::String(s.to_string())
}
fn key_str(k: &Value) -> String {
    match k {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => if *b { "True".into() } else { "False".into() },
        _ => String::new(),
    }
}
fn get<'a>(m: &'a Mapping, k: &str) -> Option<&'a Value> {
    m.get(Value::String(k.to_string()))
}

/// Python `repr` of the values that appear in a LogSource (the converter hashes `str(LogSource)` into
/// the new rule id, so ids match the ones in hayabusa-rules exactly).
fn py_repr(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::String(s) => format!("'{s}'"),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => if *b { "True".into() } else { "False".into() },
        Value::Sequence(s) => format!("[{}]", s.iter().map(py_repr).collect::<Vec<_>>().join(", ")),
        _ => "?".into(),
    }
}
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|x| x != 0.0).unwrap_or(true),
        Value::String(s) => !s.is_empty(),
        Value::Sequence(s) => !s.is_empty(),
        Value::Mapping(m) => !m.is_empty(),
        _ => true,
    }
}
fn as_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct LogSource {
    category: Option<String>,
    service: String,
    channel: Value,
    event_id: Option<Value>,
}

impl LogSource {
    fn repr(&self) -> String {
        format!(
            "LogSource(category={}, service='{}', channel={}, event_id={})",
            self.category.as_ref().map(|c| format!("'{c}'")).unwrap_or_else(|| "None".into()),
            self.service,
            py_repr(&self.channel),
            self.event_id.as_ref().map(py_repr).unwrap_or_else(|| "None".into())
        )
    }
    fn eid(&self) -> Option<i64> {
        self.event_id.as_ref().and_then(as_int)
    }
    fn identifier(&self, keys: &[String]) -> String {
        let id = match &self.category {
            None => self.service.replace('-', "_"),
            Some(c) => c.replace('-', "_"),
        };
        if keys.iter().any(|k| *k == id) {
            format!("logsource_mapping_{id}")
        } else {
            id
        }
    }
    fn detection(&self) -> Value {
        let mut m = Mapping::new();
        if let Some(e) = &self.event_id {
            if truthy(e) {
                m.insert(vs("EventID"), e.clone());
            }
        }
        m.insert(vs("Channel"), self.channel.clone());
        Value::Mapping(m)
    }
    fn condition(&self, cond: &str, keys: &[String], field_map: &[(String, String)]) -> String {
        static RE: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| regex::Regex::new(r"([^|].*?)(\s?\| count\(.*)").unwrap());
        if let Some(c) = RE.captures(cond) {
            let before = format!("({} and {})", self.identifier(keys), &c[1]);
            let mut after = c[2].to_string();
            if self.need_field_conversion() {
                for (f, t) in field_map {
                    after = after.replace(f.as_str(), t);
                }
            }
            return before + &after;
        }
        if !cond.contains(' ') {
            return format!("{} and {cond}", self.identifier(keys));
        }
        format!("{} and ({cond})", self.identifier(keys))
    }
    fn need_field_conversion(&self) -> bool {
        let c = self.category.as_deref().unwrap_or("");
        let e = self.eid();
        c == "antivirus"
            || (c == "process_creation" && e == Some(4688))
            || (matches!(c, "registry_set" | "registry_add" | "registry_event" | "registry_delete") && e == Some(4657))
            || (c == "network_connection" && e == Some(5156))
            || (c == "wmi_event" && e == Some(5861))
    }
    /// `all_mode`: Python `func=all` (every key must be foreign to fail), else `any`.
    fn detectable_fields(&self, keys: &[String], all_mode: bool) -> bool {
        let common: &[&str] = if self.category.as_deref() == Some("network_connection") && matches!(self.eid(), Some(5156) | Some(3)) { &["ProcessId", "SourcePort", "Protocol"] } else { &["CommandLine", "ProcessId"] };
        let keys: Vec<String> = keys.iter().map(|k| k.split('|').next().unwrap_or("").to_string()).filter(|k| !common.contains(&k.as_str())).collect();
        if keys.is_empty() {
            return true;
        }
        let other: &[&str] = match self.eid() {
            Some(4688) => SYSMON_PROCESS_FIELDS,
            Some(1) => SECURITY_PROCESS_FIELDS,
            Some(4657) => SYSMON_REGISTRY_FIELDS,
            Some(12) | Some(13) | Some(14) => SECURITY_REGISTRY_FIELDS,
            Some(5156) => SYSMON_NETWORK_FIELDS,
            Some(3) => SECURITY_NETWORK_FIELDS,
            _ => return true,
        };
        let flags = keys.iter().map(|k| other.contains(&k.as_str()));
        let hit = if all_mode { flags.into_iter().all(|x| x) } else { flags.into_iter().any(|x| x) };
        !hit
    }
    fn detectable(&self, det: &Mapping, only_selection: bool) -> bool {
        let c = self.category.as_deref().unwrap_or("");
        if !matches!(c, "process_creation" | "registry_set" | "registry_add" | "registry_event" | "registry_delete" | "network_connection") {
            return true;
        }
        for (k, v) in det {
            let k = key_str(k);
            if only_selection && k != "selection" {
                continue;
            }
            if matches!(k.as_str(), "condition" | "process_creation" | "timeframe" | "registry_set" | "registry_add" | "registry_event" | "registry_delete" | "network_connection") {
                continue;
            }
            let ok = match v {
                Value::Mapping(m) => self.detectable_fields(&m.keys().map(key_str).collect::<Vec<_>>(), false),
                Value::Sequence(s) => {
                    if !s.iter().any(|x| x.is_mapping()) {
                        continue;
                    }
                    let keys: Vec<String> = s.iter().filter_map(|x| x.as_mapping()).flat_map(|m| m.keys().map(key_str)).collect();
                    self.detectable_fields(&keys, true)
                }
                _ => true,
            };
            if !ok {
                return false;
            }
        }
        true
    }
}

// ---- value-set reasoning over conditions (ports of _literal_values / _selector_values / _condition_values)
type VSet = Option<BTreeSet<String>>;
fn intersect(a: VSet, b: VSet) -> VSet {
    match (a, b) {
        (None, r) => r,
        (l, None) => l,
        (Some(l), Some(r)) => Some(l.intersection(&r).cloned().collect()),
    }
}
fn union(a: VSet, b: VSet) -> VSet {
    match (a, b) {
        (Some(l), Some(r)) => Some(l.union(&r).cloned().collect()),
        _ => None,
    }
}
fn literal_values(v: Option<&Value>, numeric: bool) -> VSet {
    let vals: Vec<Value> = match v {
        Some(Value::Sequence(s)) => s.clone(),
        Some(x) => vec![x.clone()],
        None => vec![Value::Null],
    };
    if vals.is_empty() {
        return None;
    }
    if numeric {
        let mut out = BTreeSet::new();
        for x in &vals {
            match x {
                Value::Number(n) if n.as_i64().is_some() => {
                    out.insert(n.as_i64().unwrap().to_string());
                }
                Value::String(s) if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) => {
                    out.insert(s.parse::<i64>().ok()?.to_string());
                }
                _ => return None,
            }
        }
        return Some(out);
    }
    let mut out = BTreeSet::new();
    for x in &vals {
        match x {
            Value::String(s) if !s.contains('*') && !s.contains('?') => {
                out.insert(s.to_lowercase());
            }
            _ => return None,
        }
    }
    Some(out)
}
fn selector_values(sel: &Value, names: &[&str], numeric: bool) -> VSet {
    match sel {
        Value::Mapping(m) => {
            let mut r = None;
            for n in names {
                if let Some(v) = get(m, n) {
                    r = intersect(r, literal_values(Some(v), numeric));
                }
            }
            r
        }
        Value::Sequence(s) if !s.is_empty() => {
            let mut it = s.iter().map(|x| selector_values(x, names, numeric));
            let first = it.next().unwrap();
            it.fold(first, union)
        }
        _ => None,
    }
}
fn glob_match(pat: &str, s: &str) -> bool {
    let re = format!("^{}$", regex::escape(pat).replace(r"\*", ".*").replace(r"\?", "."));
    regex::Regex::new(&re).map(|r| r.is_match(s)).unwrap_or(false)
}
fn condition_values(det: &Mapping, names: &[&str], numeric: bool) -> VSet {
    let cond = match get(det, "condition") {
        Some(Value::String(s)) => s.clone(),
        _ => return None,
    };
    let head = cond.split('|').next().unwrap_or("").to_string();
    static TOK: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| regex::Regex::new(r"\(|\)|[^\s()]+").unwrap());
    let tokens: Vec<String> = TOK.find_iter(&head).map(|m| m.as_str().to_string()).collect();
    let selectors: Vec<(String, &Value)> = det.iter().map(|(k, v)| (key_str(k), v)).filter(|(k, _)| k != "condition" && k != "timeframe").collect();
    struct P<'a> {
        t: &'a [String],
        pos: usize,
        sel: &'a [(String, &'a Value)],
        names: &'a [&'a str],
        numeric: bool,
    }
    impl<'a> P<'a> {
        fn take(&mut self) -> Result<String, ()> {
            let t = self.t.get(self.pos).cloned().ok_or(())?;
            self.pos += 1;
            Ok(t)
        }
        fn primary(&mut self) -> Result<VSet, ()> {
            let t = self.take()?;
            if t == "not" {
                self.primary()?;
                return Ok(None);
            }
            if t == "(" {
                let r = self.expression()?;
                if self.take()? != ")" {
                    return Err(());
                }
                return Ok(r);
            }
            if t == "1" || t == "all" {
                if self.take()? != "of" {
                    return Err(());
                }
                let pat = self.take()?;
                let vals: Vec<VSet> = self.sel.iter().filter(|(k, _)| pat == "them" || glob_match(&pat, k)).map(|(_, v)| selector_values(v, self.names, self.numeric)).collect();
                if vals.is_empty() {
                    return Ok(None);
                }
                let mut it = vals.into_iter();
                let first = it.next().unwrap();
                return Ok(if t == "1" { it.fold(first, union) } else { it.fold(first, intersect) });
            }
            match self.sel.iter().find(|(k, _)| *k == t) {
                Some((_, v)) => Ok(selector_values(v, self.names, self.numeric)),
                None => Err(()),
            }
        }
        fn conjunction(&mut self) -> Result<VSet, ()> {
            let mut r = self.primary()?;
            while self.t.get(self.pos).map(|s| s == "and").unwrap_or(false) {
                self.pos += 1;
                r = intersect(r, self.primary()?);
            }
            Ok(r)
        }
        fn expression(&mut self) -> Result<VSet, ()> {
            let mut r = self.conjunction()?;
            while self.t.get(self.pos).map(|s| s == "or").unwrap_or(false) {
                self.pos += 1;
                r = union(r, self.conjunction()?);
            }
            Ok(r)
        }
    }
    let mut p = P { t: &tokens, pos: 0, sel: &selectors, names, numeric };
    match p.expression() {
        Ok(r) if p.pos == tokens.len() => r,
        _ => None,
    }
}

fn set_of(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

fn service_field_map(channel: &str, eids: &VSet, providers: &VSet) -> Vec<(String, String)> {
    if channel == DEFENDER_CHANNEL {
        let mut r = vec![("SourceName".to_string(), "Source_Name".to_string()), ("ProcessName".into(), "WindowsDefenderProcessName".into())];
        if eids.as_ref() == Some(&set_of(&["5007"])) {
            r.push(("NewValue".into(), "New_Value".into()));
            r.push(("OldValue".into(), "Old_Value".into()));
        }
        return r;
    }
    if channel == "System" && eids.as_ref() == Some(&set_of(&["7045"])) && providers.as_ref() == Some(&set_of(&["service control manager"])) {
        return vec![("ProcessId".into(), "ExecutionProcessID".into())];
    }
    vec![]
}
fn rename_field(key: &str, fm: &[(String, String)]) -> String {
    let (field, rest) = match key.find('|') {
        Some(i) => (&key[..i], &key[i..]),
        None => (key, ""),
    };
    let f = fm.iter().find(|(a, _)| a == field).map(|(_, b)| b.as_str()).unwrap_or(field);
    format!("{f}{rest}")
}

fn convert_service_fields(obj: &mut Mapping, ls: &LogSource) -> Result<()> {
    let channels: Vec<String> = match &ls.channel {
        Value::String(s) => vec![s.clone()],
        Value::Sequence(s) => s.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        _ => vec![],
    };
    let uniq: HashSet<&String> = channels.iter().collect();
    if channels.is_empty() || uniq.len() != 1 || !(channels[0] == DEFENDER_CHANNEL || channels[0] == "System") {
        return Ok(());
    }
    let channel = channels[0].clone();
    let Some(Value::Mapping(det)) = obj.get_mut(vs("detection")) else { return Ok(()) };
    let eids = condition_values(det, &["EventID"], true);
    let providers = condition_values(det, &["Provider_Name", "ProviderName"], false);
    let global = service_field_map(&channel, &eids, &providers);
    let mut local: Vec<(String, String)> = Vec::new();
    fn transform(sel: &Value, channel: &str, eids: &VSet, providers: &VSet, local: &mut Vec<(String, String)>) -> Result<Value> {
        match sel {
            Value::Sequence(s) => Ok(Value::Sequence(s.iter().map(|x| transform(x, channel, eids, providers, local)).collect::<Result<_>>()?)),
            Value::Mapping(m) => {
                let li = intersect(eids.clone(), selector_values(sel, &["EventID"], true));
                let lp = intersect(providers.clone(), selector_values(sel, &["Provider_Name", "ProviderName"], false));
                let fm = service_field_map(channel, &li, &lp);
                for (a, b) in &fm {
                    if !local.iter().any(|(x, _)| x == a) {
                        local.push((a.clone(), b.clone()));
                    }
                }
                let mut out = Mapping::new();
                for (k, v) in m {
                    let ks = key_str(k);
                    let renamed = rename_field(&ks, &fm);
                    if out.contains_key(vs(&renamed)) {
                        bail!("Service field mapping collision: {ks} -> {renamed}");
                    }
                    let mods: HashSet<&str> = ks.split('|').skip(1).collect();
                    let v = if mods.iter().any(|m| matches!(*m, "fieldref" | "equalsfield" | "startswithfield" | "endswithfield")) {
                        let map1 = |x: &Value| match x {
                            Value::String(s) => vs(fm.iter().find(|(a, _)| a == s).map(|(_, b)| b.as_str()).unwrap_or(s)),
                            o => o.clone(),
                        };
                        match v {
                            Value::Sequence(s) => Value::Sequence(s.iter().map(map1).collect()),
                            o => map1(o),
                        }
                    } else {
                        v.clone()
                    };
                    out.insert(vs(&renamed), v);
                }
                Ok(Value::Mapping(out))
            }
            o => Ok(o.clone()),
        }
    }
    let names: Vec<Value> = det.keys().cloned().collect();
    for n in names {
        let ks = key_str(&n);
        if ks == "condition" || ks == "timeframe" {
            continue;
        }
        let v = det.get(&n).cloned().unwrap_or(Value::Null);
        let nv = transform(&v, &channel, &eids, &providers, &mut local)?;
        det.insert(n, nv);
    }
    if let Some(Value::String(cond)) = det.get(vs("condition")).cloned() {
        if let Some(i) = cond.find('|') {
            let (head, tail) = (&cond[..i], &cond[i + 1..]);
            static C: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| regex::Regex::new(r"(\bcount\s*\(\s*)(\w+)(\s*\))").unwrap());
            static B: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| regex::Regex::new(r"(\bby\s+)([\w,]+)").unwrap());
            let mut agg: Vec<String> = C.captures_iter(tail).map(|c| c[2].to_string()).collect();
            for c in B.captures_iter(tail) {
                agg.extend(c[2].split(',').map(String::from));
            }
            let gm = |f: &str| global.iter().find(|(a, _)| a == f).map(|(_, b)| b.clone()).unwrap_or_else(|| f.to_string());
            if agg.iter().any(|f| local.iter().any(|(a, _)| a == f) && !global.iter().any(|(a, _)| a == f)) {
                bail!("Mixed-event aggregation needs different field names; split the rule by event ID");
            }
            let t2 = C.replace_all(tail, |c: &regex::Captures| format!("{}{}{}", &c[1], gm(&c[2]), &c[3])).into_owned();
            let t3 = B.replace_all(&t2, |c: &regex::Captures| format!("{}{}", &c[1], c[2].split(',').map(gm).collect::<Vec<_>>().join(","))).into_owned();
            det.insert(vs("condition"), vs(&format!("{head}|{t3}")));
        }
    }
    if let Some(Value::Sequence(fields)) = obj.get(vs("fields")).cloned() {
        let mut out: Vec<Value> = Vec::new();
        let orig: Vec<String> = fields.iter().map(key_str).collect();
        for f in &orig {
            let g = global.iter().find(|(a, _)| a == f).map(|(_, b)| b.clone());
            out.push(vs(g.as_deref().unwrap_or(f)));
            if g.is_none() {
                if let Some((_, l)) = local.iter().find(|(a, _)| a == f) {
                    if !orig.contains(l) && !out.iter().any(|x| x.as_str() == Some(l)) {
                        out.push(vs(l));
                    }
                }
            }
        }
        obj.insert(vs("fields"), Value::Sequence(out));
    }
    Ok(())
}

fn normalize_category_event_ids(det: &mut Mapping, injected: &str, ls: &LogSource) {
    let target = match get(det, injected).and_then(|v| v.as_mapping()) {
        Some(m) => literal_values(get(m, "EventID"), true),
        None => None,
    };
    let (Some(cat), Some(target), Value::String(channel)) = (&ls.category, target, &ls.channel) else { return };
    if target.is_empty() {
        return;
    }
    let wmi = "Microsoft-Windows-WMI-Activity/Operational";
    let pairs: Vec<(&str, i64, &str, i64)> = match cat.as_str() {
        "process_creation" => vec![(SYSMON_CHANNEL, 1, "Security", 4688)],
        "network_connection" => vec![(SYSMON_CHANNEL, 3, "Security", 5156)],
        "registry_set" | "registry_event" => vec![(SYSMON_CHANNEL, 13, "Security", 4657)],
        "wmi_event" => vec![(SYSMON_CHANNEL, 21, wmi, 5861)],
        _ => vec![],
    };
    let mut known: BTreeSet<i64> = pairs.iter().flat_map(|p| [p.1, p.3]).collect();
    if cat == "registry_event" {
        known.extend([12, 14]);
    } else if cat == "wmi_event" {
        known.extend([19, 20]);
    }
    let target_i: BTreeSet<i64> = target.iter().filter_map(|s| s.parse().ok()).collect();
    let mut tr: HashMap<i64, i64> = HashMap::new();
    for (first, a, second, b) in &pairs {
        if channel == second && target_i.contains(b) {
            tr.insert(*a, *b);
        }
        if channel == first && target_i.contains(a) {
            tr.insert(*b, *a);
        }
    }
    let names: Vec<Value> = det.keys().cloned().collect();
    for n in names {
        let ks = key_str(&n);
        if ks == injected || ks == "condition" || ks == "timeframe" {
            continue;
        }
        let Some(sel) = det.get_mut(&n) else { continue };
        let blocks: Vec<&mut Value> = match sel {
            Value::Sequence(s) => s.iter_mut().collect(),
            o => vec![o],
        };
        for b in blocks {
            let Value::Mapping(block) = b else { continue };
            let Some(orig) = get(block, "EventID").cloned() else { continue };
            let Some(sel_ids) = literal_values(Some(&orig), true) else { continue };
            let sel_i: BTreeSet<i64> = sel_ids.iter().filter_map(|s| s.parse().ok()).collect();
            if sel_i.is_empty() || sel_i.intersection(&target_i).next().is_some() {
                continue;
            }
            let mut translated: BTreeSet<i64> = sel_i.iter().filter_map(|e| tr.get(e).copied()).collect();
            if translated.is_empty() {
                continue;
            }
            let unknown: BTreeSet<i64> = sel_i.difference(&known).copied().collect();
            translated.extend(unknown.iter().copied());
            if unknown.is_empty() && translated.is_superset(&target_i) && block.len() > 1 {
                block.remove(vs("EventID"));
            } else {
                let vals: Vec<Value> = translated.iter().map(|x| Value::Number((*x).into())).collect();
                let v = if orig.is_sequence() || vals.len() > 1 { Value::Sequence(vals) } else { vals[0].clone() };
                block.insert(vs("EventID"), v);
            }
        }
    }
}

fn convert_special(key: &str, v: Value) -> Value {
    let map_str = |v: Value, f: &dyn Fn(&str) -> String| match v {
        Value::String(s) => vs(&f(&s)),
        Value::Sequence(s) => Value::Sequence(s.into_iter().map(|x| match x { Value::String(s) => vs(&f(&s)), o => o }).collect()),
        o => o,
    };
    match key {
        "ProcessId" | "NewProcessId" => match v {
            Value::Number(n) if n.as_i64().is_some() => vs(&format!("{:#x}", n.as_i64().unwrap())),
            Value::Sequence(s) => Value::Sequence(s.into_iter().map(|x| match x { Value::Number(n) if n.as_i64().is_some() => vs(&format!("{:#x}", n.as_i64().unwrap())), o => o }).collect()),
            o => o,
        },
        "MandatoryLabel" => map_str(v, &|s| match s.to_uppercase().as_str() {
            "LOW" => "S-1-16-4096".into(),
            "MEDIUM" => "S-1-16-8192".into(),
            "HIGH" => "S-1-16-12288".into(),
            "SYSTEM" => "S-1-16-16384".into(),
            _ => "None".into(),
        }),
        "OperationType" => match v {
            Value::String(s) => match s.as_str() {
                "CreateKey" => vs("%%1904"),
                "SetValue" | "RenameKey" => vs("%%1905"),
                "DeleteValue" => vs("%%1906"),
                _ => Value::Null,
            },
            o => o,
        },
        "ObjectName" => map_str(v, &|s| s.replace("HKLM", r"\REGISTRY\MACHINE").replace("HKU", r"\REGISTRY\USER")),
        "Direction" => match v {
            Value::String(s) if s == "true" => vs("%%14593"),
            Value::String(s) if s == "false" => vs("%%14592"),
            Value::Bool(b) => vs(if b { "True" } else { "False" }),
            o => o,
        },
        "Application" => map_str(v, &|s| s.replace("C:", "\\device\\harddiskvolume?")),
        "Protocol" => match v {
            Value::String(s) if s == "tcp" => vs("6"),
            Value::String(s) if s == "udp" => vs("17"),
            o => o,
        },
        _ => v,
    }
}

pub struct Converter {
    /// strict = byte-for-byte upstream behaviour (stop at the first logsource variant that cannot be
    /// converted). Lenient keeps every variant that converts: user and pack rules written directly for
    /// Security 4688 fields would otherwise lose their valid built-in variant.
    lenient: bool,
    map: HashMap<String, Vec<LogSource>>,
    field_maps: HashMap<String, Vec<(String, String)>>,
    ignore: HashSet<String>,
}

/// One converted (or passed-through) rule file.
#[derive(Debug, Clone)]
pub struct Converted {
    pub sysmon: bool,
    pub yaml: String,
    pub ids: Vec<String>,
}

fn load_map(text: &str) -> Result<Mapping> {
    let v: Value = serde_norway::from_str(text)?;
    v.as_mapping().cloned().ok_or_else(|| anyhow!("mapping table is not a map"))
}

impl Converter {
    pub fn embedded() -> Result<Self> {
        let services = load_map(SERVICES_MAP)?;
        let sysmon = load_map(SYSMON_MAP)?;
        let builtin = load_map(BUILTIN_MAP)?;
        let mut s2c: HashMap<String, Value> = HashMap::new();
        let mut service_order: Vec<String> = Vec::new();
        if let Some(Value::Mapping(ls)) = get(&services, "logsources") {
            for (_, v) in ls {
                let Some(m) = v.as_mapping() else { continue };
                if let (Some(Value::String(svc)), Some(Value::Mapping(c))) = (get(m, "service"), get(m, "conditions")) {
                    if let Some(ch) = get(c, "Channel") {
                        if !s2c.contains_key(svc) {
                            service_order.push(svc.clone());
                        }
                        s2c.insert(svc.clone(), ch.clone());
                    }
                }
            }
        }
        let mut map: HashMap<String, Vec<LogSource>> = HashMap::new();
        for table in [&sysmon, &builtin, &services] {
            if let Some(Value::Mapping(ls)) = get(table, "logsources") {
                for (_, v) in ls {
                    let Some(m) = v.as_mapping() else { continue };
                    let Some(Value::String(cat)) = get(m, "category") else { continue };
                    let svc = get(m, "rewrite").and_then(|r| r.as_mapping()).and_then(|r| get(r, "service")).and_then(|s| s.as_str()).unwrap_or("").to_string();
                    let Some(ch) = s2c.get(&svc).cloned() else { continue };
                    let eid = get(m, "conditions").and_then(|c| c.as_mapping()).and_then(|c| get(c, "EventID")).cloned();
                    let entry = map.entry(cat.clone()).or_default();
                    let ls = LogSource { category: Some(cat.clone()), service: svc, channel: ch, event_id: eid };
                    // the Python converter builds each table as a set: identical logsources collapse
                    if !entry.iter().any(|x| x.repr() == ls.repr()) {
                        entry.push(ls);
                    }
                }
            }
        }
        for svc in service_order {
            let ch = s2c[&svc].clone();
            map.entry(svc.clone()).or_default().push(LogSource { category: None, service: svc, channel: ch, event_id: None });
        }
        let mut field_maps = HashMap::new();
        let fm = |k: &str| -> Vec<(String, String)> {
            get(&builtin, k).and_then(|v| v.as_mapping()).map(|m| m.iter().map(|(a, b)| (key_str(a), key_str(b))).collect()).unwrap_or_default()
        };
        field_maps.insert("process_creation".to_string(), fm("fieldmappings_process"));
        field_maps.insert("antivirus".to_string(), fm("fieldmappings_antivirus"));
        for c in ["registry_set", "registry_add", "registry_event", "registry_delete"] {
            field_maps.insert(c.to_string(), fm("fieldmappings_registry"));
        }
        field_maps.insert("network_connection".to_string(), fm("fieldmappings_network"));
        field_maps.insert("wmi_event".to_string(), fm("fieldmappings_wmi"));
        let ignore = IGNORE_UUIDS.lines().filter(|l| !l.trim_start().starts_with('#')).map(|l| l.split('#').next().unwrap_or("").trim().to_string()).filter(|s| !s.is_empty()).collect();
        Ok(Self { lenient: false, map, field_maps, ignore })
    }
    pub fn lenient(mut self) -> Self {
        self.lenient = true;
        self
    }

    fn assign_uuid(&self, obj: &Mapping, salt: &str) -> Result<Mapping> {
        let Some(orig) = get(obj, "id").map(key_str) else { return Ok(obj.clone()) };
        if self.ignore.contains(&orig) {
            bail!("This rule has UUIDs to be excluded [{orig}]. Conversion skipped.");
        }
        let h = Md5::digest(format!("{orig}{salt}").as_bytes());
        let new_id = format!("{}-{}-{}-{}-{}", hex::encode(&h[0..4]), hex::encode(&h[4..6]), hex::encode(&h[6..8]), hex::encode(&h[8..10]), hex::encode(&h[10..16]));
        let mut n = Mapping::new();
        n.insert(vs("title"), get(obj, "title").cloned().unwrap_or(Value::Null));
        n.insert(vs("id"), vs(&new_id));
        for (k, v) in obj {
            let ks = key_str(k);
            if ks == "id" {
                let mut related = match get(obj, "related") {
                    Some(Value::Sequence(s)) => s.clone(),
                    _ => vec![],
                };
                if !related.iter().any(|r| r.as_mapping().and_then(|m| get(m, "id")).map(key_str).as_deref() == Some(orig.as_str())) {
                    let mut r = Mapping::new();
                    r.insert(vs("id"), vs(&orig));
                    r.insert(vs("type"), vs("derived"));
                    related.push(Value::Mapping(r));
                }
                n.insert(vs("related"), Value::Sequence(related));
            } else if ks != "related" {
                if ks == "date" || ks == "modified" {
                    let s = key_str(v).replace('/', "-");
                    if chrono::NaiveDate::parse_from_str(&s, "%Y-%m-%d").is_ok() {
                        n.insert(k.clone(), vs(&s));
                        continue;
                    }
                }
                if ks != "title" {
                    n.insert(k.clone(), v.clone());
                }
            }
        }
        Ok(n)
    }

    fn transform_field(&self, cat: &str, obj: &mut Mapping, orig: &str) -> Result<()> {
        let Some(fm) = self.field_maps.get(cat) else { return Ok(()) };
        for (rw, new) in fm {
            if orig == rw {
                if let Some(v) = obj.remove(vs(orig)) {
                    obj.insert(vs(new), convert_special(new, v));
                }
            } else if orig.starts_with(rw.as_str()) && orig.replacen(rw.as_str(), "", 1).starts_with('|') {
                let nk = format!("{new}{}", orig.replacen(rw.as_str(), "", 1));
                if let Some(v) = obj.remove(vs(orig)) {
                    obj.insert(vs(&nk), convert_special(new, v));
                }
            }
        }
        if let Some(Value::String(v)) = get(obj, "SubjectUserName").cloned() {
            let user = v.rsplit('\\').next().unwrap_or(&v).to_string();
            let dom = v.split('\\').next().unwrap_or(&v).to_string();
            obj.insert(vs("SubjectUserName"), vs(&user));
            obj.insert(vs("SubjectDomainName"), vs(&dom));
        } else if get(obj, "SubjectUserName").is_some() {
            // upstream splits DOMAIN\user with a string regex and fails the whole file on anything else
            bail!("User value cannot be split into SubjectUserName/SubjectDomainName");
        }
        Ok(())
    }
    fn transform_rec(&self, cat: &str, v: &mut Value, need: bool) -> Result<()> {
        if !need {
            return Ok(());
        }
        match v {
            Value::Mapping(m) => {
                let names: Vec<String> = m.keys().map(key_str).collect();
                for n in names {
                    self.transform_field(cat, m, &n)?;
                }
                for (_, child) in m.iter_mut() {
                    if child.is_mapping() || child.is_sequence() {
                        self.transform_rec(cat, child, need)?;
                    }
                }
            }
            Value::Sequence(s) => {
                for x in s.iter_mut() {
                    self.transform_rec(cat, x, need)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// None: pass through unchanged (no mapped logsource). Some(list): logsources to convert to.
    fn logsources(&self, obj: &Mapping) -> Result<Option<Vec<LogSource>>> {
        let Some(Value::Mapping(ls)) = get(obj, "logsource") else { return Ok(None) };
        if let Some(svc) = get(ls, "service") {
            let svc = key_str(svc);
            return self.map.get(&svc).cloned().map(Some).ok_or_else(|| anyhow!("inconvertible service [{svc}]"));
        }
        if let Some(cat) = get(ls, "category") {
            let cat = key_str(cat);
            return self.map.get(&cat).cloned().map(Some).ok_or_else(|| anyhow!("inconvertible category [{cat}]"));
        }
        Ok(None)
    }

    fn check(&self, obj: &Mapping) -> Result<Option<Vec<LogSource>>> {
        let det = get(obj, "detection").and_then(|d| d.as_mapping()).ok_or_else(|| anyhow!("rule has no detection block"))?;
        let mut keys = Vec::new();
        fn walk(m: &Mapping, out: &mut Vec<String>) {
            for (k, v) in m {
                out.push(key_str(k));
                match v {
                    Value::Mapping(c) => walk(c, out),
                    Value::Sequence(s) => s.iter().filter_map(|x| x.as_mapping()).for_each(|c| walk(c, out)),
                    _ => {}
                }
            }
        }
        walk(det, &mut keys);
        let bad: Vec<String> = keys.iter().filter(|k| k.contains('|')).map(|k| k.rsplit('|').next().unwrap_or("").to_string()).filter(|m| !CONVERTIBLE_MODIFIERS.contains(&m.as_str())).collect();
        if !bad.is_empty() {
            bail!("unsupported modifier(s): {}", bad.join(", "));
        }
        let cond = match get(det, "condition") {
            Some(Value::String(s)) => s.clone(),
            Some(_) => bail!("condition is not a single expression"),
            None => bail!("rule has no condition"),
        };
        if cond.contains('%') || cond.contains("->") || cond.contains(" near ") {
            bail!("unsupported condition syntax [{cond}]");
        }
        self.logsources(obj)
    }

    fn convert_rule(&self, obj: &Mapping, ls: &LogSource) -> Result<Option<Mapping>> {
        let mut n = self.assign_uuid(obj, &ls.repr())?;
        if ls.service == "sysmon" {
            let mut tags: Vec<Value> = match get(&n, "tags") {
                Some(Value::Sequence(s)) => s.clone(),
                _ => vec![],
            };
            if !tags.iter().any(|t| t.as_str() == Some("sysmon")) {
                tags.push(vs("sysmon"));
            }
            n.insert(vs("tags"), Value::Sequence(tags));
        } else if ls.category.as_deref() == Some("antivirus") {
            if let Some(Value::Mapping(l)) = n.get_mut(vs("logsource")) {
                l.insert(vs("product"), vs("windows"));
                l.insert(vs("service"), vs(&ls.service));
            }
        }
        if let Some(Value::Sequence(tags)) = get(&n, "tags").cloned() {
            if tags.iter().any(|t| t.as_str().map(|s| s.contains('_')).unwrap_or(false)) {
                n.insert(vs("tags"), Value::Sequence(tags.into_iter().map(|t| match t { Value::String(s) => vs(&s.replace('_', "-")), o => o }).collect()));
            }
        }
        let old = get(&n, "detection").and_then(|d| d.as_mapping()).cloned().unwrap_or_default();
        let old_keys: Vec<String> = old.keys().map(key_str).collect();
        let injected = ls.identifier(&old_keys);
        let mut det = Mapping::new();
        det.insert(vs(&injected), ls.detection());
        let cat = ls.category.clone().unwrap_or_default();
        for (k, v) in old {
            let k = key_str(&k).replace('.', "_");
            let mut v = v;
            self.transform_rec(&cat, &mut v, ls.need_field_conversion())?;
            det.insert(vs(&k), v);
        }
        normalize_category_event_ids(&mut det, &injected, ls);
        let cond = get(&det, "condition").map(key_str).unwrap_or_default();
        if (cond.ends_with("selection") || cond.contains("selection and ")) && !ls.detectable(&det, true) {
            return Ok(None);
        }
        if !cond.contains(" of ") && !ls.detectable(&det, false) {
            return Ok(None);
        }
        let fm = self.field_maps.get(&cat).cloned().unwrap_or_default();
        det.insert(vs("condition"), vs(&ls.condition(&cond, &old_keys, &fm)));
        if ls.event_id.is_some() && condition_values(&det, &["EventID"], true).map(|s| s.is_empty()).unwrap_or(false) {
            return Ok(None);
        }
        n.insert(vs("detection"), Value::Mapping(det));
        if ls.need_field_conversion() {
            if let Some(Value::Sequence(fields)) = get(&n, "fields").cloned() {
                let fs: Vec<String> = fields.iter().map(key_str).collect();
                let mut out: Vec<Value> = fs.iter().filter_map(|f| fm.iter().find(|(a, _)| a == f).map(|(_, b)| vs(b))).collect();
                out.extend(fs.iter().filter(|f| !fm.iter().any(|(a, _)| a == *f)).map(|f| vs(f)));
                n.insert(vs("fields"), Value::Sequence(out));
            }
        }
        convert_service_fields(&mut n, ls)?;
        if get(&n, "ruletype").is_none() {
            n.insert(vs("ruletype"), vs("Sigma"));
        }
        Ok(Some(n))
    }

    /// Convert one rule file's text. Err: the rule cannot be converted (reason).
    pub fn convert_text(&self, text: &str) -> Result<Vec<Converted>> {
        let mut docs: Vec<Mapping> = Vec::new();
        for d in serde_norway::Deserializer::from_str(text) {
            let v = <Value as serde::Deserialize>::deserialize(d)?;
            if let Value::Mapping(m) = v {
                docs.push(m);
            }
        }
        if docs.is_empty() {
            bail!("no YAML document");
        }
        for d in docs.iter_mut() {
            if let Some(Value::Mapping(det)) = d.get_mut(vs("detection")) {
                if let Some(Value::String(c)) = det.get(vs("condition")).cloned() {
                    det.insert(vs("condition"), vs(&c.split_whitespace().collect::<Vec<_>>().join(" ")));
                }
            }
        }
        let dump = |objs: &[Mapping], sysmon: bool| -> Result<Converted> {
            let mut s = String::new();
            for (i, o) in objs.iter().enumerate() {
                if i > 0 {
                    s.push_str("---\n");
                }
                s.push_str(&serde_norway::to_string(&Value::Mapping(o.clone()))?);
            }
            Ok(Converted { sysmon, yaml: s, ids: objs.iter().filter_map(|o| get(o, "id").map(key_str)).collect() })
        };
        let with_ruletype = |o: &Mapping| {
            let mut o = o.clone();
            if get(&o, "ruletype").is_none() && get(&o, "ruleType").is_none() {
                o.insert(vs("ruletype"), vs("Sigma"));
            }
            o
        };
        if docs.len() == 1 {
            let obj = &docs[0];
            if let Some(Value::Mapping(c)) = get(obj, "correlation") {
                let t = get(c, "type").map(key_str).unwrap_or_default();
                if t == "event_count" || t == "value_count" {
                    return Ok(vec![dump(&[with_ruletype(obj)], false)?]);
                }
                bail!("unsupported correlation type [{t}]");
            }
            let Some(lss) = self.check(obj)? else { return Ok(vec![dump(&[with_ruletype(obj)], false)?]) };
            let mut out = Vec::new();
            for ls in &lss {
                match self.convert_rule(obj, ls) {
                    Ok(Some(n)) => out.push(dump(&[n], ls.service == "sysmon")?),
                    Ok(None) if self.lenient => continue,
                    Err(_) if self.lenient => continue,
                    Ok(None) => break, // the upstream converter stops at the first incompatible variant
                    Err(e) => return Err(e),
                }
            }
            if out.is_empty() {
                bail!("fields are not available in the target log (incompatible field)");
            }
            return Ok(out);
        }
        // correlation rule followed by the rules it references
        let corr = with_ruletype(&docs[0]);
        if get(&corr, "correlation").is_none() {
            bail!("multiple YAML documents without a correlation");
        }
        let (mut sys, mut bi): (Vec<Mapping>, Vec<Mapping>) = (vec![corr.clone()], vec![corr.clone()]);
        let (mut sys_ids, mut bi_ids): (Vec<Value>, Vec<Value>) = (vec![], vec![]);
        for obj in &docs[1..] {
            let Some(lss) = self.check(obj)? else { bail!("referenced rule has no convertible logsource") };
            for ls in &lss {
                let Some(n) = self.convert_rule(obj, ls)? else { bail!("referenced rule has incompatible fields") };
                let id = get(&n, "id").cloned();
                if ls.service == "sysmon" {
                    sys_ids.extend(id);
                    sys.push(n);
                } else {
                    bi_ids.extend(id);
                    bi.push(n);
                }
            }
        }
        let refs_are_uuids = |c: &Mapping| -> bool {
            get(c, "correlation").and_then(|x| x.as_mapping()).and_then(|x| get(x, "rules")).and_then(|r| r.as_sequence()).and_then(|r| r.first()).map(|f| uuid_like(&key_str(f))).unwrap_or(false)
        };
        let mut out = Vec::new();
        for (sysmon, list, ids, salt) in [(true, &mut sys, sys_ids, "sysmon"), (false, &mut bi, bi_ids, "security")] {
            if list.len() > 1 {
                let mut c = self.assign_uuid(&list[0], salt)?;
                if refs_are_uuids(&c) {
                    if let Some(Value::Mapping(cm)) = c.get_mut(vs("correlation")) {
                        cm.insert(vs("rules"), Value::Sequence(ids));
                    }
                }
                list[0] = c;
                out.push(dump(list, sysmon)?);
            }
        }
        Ok(out)
    }
}

fn uuid_like(s: &str) -> bool {
    let p: Vec<&str> = s.split('-').collect();
    p.len() == 5 && [8, 4, 4, 4, 12].iter().zip(&p).all(|(n, x)| x.len() == *n && x.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Fill the metadata Hayabusa refuses to load a rule without (author, date) and give id-less rules a
/// stable id, so hand-written rules are not silently dropped. Returns the text and what was added.
pub fn normalize_metadata(text: &str, fallback_seed: &str, date: &str) -> (String, Vec<&'static str>) {
    let mut added = Vec::new();
    let first = text.split("\n---").next().unwrap_or(text);
    let has = |k: &str| first.lines().any(|l| l.starts_with(&format!("{k}:")));
    let mut head = String::new();
    if !has("title") {
        head.push_str(&format!("title: {}\n", fallback_seed.rsplit(['\\', '/']).next().unwrap_or("custom rule")));
        added.push("title");
    }
    if !has("id") {
        let h = Md5::digest(format!("soc-tool:{fallback_seed}:{text}").as_bytes());
        head.push_str(&format!("id: {}-{}-{}-{}-{}\n", hex::encode(&h[0..4]), hex::encode(&h[4..6]), hex::encode(&h[6..8]), hex::encode(&h[8..10]), hex::encode(&h[10..16])));
        added.push("id");
    }
    if !has("author") {
        head.push_str("author: unknown (added by Hayabusa GUI)\n");
        added.push("author");
    }
    if !has("date") {
        head.push_str(&format!("date: {date}\n"));
        added.push("date");
    }
    if head.is_empty() {
        return (text.to_string(), added);
    }
    let body = text.trim_start_matches('\u{feff}');
    (format!("{head}{body}"), added)
}

/// Result of preparing one folder of user / pack rules.
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct DirReport {
    pub source: String,
    pub files: usize,
    pub converted: usize,
    pub passed_through: usize,
    pub output_files: usize,
    pub failed: Vec<(String, String)>,
    pub metadata_added: usize,
    /// rule id -> relative source file, for every rule written
    #[serde(skip)]
    pub ids: Vec<(String, String)>,
}

/// Convert every .yml/.yaml under `src` into `out` (sysmon/ and builtin/ subfolders, like hayabusa-rules).
/// Rules already in Hayabusa form (Channel in the detection, or no logsource) are copied with metadata
/// filled in. Non-Windows rules are skipped.
pub fn prepare_dir(conv: &Converter, src: &Path, out: &Path) -> Result<DirReport> {
    let mut rep = DirReport { source: src.to_string_lossy().into_owned(), ..Default::default() };
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let files: Vec<PathBuf> = walkdir::WalkDir::new(src)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file() && e.path().extension().map(|x| x.eq_ignore_ascii_case("yml") || x.eq_ignore_ascii_case("yaml")).unwrap_or(false))
        .map(|e| e.into_path())
        .collect();
    let mut retry = crate::hayabusa::Retry::new();
    for f in files {
        let rel = f.strip_prefix(src).unwrap_or(&f).to_string_lossy().replace('\\', "/");
        let raw = match retry.run(|| std::fs::read_to_string(&f)) {
            Ok(t) => t,
            Err(e) => {
                rep.failed.push((rel, if e.kind() == std::io::ErrorKind::InvalidData { "not UTF-8 text".into() } else { crate::hayabusa::block_reason(&e) }));
                continue;
            }
        };
        // only Windows event-log rules (or Hayabusa-style rules that name a Channel)
        let low = raw.to_ascii_lowercase();
        let windowsish = low.contains("product: windows") || low.contains("channel:") || low.contains("category: antivirus") || low.contains("correlation:");
        if !windowsish {
            continue;
        }
        rep.files += 1;
        let (text, added) = normalize_metadata(&raw, &rel, &today);
        if !added.is_empty() {
            rep.metadata_added += 1;
        }
        // Hayabusa-form rules (a document names its Channel and nothing generic needs de-abstracting) are used
        // as they are, including multi-document correlation files
        let already_hayabusa = text.contains("Channel:") && !text.lines().any(|l| l.trim_start().starts_with("category:"));
        let results = if already_hayabusa {
            let ids: Vec<String> = text.lines().filter_map(|l| l.strip_prefix("id:")).map(|s| s.trim().trim_matches(['\'', '"']).to_string()).collect();
            Ok(vec![Converted { sysmon: false, yaml: text.clone(), ids }])
        } else {
            conv.convert_text(&text)
        };
        match results {
            Ok(list) => {
                let passthrough = list.len() == 1 && (already_hayabusa || list[0].yaml.trim() == text.trim());
                if passthrough {
                    rep.passed_through += 1;
                } else {
                    rep.converted += 1;
                }
                let stem = rel.trim_end_matches(".yaml").trim_end_matches(".yml").replace('/', "__");
                for c in list {
                    let sub = if c.sysmon { "sysmon" } else { "builtin" };
                    let dst = out.join(sub).join(format!("{stem}.yml"));
                    crate::util::ensure_dir(dst.parent().unwrap())?;
                    if let Err(e) = retry.run(|| std::fs::write(&dst, &c.yaml)) {
                        rep.failed.push((rel.clone(), crate::hayabusa::block_reason(&e)));
                        continue;
                    }
                    rep.output_files += 1;
                    for id in c.ids {
                        rep.ids.push((id, rel.clone()));
                    }
                }
            }
            Err(e) => rep.failed.push((rel, format!("{e:#}"))),
        }
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_creation_becomes_sysmon_and_4688() {
        let c = Converter::embedded().unwrap();
        let r = "title: Test PowerShell\nid: 3b6ab547-8ec2-4991-b9d2-2b06702a48d7\nstatus: test\nauthor: x\ndate: 2024/01/02\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    selection:\n        Image|endswith: '\\powershell.exe'\n        IntegrityLevel: High\n    condition: selection\nlevel: high\n";
        let out = c.convert_text(r).unwrap();
        assert_eq!(out.len(), 2);
        let sys: Value = serde_norway::from_str(&out[0].yaml).unwrap();
        assert!(out[0].sysmon);
        assert_eq!(sys["detection"]["process_creation"]["EventID"], Value::Number(1.into()));
        assert_eq!(sys["detection"]["condition"], vs("process_creation and selection"));
        let bi: Value = serde_norway::from_str(&out[1].yaml).unwrap();
        assert_eq!(bi["detection"]["process_creation"]["Channel"], vs("Security"));
        assert_eq!(bi["detection"]["selection"]["NewProcessName|endswith"], vs("\\powershell.exe"));
        assert_eq!(bi["detection"]["selection"]["MandatoryLabel"], vs("S-1-16-12288"));
        assert_eq!(bi["date"], vs("2024-01-02"));
        assert_eq!(bi["related"][0]["id"], vs("3b6ab547-8ec2-4991-b9d2-2b06702a48d7"));
    }

    #[test]
    fn sysmon_only_fields_skip_builtin_variant() {
        let c = Converter::embedded().unwrap();
        let r = "title: T\nid: 11111111-2222-3333-4444-555555555555\nauthor: x\ndate: 2024-01-01\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    selection:\n        OriginalFileName: 'x.exe'\n    condition: selection\nlevel: low\n";
        let out = c.convert_text(r).unwrap();
        assert_eq!(out.len(), 1);
        assert!(out[0].sysmon);
    }

    #[test]
    fn service_rules_get_channel() {
        let c = Converter::embedded().unwrap();
        let r = "title: T\nid: 11111111-2222-3333-4444-555555555556\nauthor: x\ndate: 2024-01-01\nlogsource:\n    product: windows\n    service: security\ndetection:\n    selection:\n        EventID: 4625\n    filter:\n        IpAddress: '-'\n    condition: selection and not filter\nlevel: low\n";
        let out = c.convert_text(r).unwrap();
        let v: Value = serde_norway::from_str(&out[0].yaml).unwrap();
        assert_eq!(v["detection"]["security"]["Channel"], vs("Security"));
        assert_eq!(v["detection"]["condition"], vs("security and (selection and not filter)"));
    }

    #[test]
    fn metadata_is_filled() {
        let (t, added) = normalize_metadata("title: x\nlogsource:\n  product: windows\n", "a/b.yaml", "2026-01-01");
        assert_eq!(added, vec!["id", "author", "date"]);
        assert!(t.contains("date: 2026-01-01"));
    }
}

/// Parity with the upstream Python converter over a whole Sigma checkout:
/// `SIGMA_SRC=<sigma repo> SIGMA_PY_OUT=<python converter output> cargo test -p soc-core --release sigma_parity -- --ignored --nocapture`
#[cfg(test)]
mod parity {
    use super::*;
    #[test]
    #[ignore]
    fn sigma_parity() {
        let (Ok(src), Ok(py)) = (std::env::var("SIGMA_SRC"), std::env::var("SIGMA_PY_OUT")) else { return };
        let conv = Converter::embedded().unwrap();
        // python output indexed by rule id
        let mut want: HashMap<String, Value> = HashMap::new();
        for e in walkdir::WalkDir::new(&py).into_iter().filter_map(Result::ok).filter(|e| e.file_type().is_file()) {
            let t = std::fs::read_to_string(e.path()).unwrap();
            for d in serde_norway::Deserializer::from_str(&t) {
                let v = <Value as serde::Deserialize>::deserialize(d).unwrap();
                if let Some(id) = v.get("id").map(key_str) {
                    want.insert(id, v);
                }
            }
        }
        let (mut same, mut differ, mut missing, mut extra, mut err) = (0, 0, 0, 0, 0);
        let mut seen: HashSet<String> = HashSet::new();
        let mut shown = 0;
        for e in walkdir::WalkDir::new(&src).into_iter().filter_map(Result::ok) {
            let p = e.path().to_string_lossy().replace('\\', "/");
            if !e.file_type().is_file() || !p.ends_with(".yml") || !(p.contains("rule") || p.contains("deprecated") || p.contains("unsupported")) {
                continue;
            }
            let t = std::fs::read_to_string(e.path()).unwrap();
            let first: Value = match serde_norway::Deserializer::from_str(&t).next().map(|d| <Value as serde::Deserialize>::deserialize(d)) {
                Some(Ok(v)) => v,
                _ => continue,
            };
            let multi = t.contains("\n---");
            let is_corr = first.get("correlation").is_some();
            if !multi && !is_corr && first["logsource"]["category"] != vs("antivirus") && first["logsource"]["product"] != vs("windows") {
                continue;
            }
            if multi && !is_corr {
                continue;
            }
            match conv.convert_text(&t) {
                Ok(list) => {
                    for c in list {
                        for d in serde_norway::Deserializer::from_str(&c.yaml) {
                            let v = <Value as serde::Deserialize>::deserialize(d).unwrap();
                            let id = v.get("id").map(key_str).unwrap_or_default();
                            seen.insert(id.clone());
                            match want.get(&id) {
                                Some(w) if w["detection"] == v["detection"] && w["logsource"] == v["logsource"] => same += 1,
                                Some(w) => {
                                    differ += 1;
                                    if shown < 8 {
                                        shown += 1;
                                        eprintln!("DIFF {p}\n py: {:?}\n rs: {:?}", w["detection"], v["detection"]);
                                    }
                                }
                                None => {
                                    extra += 1;
                                    if shown < 8 {
                                        shown += 1;
                                        eprintln!("EXTRA {p} {id}");
                                    }
                                }
                            }
                        }
                    }
                }
                Err(_) => err += 1,
            }
        }
        for id in want.keys() {
            if !seen.contains(id) {
                missing += 1;
            }
        }
        eprintln!("parity: same {same}, differ {differ}, rust-only {extra}, python-only {missing}, rust errors {err}, python total {}", want.len());
        assert_eq!((differ, extra, missing), (0, 0, 0), "Rust conversion must equal the upstream Python converter");
    }
}

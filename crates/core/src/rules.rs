//! Rule metadata for display. Hayabusa reports only the rule file *name*; several files share a name
//! (e.g. the Security-4688 and Sysmon-1 conversions of one Sigma rule), so rules are resolved by ID.
//! Nothing here evaluates a rule against an event.

use anyhow::Result;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub struct RuleIndex {
    by_id: HashMap<String, PathBuf>,
    by_file: HashMap<String, Vec<PathBuf>>,
}

impl RuleIndex {
    pub fn build(rules_dir: &Path) -> Result<Self> {
        let re = regex::Regex::new(r"(?m)^id:\s*['\x22]?([0-9A-Za-z\-]+)")?;
        let mut by_id = HashMap::new();
        let mut by_file: HashMap<String, Vec<PathBuf>> = HashMap::new();
        for e in walkdir::WalkDir::new(rules_dir).into_iter().filter_map(Result::ok) {
            if !e.file_type().is_file() || e.path().extension().map(|x| x != "yml").unwrap_or(true) {
                continue;
            }
            by_file.entry(e.file_name().to_string_lossy().to_ascii_lowercase()).or_default().push(e.path().to_path_buf());
            if let Ok(t) = std::fs::read_to_string(e.path()) {
                for c in re.captures_iter(&t) {
                    by_id.entry(c[1].to_ascii_lowercase()).or_insert_with(|| e.path().to_path_buf());
                }
            }
        }
        Ok(Self { by_id, by_file })
    }
    pub fn path_for(&self, rule_id: &str) -> Option<&PathBuf> {
        self.by_id.get(&rule_id.to_ascii_lowercase())
    }
    /// Fallback for rule IDs Hayabusa generates internally (referenced rules of temporal correlations):
    /// find the file by name and the document by title. Returns (path, original id).
    pub fn find_by_file_title(&self, file: &str, title: &str) -> Option<(PathBuf, String)> {
        for p in self.by_file.get(&file.to_ascii_lowercase())? {
            let Ok(t) = std::fs::read_to_string(p) else { continue };
            for d in t.split("\n---") {
                if let Ok(y) = serde_norway::from_str::<serde_norway::Value>(d) {
                    if let Ok(v) = serde_json::to_value(y) {
                        if v.get("title").and_then(Value::as_str) == Some(title) {
                            if let Some(id) = v.get("id").and_then(Value::as_str) {
                                return Some((p.clone(), id.to_string()));
                            }
                        }
                    }
                }
            }
        }
        None
    }
    pub fn len(&self) -> usize {
        self.by_id.len()
    }
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct RuleInfo {
    pub rule_id: String,
    pub title: String,
    pub path: String,
    pub sha256: String,
    pub yaml: String,
    pub modified: String,
    pub status: String,
    pub level: String,
    pub referenced_fields: Vec<Value>,
    pub correlation: Value,
}

/// Load the YAML document with the given id from a (possibly multi-document) rule file.
pub fn load_rule(path: &Path, rule_id: &str) -> Result<RuleInfo> {
    let text = std::fs::read_to_string(path)?;
    let sha256 = crate::util::sha256_bytes(text.as_bytes());
    let docs: Vec<&str> = text.split("\n---").collect();
    let mut chosen_text = text.as_str();
    let mut chosen: Value = Value::Null;
    for d in &docs {
        let v: Value = match serde_norway::from_str::<serde_norway::Value>(d) {
            Ok(y) => serde_json::to_value(y).unwrap_or(Value::Null),
            Err(_) => continue,
        };
        if v.get("id").and_then(Value::as_str).map(|x| x.eq_ignore_ascii_case(rule_id)).unwrap_or(false) {
            chosen = v;
            chosen_text = d;
            break;
        }
    }
    if chosen.is_null() {
        if let Some(d) = docs.first() {
            chosen = serde_norway::from_str::<serde_norway::Value>(d).ok().and_then(|y| serde_json::to_value(y).ok()).unwrap_or(Value::Null);
        }
    }
    let gs = |k: &str| chosen.get(k).map(|v| v.as_str().map(String::from).unwrap_or_else(|| v.to_string())).unwrap_or_default();
    let mut referenced = referenced_fields(chosen.get("detection").unwrap_or(&Value::Null));
    // A correlation rule references other rules; show their fields too.
    let correlation = chosen.get("correlation").cloned().unwrap_or(Value::Null);
    if !correlation.is_null() {
        for d in &docs {
            if let Ok(y) = serde_norway::from_str::<serde_norway::Value>(d) {
                if let Ok(v) = serde_json::to_value(y) {
                    if v.get("correlation").is_none() {
                        if let Some(det) = v.get("detection") {
                            for mut f in referenced_fields(det) {
                                f["from_rule"] = json!(v.get("name").or(v.get("id")).cloned().unwrap_or(Value::Null));
                                referenced.push(f);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(RuleInfo {
        rule_id: rule_id.to_string(),
        title: gs("title"),
        path: path.to_string_lossy().into_owned(),
        sha256,
        yaml: chosen_text.trim_start_matches('-').trim().to_string(),
        modified: if gs("modified").is_empty() { gs("date") } else { gs("modified") },
        status: gs("status"),
        level: gs("level"),
        referenced_fields: referenced,
        correlation,
    })
}

/// Fields named in a Sigma `detection` block: [{selection, field, modifiers, values}].
pub fn referenced_fields(det: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let Some(m) = det.as_object() else { return out };
    for (sel, body) in m {
        if sel == "condition" || sel == "timeframe" {
            continue;
        }
        let push_map = |out: &mut Vec<Value>, mm: &serde_json::Map<String, Value>| {
            for (k, v) in mm {
                let mut parts = k.split('|');
                let field = parts.next().unwrap_or("").to_string();
                let mods: Vec<&str> = parts.collect();
                let values: Vec<Value> = match v {
                    Value::Array(a) => a.clone(),
                    o => vec![o.clone()],
                };
                out.push(json!({"selection": sel, "field": field, "modifiers": mods, "values": values}));
            }
        };
        match body {
            Value::Object(mm) => push_map(&mut out, mm),
            Value::Array(a) => {
                for item in a {
                    match item {
                        Value::Object(mm) => push_map(&mut out, mm),
                        other => out.push(json!({"selection": sel, "field": "(keyword)", "modifiers": [], "values": [other]})),
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// For display: the event's own value for each field the rule references. Not a match result.
pub fn field_values_for_display(referenced: &[Value], event_data: &Value) -> Vec<Value> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for f in referenced {
        let name = f["field"].as_str().unwrap_or("");
        if name.is_empty() || name == "(keyword)" || !seen.insert(name.to_string()) {
            continue;
        }
        let v = crate::extract::lookup(event_data, name);
        out.push(json!({"field": name, "event_value": v, "rule_condition": {"modifiers": f["modifiers"], "values": f["values"], "selection": f["selection"]}}));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extracts_fields_and_modifiers() {
        let det = json!({"selection": {"Channel": "Security", "EventID": 4625, "CommandLine|contains|all": ["a", "b"]}, "filter": [{"IpAddress": "-"}], "condition": "selection and not filter"});
        let f = referenced_fields(&det);
        assert_eq!(f.len(), 4);
        assert!(f.iter().any(|x| x["field"] == "CommandLine" && x["modifiers"] == json!(["contains", "all"])));
    }
}

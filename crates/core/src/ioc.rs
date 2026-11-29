//! IOC list -> Sigma rules for Hayabusa. Hayabusa 4.4.0 has no IOC feature of its own, so each IOC
//! becomes a plain Sigma rule with an explicit Channel and EventID (Hayabusa's channel filter skips
//! rules without a Channel) and the `author`/`date` fields Hayabusa requires. IOC hits then come out
//! of Hayabusa in the same format as every other detection.
//!
//! Input: one IOC per line, `value` or `type,value[,comment]`. Types: ip, cidr, domain, md5, sha1,
//! sha256. Lines starting with # are comments. Type is detected when omitted.

use anyhow::{bail, Result};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IocType {
    Ip,
    Cidr,
    Domain,
    Md5,
    Sha1,
    Sha256,
}

impl IocType {
    pub fn name(&self) -> &'static str {
        match self {
            IocType::Ip => "ip",
            IocType::Cidr => "cidr",
            IocType::Domain => "domain",
            IocType::Md5 => "md5",
            IocType::Sha1 => "sha1",
            IocType::Sha256 => "sha256",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "ip" | "ipv4" | "ipv6" | "ip-dst" | "ip-src" => IocType::Ip,
            "cidr" | "subnet" => IocType::Cidr,
            "domain" | "hostname" | "fqdn" => IocType::Domain,
            "md5" => IocType::Md5,
            "sha1" => IocType::Sha1,
            "sha256" => IocType::Sha256,
            _ => return None,
        })
    }
}

pub fn detect(v: &str) -> Option<IocType> {
    let t = v.trim();
    if t.parse::<std::net::IpAddr>().is_ok() {
        return Some(IocType::Ip);
    }
    if let Some((ip, bits)) = t.split_once('/') {
        if ip.parse::<std::net::IpAddr>().is_ok() && bits.parse::<u8>().is_ok() {
            return Some(IocType::Cidr);
        }
    }
    if t.chars().all(|c| c.is_ascii_hexdigit()) {
        return match t.len() {
            32 => Some(IocType::Md5),
            40 => Some(IocType::Sha1),
            64 => Some(IocType::Sha256),
            _ => None,
        };
    }
    let re = regex::Regex::new(r"^(?i)(\*\.)?([a-z0-9-]{1,63}\.)+[a-z]{2,63}\.?$").unwrap();
    if re.is_match(t) {
        return Some(IocType::Domain);
    }
    None
}

pub fn parse_list(text: &str) -> Result<BTreeMap<IocType, Vec<String>>> {
    let mut m: BTreeMap<IocType, Vec<String>> = BTreeMap::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split([',', '\t']).map(|s| s.trim()).collect();
        let (ty, val) = match parts.as_slice() {
            [a, b, ..] if IocType::parse(a).is_some() => (IocType::parse(a).unwrap(), b.to_string()),
            [a, ..] => match detect(a) {
                Some(t) => (t, a.to_string()),
                None => bail!("line {}: cannot tell what kind of IOC {:?} is (use type,value)", n + 1, a),
            },
            _ => continue,
        };
        let val = match ty {
            IocType::Md5 | IocType::Sha1 | IocType::Sha256 => val.to_ascii_uppercase(),
            IocType::Domain => val.trim_end_matches('.').trim_start_matches("*.").to_ascii_lowercase(),
            _ => val,
        };
        if ty != IocType::Cidr && ty != IocType::Domain && detect(&val) != Some(ty.clone()) {
            bail!("line {}: {:?} is not a valid {}", n + 1, val, ty.name());
        }
        m.entry(ty).or_default().push(val);
    }
    for v in m.values_mut() {
        v.sort();
        v.dedup();
    }
    Ok(m)
}

fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}
fn ylist(indent: &str, vals: &[String]) -> String {
    vals.iter().map(|v| format!("{indent}- {}\n", q(v))).collect()
}
fn uuid_from(seed: &str) -> String {
    let h = crate::util::sha256_bytes(seed.as_bytes());
    format!("{}-{}-5{}-a{}-{}", &h[0..8], &h[8..12], &h[13..16], &h[17..20], &h[20..32])
}

struct Target {
    tag: &'static str,
    channel: &'static str,
    service: &'static str,
    event_ids: &'static [i64],
    fields: &'static [&'static str],
    modifier: &'static str,
}

fn targets(t: &IocType) -> Vec<Target> {
    const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
    match t {
        IocType::Ip | IocType::Cidr => {
            let m = if *t == IocType::Cidr { "|cidr" } else { "" };
            vec![
                Target { tag: "sysmon-network", channel: SYSMON, service: "sysmon", event_ids: &[3], fields: &["DestinationIp", "SourceIp"], modifier: m },
                Target { tag: "security-logon", channel: "Security", service: "security", event_ids: &[4624, 4625, 4648, 4768, 4769, 4771, 5140, 5145], fields: &["IpAddress"], modifier: m },
                Target { tag: "security-wfp", channel: "Security", service: "security", event_ids: &[5156, 5157], fields: &["SourceAddress", "DestAddress"], modifier: m },
                Target { tag: "rdp-auth", channel: "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", service: "terminalservices-remoteconnectionmanager", event_ids: &[1149], fields: &["Param3"], modifier: m },
                Target { tag: "rdp-session", channel: "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", service: "terminalservices-localsessionmanager", event_ids: &[21, 22, 24, 25], fields: &["Address"], modifier: m },
            ]
        }
        IocType::Domain => vec![
            Target { tag: "sysmon-dns", channel: SYSMON, service: "sysmon", event_ids: &[22], fields: &["QueryName"], modifier: "|endswith" },
            Target { tag: "sysmon-network", channel: SYSMON, service: "sysmon", event_ids: &[3], fields: &["DestinationHostname"], modifier: "|endswith" },
        ],
        IocType::Md5 | IocType::Sha1 | IocType::Sha256 => vec![
            Target { tag: "sysmon-hashes", channel: SYSMON, service: "sysmon", event_ids: &[1, 6, 7, 23, 26, 29], fields: &["Hashes"], modifier: "|contains" },
            Target { tag: "sysmon-stream-hash", channel: SYSMON, service: "sysmon", event_ids: &[15], fields: &["Hash"], modifier: "|contains" },
        ],
    }
}

/// Render the Sigma rules for one IOC list. Returns (file name, YAML) pairs.
pub fn render_rules(list_name: &str, source_sha256: &str, iocs: &BTreeMap<IocType, Vec<String>>, date: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (ty, vals) in iocs {
        if vals.is_empty() {
            continue;
        }
        for t in targets(ty) {
            let mut values = vals.clone();
            if *ty == IocType::Ip && t.tag == "security-logon" {
                // Kerberos events log IPv4 as ::ffff:a.b.c.d
                let mapped: Vec<String> = vals.iter().filter(|v| v.contains('.')).map(|v| format!("::ffff:{v}")).collect();
                values.extend(mapped);
            }
            if *ty == IocType::Domain {
                // endswith '.evil.com' and the bare 'evil.com' (endswith covers the exact value too)
                values = vals.to_vec();
            }
            let id = uuid_from(&format!("{list_name}|{}|{}|{}", ty.name(), t.tag, values.join(",")));
            let mut det = String::new();
            let mut sels = Vec::new();
            for (i, f) in t.fields.iter().enumerate() {
                let s = format!("selection_{}", i + 1);
                det.push_str(&format!("    {s}:\n        Channel: {}\n        EventID:\n{}        {}{}:\n{}", q(t.channel), t.event_ids.iter().map(|e| format!("            - {e}\n")).collect::<String>(), f, t.modifier, ylist("            ", &values)));
                sels.push(s);
            }
            det.push_str(&format!("    condition: {}\n", sels.join(" or ")));
            let yaml = format!(
                "title: 'IOC match: {} from list {} ({})'\nid: {id}\nstatus: test\ndescription: 'Generated by soc-tool from IOC list {} (sha256 {}). Matches {} value(s) of type {} in {}.'\nauthor: soc-tool IOC generator\ndate: {date}\ntags:\n    - ioc\n    - ioc.{}\nlogsource:\n    product: windows\n    service: {}\ndetection:\n{det}falsepositives:\n    - Indicator overlaps with legitimate infrastructure\nlevel: high\nruletype: Sigma\n",
                ty.name(), list_name.replace('\'', ""), t.tag, list_name.replace('\'', ""), source_sha256, vals.len(), ty.name(), t.channel, ty.name(), t.service
            );
            out.push((format!("ioc_{}_{}_{}.yml", sanitize(list_name), ty.name(), t.tag), yaml));
        }
    }
    out
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect()
}

pub fn generate_from_file(input: &Path, out_dir: &Path) -> Result<usize> {
    let text = std::fs::read_to_string(input)?;
    let iocs = parse_list(&text)?;
    let name = input.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "iocs".into());
    let sha = crate::util::sha256_bytes(text.as_bytes());
    let date = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let rules = render_rules(&name, &sha, &iocs, &date);
    for (f, y) in &rules {
        std::fs::write(out_dir.join(f), y.replace("\r\n", "\n"))?;
    }
    Ok(rules.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_types() {
        assert_eq!(detect("10.0.0.5"), Some(IocType::Ip));
        assert_eq!(detect("10.0.0.0/8"), Some(IocType::Cidr));
        assert_eq!(detect("evil.example.com"), Some(IocType::Domain));
        assert_eq!(detect(&"a".repeat(64)), Some(IocType::Sha256));
        assert_eq!(detect("not an ioc"), None);
    }
    #[test]
    fn renders_valid_yaml_with_required_fields() {
        let m = parse_list("10.0.0.5\nsha256,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nevil.com").unwrap();
        let r = render_rules("case1", "abc", &m, "2026-11-23");
        assert!(!r.is_empty());
        for (_, y) in &r {
            let v: serde_norway::Value = serde_norway::from_str(y).expect("valid yaml");
            assert!(v.get("author").is_some() && v.get("date").is_some() && v.get("id").is_some());
            assert!(y.contains("Channel:"));
        }
        assert!(r.iter().any(|(_, y)| y.contains("::ffff:10.0.0.5")));
    }
}

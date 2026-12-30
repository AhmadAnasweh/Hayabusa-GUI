//! Tantivy index for raw events and alerts (one index, `kind` = event|alert).
//! Query bar syntax is Lucene-like: `EventID:4624 AND IpAddress:10.0.0.5 NOT host:dc01 "psexec"`.
//! Capitalised field names that are not index fields are looked up inside the event data
//! (`TargetUserName:jdoe` == `data.TargetUserName:jdoe`).

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use tantivy::collector::{Count, TopDocs};
use tantivy::query::{AllQuery, BooleanQuery, Occur, Query, QueryParser, RangeQuery, TermQuery, TermSetQuery};
use tantivy::schema::{
    Field, IndexRecordOption, JsonObjectOptions, NumericOptions, Schema, TextFieldIndexing, TextOptions, Value as TValue, FAST, INDEXED, STORED,
};
use tantivy::tokenizer::{LowerCaser, RawTokenizer, RemoveLongFilter, SimpleTokenizer, TextAnalyzer, TokenStream};
use tantivy::{Index, IndexReader, IndexWriter, Order, ReloadPolicy, TantivyDocument, Term};

pub struct Fields {
    pub uid: Field,
    pub kind: Field,
    pub alert_id: Field,
    pub ts: Field,
    pub host: Field,
    pub computer: Field,
    pub channel: Field,
    pub provider: Field,
    pub event_id: Field,
    pub record_id: Field,
    pub file_id: Field,
    pub level: Field,
    pub rule_id: Field,
    pub rule_title: Field,
    pub user: Field,
    pub ip: Field,
    pub data: Field,
    pub text: Field,
    pub raw: Field,
}

pub struct SearchIndex {
    pub index: Index,
    pub reader: IndexReader,
    pub f: Fields,
    schema: Schema,
    /// Event field names found in the index (`data.<name>`), read once per reload: lets field names in
    /// queries be written in any case and fills the filter builder's field list.
    data_fields: parking_lot::RwLock<Option<std::sync::Arc<Vec<String>>>>,
}

/// One structured filter of the search page (the filter builder and right-click include / exclude).
/// Compiled straight to index queries, so values never go through the query syntax.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Filter {
    pub field: String,
    /// is | contains | exists | one_of | between
    pub op: String,
    pub value: String,
    pub values: Vec<String>,
    /// "is not", "does not contain", "does not exist", "is none of", "not between"
    pub negate: bool,
    /// kept in the list but not applied
    pub disabled: bool,
}

/// Where a field name points in the index.
enum Target {
    /// keyword field: whole value, lower case (host, channel, user, ip, ...)
    Keyword(Field),
    /// number field (event_id, record_id, level, ...)
    Number(Field),
    /// time (ts, µs)
    Time,
    /// analysed text field (rule_title, text)
    Text(Field),
    /// a field inside the event data (`data.<path>`)
    Data(String),
}

/// Index fields under the names analysts use; everything else is an event data field.
fn core_field(name: &str) -> Option<&'static str> {
    Some(match name.to_ascii_lowercase().as_str() {
        "eventid" | "event_id" | "eid" | "event.code" => "event_id",
        "computer" | "host" | "hostname" | "host.name" => "host",
        "computer_name" => "computer",
        "channel" => "channel",
        "provider" | "provider_name" => "provider",
        "recordid" | "record_id" | "eventrecordid" => "record_id",
        "level" | "severity" => "level",
        "rule" | "ruletitle" | "rule_title" => "rule_title",
        "ruleid" | "rule_id" => "rule_id",
        "user" | "username" => "user",
        "ip" => "ip",
        "kind" => "kind",
        "text" => "text",
        "ts" | "time" | "@timestamp" => "ts",
        _ => return None,
    })
}

/// Characters that mean something to the query syntax. A bare word that contains one is searched as a
/// phrase (Windows paths, `NT AUTHORITY\SYSTEM`, URLs, command-line switches).
fn has_syntax_chars(s: &str) -> bool {
    s.chars().any(|c| matches!(c, '\\' | '/' | ':' | '[' | ']' | '{' | '}' | '~' | '^' | '!' | '(' | ')' | '+' | '<' | '>' | '=' | '&' | '|' | '?'))
}

fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Split a query into words, quoted phrases (kept with their quotes) and parentheses.
fn split_query(q: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut chars = q.chars().peekable();
    while let Some(c) = chars.next() {
        if in_q {
            cur.push(c);
            if c == '\\' {
                if let Some(&n) = chars.peek() {
                    if n == '"' {
                        cur.push(n);
                        chars.next();
                    }
                }
            } else if c == '"' {
                in_q = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_q = true;
                cur.push(c);
            }
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            '(' if cur.is_empty() => out.push("(".into()),
            ')' => {
                // a closing parenthesis ends a word unless the word is a range like [a TO b)
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                out.push(")".into());
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Inside a quoted phrase a backslash is an escape character for the parser; analysts type Windows paths.
fn fix_phrase(p: &str) -> String {
    let inner = p.trim_start_matches('"');
    let inner = inner.strip_suffix('"').unwrap_or(inner);
    let mut s = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek() == Some(&'"') {
            s.push('"');
            chars.next();
        } else {
            s.push(c);
        }
    }
    quote(&s)
}

fn build_schema() -> (Schema, Fields) {
    let mut b = Schema::builder();
    let kw_idx = TextFieldIndexing::default().set_tokenizer("kw").set_index_option(IndexRecordOption::Basic);
    let kw = TextOptions::default().set_indexing_options(kw_idx.clone()).set_stored();
    let kw_fast = TextOptions::default().set_indexing_options(kw_idx).set_stored().set_fast("raw");
    // "soc_text": Tantivy's default text analysis, but words up to 256 characters stay in the index (the default
    // drops 40+: every SHA-1 and SHA-256 hash). Indexes created by older builds keep "default".
    let txt_idx = TextFieldIndexing::default().set_tokenizer("soc_text").set_index_option(IndexRecordOption::WithFreqsAndPositions);
    let num = NumericOptions::default() | INDEXED | STORED | FAST;
    let f = Fields {
        uid: b.add_u64_field("uid", num.clone()),
        kind: b.add_text_field("kind", kw.clone()),
        alert_id: b.add_u64_field("alert_id", num.clone()),
        ts: b.add_i64_field("ts", num.clone()),
        host: b.add_text_field("host", kw_fast.clone()),
        computer: b.add_text_field("computer", kw.clone()),
        channel: b.add_text_field("channel", kw_fast),
        provider: b.add_text_field("provider", kw.clone()),
        event_id: b.add_u64_field("event_id", num.clone()),
        record_id: b.add_u64_field("record_id", num.clone()),
        file_id: b.add_u64_field("file_id", num.clone()),
        level: b.add_u64_field("level", num),
        rule_id: b.add_text_field("rule_id", kw.clone()),
        rule_title: b.add_text_field("rule_title", TextOptions::default().set_indexing_options(txt_idx.clone()).set_stored()),
        user: b.add_text_field("user", kw.clone()),
        ip: b.add_text_field("ip", kw),
        data: b.add_json_field("data", JsonObjectOptions::default().set_indexing_options(txt_idx.clone())),
        text: b.add_text_field("text", TextOptions::default().set_indexing_options(txt_idx)),
        raw: b.add_text_field("raw", TextOptions::default().set_stored()),
    };
    (b.build(), f)
}

fn register(index: &Index) {
    index.tokenizers().register("kw", TextAnalyzer::builder(RawTokenizer::default()).filter(LowerCaser).build());
    index.tokenizers().register("soc_text", TextAnalyzer::builder(SimpleTokenizer::default()).filter(RemoveLongFilter::limit(256)).filter(LowerCaser).build());
}

impl SearchIndex {
    pub fn open_or_create(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let (schema, f) = build_schema();
        let index = if dir.join("meta.json").exists() {
            Index::open_in_dir(dir).context("open search index")?
        } else {
            Index::create_in_dir(dir, schema.clone()).context("create search index")?
        };
        register(&index);
        let reader = index.reader_builder().reload_policy(ReloadPolicy::Manual).try_into()?;
        Ok(Self { index, reader, f, schema, data_fields: parking_lot::RwLock::new(None) })
    }

    pub fn writer(&self) -> Result<IndexWriter> {
        Ok(self.index.writer_with_num_threads(4, 1_000_000_000)?)
    }

    fn events_query(&self, file_id: Option<i64>) -> Box<dyn Query> {
        let kind: Box<dyn Query> = Box::new(TermQuery::new(Term::from_field_text(self.f.kind, "event"), IndexRecordOption::Basic));
        match file_id {
            None => kind,
            Some(id) => Box::new(BooleanQuery::new(vec![(Occur::Must, kind), (Occur::Must, Box::new(TermQuery::new(Term::from_field_u64(self.f.file_id, id as u64), IndexRecordOption::Basic)) as Box<dyn Query>)])),
        }
    }
    /// Raw events in the index: of the whole case, or of one evidence file.
    pub fn event_count(&self, file_id: Option<i64>) -> Result<usize> {
        Ok(self.reader.searcher().search(&*self.events_query(file_id), &Count)?)
    }
    /// Detections in the index.
    pub fn alert_count(&self) -> Result<usize> {
        Ok(self.reader.searcher().search(&TermQuery::new(Term::from_field_text(self.f.kind, "alert"), IndexRecordOption::Basic), &Count)?)
    }
    /// Take the raw events of one evidence file out again (it is read once more).
    pub fn delete_events_of(&self, w: &IndexWriter, file_id: i64) -> Result<()> {
        w.delete_query(self.events_query(Some(file_id)))?;
        Ok(())
    }
    pub fn delete_alerts(&self, w: &IndexWriter) -> Result<()> {
        w.delete_query(Box::new(TermQuery::new(Term::from_field_text(self.f.kind, "alert"), IndexRecordOption::Basic)))?;
        Ok(())
    }

    pub fn reload(&self) -> Result<()> {
        self.reader.reload()?;
        *self.data_fields.write() = None;
        Ok(())
    }

    pub fn event_doc(&self, e: &crate::extract::NormEvent, raw: &Value, users: &[String], ips: &[String]) -> TantivyDocument {
        let f = &self.f;
        let mut d = TantivyDocument::default();
        d.add_u64(f.uid, e.uid as u64);
        d.add_text(f.kind, "event");
        d.add_i64(f.ts, e.ts);
        d.add_text(f.host, &e.host);
        d.add_text(f.computer, &e.computer);
        d.add_text(f.channel, &e.channel);
        d.add_text(f.provider, &e.provider);
        d.add_u64(f.event_id, e.event_id.max(0) as u64);
        d.add_u64(f.record_id, e.record_id);
        d.add_u64(f.file_id, e.file_id as u64);
        d.add_u64(f.level, 0);
        for u in users {
            d.add_text(f.user, u);
        }
        for i in ips {
            d.add_text(f.ip, i);
        }
        d.add_object(f.data, e.data.clone().into_iter().map(|(k, v)| (k, tantivy::schema::OwnedValue::from(v))).collect());
        d.add_text(f.text, e.text_blob());
        d.add_text(f.raw, serde_json::to_string(raw).unwrap_or_default());
        d
    }

    #[allow(clippy::too_many_arguments)]
    pub fn alert_doc(&self, alert_id: i64, uid: Option<i64>, a: &crate::hayabusa::AlertRow, host: &str, file_id: Option<i64>, users: &[String], ips: &[String]) -> TantivyDocument {
        let f = &self.f;
        let mut d = TantivyDocument::default();
        d.add_u64(f.uid, uid.unwrap_or(0) as u64);
        d.add_text(f.kind, "alert");
        d.add_u64(f.alert_id, alert_id as u64);
        d.add_i64(f.ts, a.ts);
        d.add_text(f.host, host);
        d.add_text(f.computer, &a.computer);
        d.add_text(f.channel, &a.channel);
        d.add_text(f.provider, &a.provider);
        d.add_u64(f.event_id, a.event_id.unwrap_or(0).max(0) as u64);
        d.add_u64(f.record_id, a.record_id.unwrap_or(0));
        d.add_u64(f.file_id, file_id.unwrap_or(0) as u64);
        d.add_u64(f.level, crate::level_num(&a.level) as u64);
        d.add_text(f.rule_id, &a.rule_id);
        d.add_text(f.rule_title, &a.rule_title);
        for u in users {
            d.add_text(f.user, u);
        }
        for i in ips {
            d.add_text(f.ip, i);
        }
        if let Value::Object(m) = &a.all_fields {
            d.add_object(f.data, m.clone().into_iter().map(|(k, v)| (k, tantivy::schema::OwnedValue::from(v))).collect());
        }
        let mut blob = format!("{} {} {} ", a.rule_title, a.mitre_tags.join(" "), a.mitre_tactics.join(" "));
        blob.push_str(&a.details.to_string());
        blob.push(' ');
        blob.push_str(&a.all_fields.to_string());
        d.add_text(f.text, blob);
        d
    }

    fn known_field(&self, name: &str) -> bool {
        self.schema.get_field(name).is_ok()
    }

    /// Names of the event data fields in the index (JSON paths of `data`), sorted. Read from the term
    /// dictionaries by jumping from one path to the next (a few hundred seeks per segment), cached until the
    /// next reload.
    pub fn data_fields(&self) -> std::sync::Arc<Vec<String>> {
        if let Some(v) = self.data_fields.read().clone() {
            return v;
        }
        let mut set = std::collections::BTreeSet::new();
        let searcher = self.reader.searcher();
        for seg in searcher.segment_readers() {
            let Ok(inv) = seg.inverted_index(self.f.data) else { continue };
            let dict = inv.terms();
            let mut start: Vec<u8> = Vec::new();
            for _ in 0..20_000 {
                let Ok(mut st) = dict.range().ge(&start).into_stream() else { break };
                if !st.advance() {
                    break;
                }
                let k = st.key();
                let end = k.iter().position(|&b| b == 0).unwrap_or(k.len());
                let path = &k[..end];
                if !path.is_empty() {
                    set.insert(String::from_utf8_lossy(path).replace('\u{1}', "."));
                }
                start = path.to_vec();
                start.push(1);
                if end == k.len() {
                    // not a JSON term (should not happen): step past it
                    start = k.to_vec();
                    start.push(0);
                }
            }
        }
        let v = std::sync::Arc::new(set.into_iter().collect::<Vec<_>>());
        *self.data_fields.write() = Some(v.clone());
        v
    }

    /// The index target of a field name as typed by the analyst (any letter case, with or without `data.`).
    /// An event field spelt exactly as in the event wins (Sysmon's `User`); then the index fields under their
    /// usual names (`EventID`, `host`, `user`, `rule`); then event fields in any letter case.
    fn target_opt(&self, name: &str) -> Option<Target> {
        let f = &self.f;
        let bare = name.strip_prefix("data.").unwrap_or(name);
        let fields = self.data_fields();
        if name.starts_with("data.") || bare.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
            if let Some(exact) = fields.iter().find(|x| String::as_str(x) == bare) {
                return Some(Target::Data(exact.clone()));
            }
        }
        if !name.starts_with("data.") {
            if let Some(c) = core_field(name).or_else(|| if self.known_field(name) && name != "data" && name != "raw" { Some("") } else { None }) {
                let field_name = if c.is_empty() { name } else { c };
                return Some(match field_name {
                    "ts" => Target::Time,
                    "event_id" => Target::Number(f.event_id),
                    "record_id" => Target::Number(f.record_id),
                    "level" => Target::Number(f.level),
                    "uid" => Target::Number(f.uid),
                    "alert_id" => Target::Number(f.alert_id),
                    "file_id" => Target::Number(f.file_id),
                    "rule_title" => Target::Text(f.rule_title),
                    "text" => Target::Text(f.text),
                    other => Target::Keyword(self.schema.get_field(other).unwrap_or(f.text)),
                });
            }
        }
        if let Some(ci) = fields.iter().find(|x| x.eq_ignore_ascii_case(bare)) {
            return Some(Target::Data(ci.clone()));
        }
        if name.starts_with("data.") {
            return Some(Target::Data(bare.to_string()));
        }
        None
    }
    fn target(&self, name: &str) -> Target {
        self.target_opt(name).unwrap_or_else(|| Target::Data(name.strip_prefix("data.").unwrap_or(name).to_string()))
    }

    /// The field name the query parser understands for this target.
    fn parser_name(&self, t: &Target) -> String {
        match t {
            Target::Time => "ts".into(),
            Target::Keyword(x) | Target::Number(x) | Target::Text(x) => self.schema.get_field_name(*x).to_string(),
            Target::Data(p) => format!("data.{p}"),
        }
    }

    /// Make a typed query safe for the parser while keeping its Lucene meaning:
    /// * field names in any case (`image:` = `Image:`), friendly names (`EventID`, `host`, `rule`);
    /// * words with syntax characters become phrases (`C:\Windows\System32\cmd.exe`, `NT AUTHORITY\SYSTEM`);
    /// * a backslash inside quotes is a character, not an escape;
    /// * `-word` is the text "-word" (command-line switches), `-field:value` and `NOT` exclude;
    /// * a query made only of exclusions matches everything else (`NOT EventID:4624`);
    /// * `level:high` = `level:4`.
    pub fn rewrite_query(&self, q: &str) -> String {
        let field_re = regex::Regex::new(r"^([A-Za-z_@][A-Za-z0-9_.@]*):(.*)$").unwrap();
        let mut out: Vec<String> = Vec::new();
        let mut positive = false;
        let mut negate_next = false;
        // Exclusions are written as "-x": the parser reads "a AND NOT b" as nothing, "a -b" correctly.
        let neg_prefix = |neg: bool| if neg { "-" } else { "" };
        for tok in split_query(q) {
            let upper = tok.to_ascii_uppercase();
            match upper.as_str() {
                "AND" | "&&" => {
                    out.push("AND".into());
                    continue;
                }
                "OR" | "||" => {
                    out.push("OR".into());
                    continue;
                }
                "NOT" | "!" => {
                    if out.last().map(|x| x == "AND").unwrap_or(false) {
                        out.pop();
                    }
                    negate_next = !negate_next;
                    continue;
                }
                "(" => {
                    let neg = std::mem::take(&mut negate_next);
                    if !neg {
                        positive = true;
                    }
                    out.push(format!("{}(", neg_prefix(neg)));
                    continue;
                }
                ")" => {
                    out.push(tok);
                    continue;
                }
                _ => {}
            }
            let mut t = tok.as_str();
            let mut neg = std::mem::take(&mut negate_next);
            if let Some(rest) = t.strip_prefix('-') {
                if rest.starts_with('"') || field_re.captures(rest).is_some_and(|c| self.target_opt(&c[1]).is_some()) {
                    if out.last().map(|x| x == "AND").unwrap_or(false) {
                        out.pop();
                    }
                    neg = !neg;
                    t = rest;
                } else {
                    // a command-line switch (-enc, -nop): the text itself
                    out.push(format!("{}{}", neg_prefix(neg), quote(t)));
                    if !neg {
                        positive = true;
                    }
                    continue;
                }
            } else if let Some(rest) = t.strip_prefix('+') {
                t = rest;
            }
            if !neg {
                positive = true;
            }
            let pre = neg_prefix(neg);
            if t.starts_with('"') {
                out.push(format!("{pre}{}", fix_phrase(t)));
                continue;
            }
            if let Some(c) = field_re.captures(t) {
                let name = &c[1];
                let value = &c[2];
                // C:\path is a path, http://x a link: not fields
                let pathlike = value.starts_with('\\') || value.starts_with('/');
                let target = if pathlike || value.is_empty() { None } else { self.target_opt(name) };
                if let Some(target) = target {
                    let fname = self.parser_name(&target);
                    let v = if value.starts_with('"') {
                        fix_phrase(value)
                    } else if value.starts_with('[') || value.starts_with('{') || value == "*" {
                        value.to_string()
                    } else if fname == "level" {
                        match value.to_ascii_lowercase().as_str() {
                            "critical" | "high" | "medium" | "low" | "informational" | "info" => crate::level_num(value).to_string(),
                            _ => value.to_string(),
                        }
                    } else if value.contains('*') && !has_syntax_chars(value) && matches!(target, Target::Data(_) | Target::Text(_)) {
                        // wildcards inside words: the words themselves (the index holds words)
                        let w = value.replace('*', " ");
                        let w = w.trim();
                        if w.contains(' ') { quote(w) } else { w.to_string() }
                    } else if has_syntax_chars(value) || value.contains('*') {
                        quote(value)
                    } else {
                        value.to_string()
                    };
                    out.push(format!("{pre}{fname}:{v}"));
                    continue;
                }
            }
            // free text
            let word = t.trim_matches('*');
            if word.is_empty() {
                out.push(format!("{pre}*"));
            } else if has_syntax_chars(word) || word.contains('*') {
                out.push(format!("{pre}{}", quote(word)));
            } else {
                out.push(format!("{pre}{word}"));
            }
        }
        if !positive && !out.is_empty() {
            out.insert(0, "*".into());
        }
        out.join(" ")
    }

    /// One structured filter as an index query (None when it filters nothing, e.g. an empty value).
    pub fn filter_query(&self, flt: &Filter) -> Result<Option<Box<dyn Query>>> {
        if flt.disabled || flt.field.trim().is_empty() {
            return Ok(None);
        }
        let target = self.target(flt.field.trim());
        let op = flt.op.as_str();
        let q: Option<Box<dyn Query>> = match op {
            "exists" => self.exists_query(&target)?,
            "one_of" => {
                let mut sh: Vec<(Occur, Box<dyn Query>)> = Vec::new();
                for v in flt.values.iter().chain(std::iter::once(&flt.value)).filter(|v| !v.trim().is_empty()) {
                    if let Some(x) = self.is_query(&target, v)? {
                        sh.push((Occur::Should, x));
                    }
                }
                if sh.is_empty() { None } else { Some(Box::new(BooleanQuery::new(sh))) }
            }
            "between" => {
                let lo = flt.values.first().map(|s| s.trim()).filter(|s| !s.is_empty());
                let hi = flt.values.get(1).map(|s| s.trim()).filter(|s| !s.is_empty());
                self.between_query(&target, lo, hi)?
            }
            "contains" => {
                if flt.value.trim().is_empty() { None } else { self.contains_query(&target, &flt.value)? }
            }
            _ => {
                if flt.value.trim().is_empty() { None } else { self.is_query(&target, &flt.value)? }
            }
        };
        let Some(q) = q else {
            // "is" on a value the index cannot hold (e.g. text in a number field): matches nothing
            if flt.negate || (op != "is" && op != "one_of") {
                return Ok(None);
            }
            return Ok(Some(Box::new(BooleanQuery::new(vec![(Occur::MustNot, Box::new(AllQuery) as Box<dyn Query>), (Occur::Must, Box::new(AllQuery))]))));
        };
        if flt.negate {
            return Ok(Some(Box::new(BooleanQuery::new(vec![(Occur::Must, Box::new(AllQuery) as Box<dyn Query>), (Occur::MustNot, q)]))));
        }
        Ok(Some(q))
    }

    fn tokens(&self, field: Field, value: &str) -> Result<Vec<String>> {
        let mut analyzer = self.index.tokenizer_for_field(field)?;
        let mut out = Vec::new();
        let mut stream = analyzer.token_stream(value);
        while stream.advance() {
            out.push(stream.token().text.clone());
        }
        Ok(out)
    }

    fn data_term(&self, path: &str, token: &str) -> Term {
        let mut t = Term::from_field_json_path(self.f.data, path, false);
        t.append_type_and_str(token);
        t
    }

    fn is_query(&self, t: &Target, value: &str) -> Result<Option<Box<dyn Query>>> {
        let v = value.trim();
        Ok(match t {
            Target::Keyword(fl) => Some(Box::new(TermQuery::new(Term::from_field_text(*fl, &v.to_lowercase()), IndexRecordOption::Basic))),
            Target::Number(fl) => {
                let n = if *fl == self.f.level { Some(crate::level_num(v) as u64).filter(|x| *x > 0 || v == "0").or_else(|| v.parse().ok()) } else { v.parse::<u64>().ok() };
                n.map(|n| Box::new(TermQuery::new(Term::from_field_u64(*fl, n), IndexRecordOption::Basic)) as Box<dyn Query>)
            }
            Target::Time => v.parse::<i64>().ok().map(|n| Box::new(TermQuery::new(Term::from_field_i64(self.f.ts, n), IndexRecordOption::Basic)) as Box<dyn Query>),
            Target::Text(fl) => {
                let toks = self.tokens(*fl, v)?;
                match toks.len() {
                    0 => None,
                    1 => Some(Box::new(TermQuery::new(Term::from_field_text(*fl, &toks[0]), IndexRecordOption::WithFreqs))),
                    _ => Some(Box::new(tantivy::query::PhraseQuery::new(toks.iter().map(|x| Term::from_field_text(*fl, x)).collect()))),
                }
            }
            Target::Data(path) => {
                let toks = self.tokens(self.f.data, v)?;
                let text: Option<Box<dyn Query>> = match toks.len() {
                    0 => None,
                    1 => Some(Box::new(TermQuery::new(self.data_term(path, &toks[0]), IndexRecordOption::WithFreqs))),
                    _ => Some(Box::new(tantivy::query::PhraseQuery::new(toks.iter().map(|x| self.data_term(path, x)).collect()))),
                };
                // event values stored as JSON numbers / booleans (LogonType 3, ProcessId 4) are indexed as such
                let typed = tantivy::json_utils::convert_to_fast_value_and_append_to_json_term(&Term::from_field_json_path(self.f.data, path, false), v, true)
                    .map(|t| Box::new(TermQuery::new(t, IndexRecordOption::Basic)) as Box<dyn Query>);
                match (text, typed) {
                    (Some(a), Some(b)) => Some(Box::new(BooleanQuery::new(vec![(Occur::Should, a), (Occur::Should, b)]))),
                    (a, b) => a.or(b),
                }
            }
        })
    }

    /// Substring match: every word of the value must appear inside a word of the field, in any position
    /// ("mimi" finds "mimikatz.exe", "system32\cmd" finds "C:\Windows\System32\cmd.exe").
    fn contains_query(&self, t: &Target, value: &str) -> Result<Option<Box<dyn Query>>> {
        let v = value.trim();
        let regex_q = |field: Field, pattern: String| -> Result<Box<dyn Query>> { Ok(Box::new(tantivy::query::RegexQuery::from_pattern(&pattern, field)?)) };
        Ok(match t {
            Target::Keyword(fl) => Some(regex_q(*fl, format!(".*{}.*", regex::escape(&v.to_lowercase())))?),
            Target::Number(_) | Target::Time => self.is_query(t, v)?,
            Target::Text(fl) => {
                let toks = self.tokens(*fl, v)?;
                if toks.is_empty() {
                    return Ok(None);
                }
                let mut must: Vec<(Occur, Box<dyn Query>)> = Vec::new();
                for tok in toks {
                    must.push((Occur::Must, regex_q(*fl, format!(".*{}.*", regex::escape(&tok)))?));
                }
                Some(Box::new(BooleanQuery::new(must)))
            }
            Target::Data(path) => {
                let toks = self.tokens(self.f.data, v)?;
                if toks.is_empty() {
                    return Ok(None);
                }
                let mut must: Vec<(Occur, Box<dyn Query>)> = Vec::new();
                for tok in toks {
                    // JSON term bytes: <path> 0x00 's' <word>
                    must.push((Occur::Must, regex_q(self.f.data, format!("{}\\x00s.*{}.*", regex::escape(&path.replace('.', "\u{1}")), regex::escape(&tok)))?));
                }
                Some(Box::new(BooleanQuery::new(must)))
            }
        })
    }

    fn exists_query(&self, t: &Target) -> Result<Option<Box<dyn Query>>> {
        Ok(match t {
            Target::Keyword(fl) | Target::Text(fl) => Some(Box::new(tantivy::query::RegexQuery::from_pattern(".+", *fl)?)),
            Target::Number(_) | Target::Time => None,
            Target::Data(path) => Some(Box::new(tantivy::query::RegexQuery::from_pattern(&format!("{}\\x00.*", regex::escape(&path.replace('.', "\u{1}"))), self.f.data)?)),
        })
    }

    fn between_query(&self, t: &Target, lo: Option<&str>, hi: Option<&str>) -> Result<Option<Box<dyn Query>>> {
        use std::ops::Bound::{Included, Unbounded};
        Ok(match t {
            Target::Number(fl) => {
                let a = lo.and_then(|x| x.parse::<u64>().ok());
                let b = hi.and_then(|x| x.parse::<u64>().ok());
                if a.is_none() && b.is_none() {
                    return Ok(None);
                }
                Some(Box::new(RangeQuery::new(a.map(|x| Included(Term::from_field_u64(*fl, x))).unwrap_or(Unbounded), b.map(|x| Included(Term::from_field_u64(*fl, x))).unwrap_or(Unbounded))))
            }
            Target::Time => {
                let a = lo.and_then(|x| x.parse::<i64>().ok());
                let b = hi.and_then(|x| x.parse::<i64>().ok());
                Some(Box::new(RangeQuery::new(a.map(|x| Included(Term::from_field_i64(self.f.ts, x))).unwrap_or(Unbounded), b.map(|x| Included(Term::from_field_i64(self.f.ts, x))).unwrap_or(Unbounded))))
            }
            _ => None,
        })
    }

    fn base_query(&self, req: &SearchRequest) -> Result<(Box<dyn Query>, Vec<String>)> {
        let f = &self.f;
        let mut clauses: Vec<(Occur, Box<dyn Query>)> = Vec::new();
        let mut warnings = Vec::new();
        let q = req.query.trim();
        if !q.is_empty() && q != "*" {
            let mut qp = QueryParser::for_index(&self.index, vec![f.text, f.rule_title]);
            qp.set_conjunction_by_default();
            let (parsed, errs) = qp.parse_query_lenient(&self.rewrite_query(q));
            for e in errs {
                warnings.push(format!("{e:?}"));
            }
            clauses.push((Occur::Must, parsed));
        }
        for flt in &req.filters {
            match self.filter_query(flt) {
                Ok(Some(x)) => clauses.push((Occur::Must, x)),
                Ok(None) => {}
                Err(e) => warnings.push(format!("filter {} {}: {e}", flt.field, flt.op)),
            }
        }
        clauses.push((Occur::Must, Box::new(TermQuery::new(Term::from_field_text(f.kind, &req.kind), IndexRecordOption::Basic))));
        if req.from_ts.is_some() || req.to_ts.is_some() {
            let lo = req.from_ts.unwrap_or(i64::MIN);
            let hi = req.to_ts.unwrap_or(i64::MAX);
            clauses.push((
                Occur::Must,
                Box::new(RangeQuery::new(
                    std::ops::Bound::Included(Term::from_field_i64(f.ts, lo)),
                    std::ops::Bound::Included(Term::from_field_i64(f.ts, hi)),
                )),
            ));
        }
        if !req.hosts.is_empty() {
            let terms: Vec<Term> = req.hosts.iter().map(|h| Term::from_field_text(f.host, &h.to_ascii_lowercase())).collect();
            clauses.push((Occur::Must, Box::new(TermSetQuery::new(terms))));
        }
        if !req.uids.is_empty() {
            let terms: Vec<Term> = req.uids.iter().map(|u| Term::from_field_u64(f.uid, *u as u64)).collect();
            clauses.push((Occur::Must, Box::new(TermSetQuery::new(terms))));
        }
        if let Some(min) = req.min_level {
            clauses.push((
                Occur::Must,
                Box::new(RangeQuery::new(std::ops::Bound::Included(Term::from_field_u64(f.level, min as u64)), std::ops::Bound::Unbounded)),
            ));
        }
        if clauses.is_empty() {
            return Ok((Box::new(AllQuery), warnings));
        }
        Ok((Box::new(BooleanQuery::new(clauses)), warnings))
    }

    /// The query of a search request (text, filters, time, hosts, kind), for other collectors.
    pub fn request_query(&self, req: &SearchRequest) -> Result<(Box<dyn Query>, Vec<String>)> {
        self.base_query(req)
    }

    /// Field overview of the documents a search finds (like Kibana's field list): for a sample of up to
    /// `sample` matching events, each field with the number of sampled events that have it and its most
    /// common values. Event fields come from the stored event; index fields (host, channel, ...) too.
    pub fn field_stats(&self, req: &SearchRequest, sample: usize, top: usize) -> Result<Value> {
        let searcher = self.reader.searcher();
        let (q, _) = self.base_query(req)?;
        let sample = sample.clamp(10, 5000);
        let topdocs = TopDocs::with_limit(sample).order_by_fast_field::<i64>("ts", Order::Desc);
        let (total, docs) = searcher.search(&q, &(Count, topdocs))?;
        let mut stats: std::collections::BTreeMap<String, (usize, std::collections::HashMap<String, usize>)> = Default::default();
        let mut n = 0usize;
        for (_ts, addr) in docs {
            let d: TantivyDocument = searcher.doc(addr)?;
            n += 1;
            let h = self.hit_json(&d, true);
            let mut add = |k: &str, v: String| {
                if v.is_empty() || v == "-" {
                    return;
                }
                let e = stats.entry(k.to_string()).or_default();
                e.0 += 1;
                let v = if v.chars().count() > 300 { v.chars().take(300).collect() } else { v };
                *e.1.entry(v).or_default() += 1;
            };
            add("host", h["host"].as_str().unwrap_or("").to_string());
            add("channel", h["channel"].as_str().unwrap_or("").to_string());
            add("EventID", h["event_id"].to_string());
            if req.kind == "alert" {
                add("rule", h["rule_title"].as_str().unwrap_or("").to_string());
                add("level", ["informational", "informational", "low", "medium", "high", "critical"].get(h["level"].as_u64().unwrap_or(0) as usize).unwrap_or(&"").to_string());
            }
            if let Some(Value::Object(m)) = h.get("raw").map(|r| crate::api::flatten_raw(r)) {
                for (k, v) in m {
                    if matches!(k.as_str(), "Channel" | "EventID" | "Computer") {
                        continue;
                    }
                    let s = match v {
                        Value::String(s) => s,
                        Value::Null => continue,
                        o => o.to_string(),
                    };
                    add(&k, s);
                }
            }
        }
        let mut fields: Vec<Value> = stats
            .into_iter()
            .map(|(k, (present, vals))| {
                let distinct = vals.len();
                let mut vv: Vec<(String, usize)> = vals.into_iter().collect();
                vv.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                vv.truncate(top);
                json!({"field": k, "present": present, "distinct": distinct, "top": vv.into_iter().map(|(v, c)| json!({"value": v, "n": c})).collect::<Vec<_>>()})
            })
            .collect();
        fields.sort_by(|a, b| b["present"].as_u64().cmp(&a["present"].as_u64()).then(a["field"].as_str().cmp(&b["field"].as_str())));
        Ok(json!({"total": total, "sampled": n, "fields": fields}))
    }

    pub fn search(&self, req: &SearchRequest) -> Result<SearchResponse> {
        let t0 = std::time::Instant::now();
        let searcher = self.reader.searcher();
        let (q, warnings) = self.base_query(req)?;
        let limit = req.limit.clamp(1, 5000);
        let order = if req.desc { Order::Desc } else { Order::Asc };
        let top = TopDocs::with_limit(limit).and_offset(req.offset).order_by_fast_field::<i64>("ts", order);
        let (total, docs) = searcher.search(&q, &(Count, top))?;
        let mut hits = Vec::with_capacity(docs.len());
        for (_ts, addr) in docs {
            let d: TantivyDocument = searcher.doc(addr)?;
            hits.push(self.hit_json(&d, req.include_raw));
        }
        Ok(SearchResponse { total, hits, took_ms: t0.elapsed().as_millis() as u64, warnings, query_used: self.rewrite_query(&req.query) })
    }

    pub fn count(&self, req: &SearchRequest) -> Result<usize> {
        let searcher = self.reader.searcher();
        let (q, _) = self.base_query(req)?;
        Ok(searcher.search(&q, &Count)?)
    }

    /// Event counts per time bin (for the timeline density strip).
    pub fn histogram(&self, req: &SearchRequest, bins: usize) -> Result<Vec<(i64, u64)>> {
        let (Some(lo), Some(hi)) = (req.from_ts, req.to_ts) else { return Ok(vec![]) };
        self.histogram_in(req, lo, hi, bins)
    }

    /// First and last time of the documents a search finds (None when it finds nothing).
    pub fn time_span(&self, req: &SearchRequest) -> Result<Option<(i64, i64)>> {
        let searcher = self.reader.searcher();
        let (q, _) = self.base_query(req)?;
        let first = searcher.search(&q, &TopDocs::with_limit(1).order_by_fast_field::<i64>("ts", Order::Asc))?;
        let last = searcher.search(&q, &TopDocs::with_limit(1).order_by_fast_field::<i64>("ts", Order::Desc))?;
        Ok(match (first.first(), last.first()) {
            (Some((Some(a), _)), Some((Some(b), _))) => Some((*a, *b)),
            _ => None,
        })
    }

    /// Counts per time bin of what a search finds, with the bins it used: over the request's time range, or
    /// over the span of the matching documents when the request has none. For the Search page histogram.
    pub fn histogram_auto(&self, req: &SearchRequest, bins: usize) -> Result<Value> {
        let span = match (req.from_ts, req.to_ts) {
            (Some(a), Some(b)) => Some((a, b)),
            _ => self.time_span(req)?.map(|(a, b)| (req.from_ts.unwrap_or(a), req.to_ts.unwrap_or(b))),
        };
        let Some((lo, hi)) = span else { return Ok(json!({"lo": null, "hi": null, "width": 0, "bins": []})) };
        let hi = hi.max(lo + 1);
        let bins = bins.clamp(1, 2000);
        let width = ((hi - lo) / bins as i64).max(1);
        let v = self.histogram_in(req, lo, hi, bins)?;
        Ok(json!({"lo": lo, "hi": hi, "width": width, "bins": v}))
    }

    fn histogram_in(&self, req: &SearchRequest, lo: i64, hi: i64, bins: usize) -> Result<Vec<(i64, u64)>> {
        let mut req = req.clone();
        req.from_ts = Some(lo);
        req.to_ts = Some(hi);
        let bins = bins.clamp(1, 2000);
        let width = ((hi - lo) / bins as i64).max(1);
        let searcher = self.reader.searcher();
        let (q, _) = self.base_query(&req)?;
        let agg: tantivy::aggregation::agg_req::Aggregations = serde_json::from_value(json!({
            "h": {"histogram": {"field": "ts", "interval": width as f64, "offset": (lo.rem_euclid(width)) as f64, "min_doc_count": 1}}
        }))?;
        let coll = tantivy::aggregation::AggregationCollector::from_aggs(agg, Default::default());
        let res = searcher.search(&q, &coll)?;
        let v = serde_json::to_value(res)?;
        let mut out = Vec::new();
        if let Some(b) = v["h"]["buckets"].as_array() {
            for x in b {
                let key = x["key"].as_f64().unwrap_or(0.0) as i64;
                let n = x["doc_count"].as_u64().unwrap_or(0);
                out.push((key, n));
            }
        }
        Ok(out)
    }

    /// Every mention of `value`: an exact match on the user / ip / host keyword fields, or the value as a
    /// phrase (one term when it is one word) in the full text of events and detections, so it is found in
    /// paths, command lines and any event field.
    pub fn mention_query(&self, value: &str) -> Result<Box<dyn Query>> {
        let f = &self.f;
        let v = value.trim();
        let low = v.to_lowercase();
        let mut should: Vec<(Occur, Box<dyn Query>)> = Vec::new();
        for fld in [f.user, f.ip, f.host] {
            should.push((Occur::Should, Box::new(TermQuery::new(Term::from_field_text(fld, &low), IndexRecordOption::Basic))));
        }
        let mut analyzer = self.index.tokenizer_for_field(f.text)?;
        let mut terms = Vec::new();
        let mut stream = analyzer.token_stream(v);
        while stream.advance() {
            terms.push(Term::from_field_text(f.text, &stream.token().text));
        }
        match terms.len() {
            0 => {}
            1 => should.push((Occur::Should, Box::new(TermQuery::new(terms.remove(0), IndexRecordOption::WithFreqs)))),
            _ => should.push((Occur::Should, Box::new(tantivy::query::PhraseQuery::new(terms)))),
        }
        Ok(Box::new(BooleanQuery::new(should)))
    }

    /// Whether this index keeps long words (hashes) in its text: indexes from older builds drop words of 40 or
    /// more characters, so SHA-1 and SHA-256 hashes are not in them.
    pub fn keeps_long_words(&self) -> bool {
        match self.index.schema().get_field_entry(self.f.text).field_type() {
            tantivy::schema::FieldType::Str(o) => o.get_indexing_options().map(|i| i.tokenizer() != "default").unwrap_or(false),
            _ => false,
        }
    }

    /// `q` restricted to one document kind ("event" / "alert"), a time range and optionally one host.
    pub fn restrict(&self, q: &dyn Query, kind: &str, from: Option<i64>, to: Option<i64>, host: Option<&str>) -> Box<dyn Query> {
        let f = &self.f;
        let mut c: Vec<(Occur, Box<dyn Query>)> = vec![
            (Occur::Must, q.box_clone()),
            (Occur::Must, Box::new(TermQuery::new(Term::from_field_text(f.kind, kind), IndexRecordOption::Basic))),
        ];
        if from.is_some() || to.is_some() {
            c.push((
                Occur::Must,
                Box::new(RangeQuery::new(
                    std::ops::Bound::Included(Term::from_field_i64(f.ts, from.unwrap_or(i64::MIN))),
                    std::ops::Bound::Included(Term::from_field_i64(f.ts, to.unwrap_or(i64::MAX))),
                )),
            ));
        }
        if let Some(h) = host.filter(|h| !h.is_empty()) {
            c.push((Occur::Must, Box::new(TermQuery::new(Term::from_field_text(f.host, &h.to_ascii_lowercase()), IndexRecordOption::Basic))));
        }
        Box::new(BooleanQuery::new(c))
    }

    /// Run an aggregation request (Elasticsearch-style JSON) and return its result as JSON.
    pub fn aggregate(&self, q: &dyn Query, aggs: Value) -> Result<Value> {
        let searcher = self.reader.searcher();
        let agg: tantivy::aggregation::agg_req::Aggregations = serde_json::from_value(aggs)?;
        let coll = tantivy::aggregation::AggregationCollector::from_aggs(agg, Default::default());
        Ok(serde_json::to_value(searcher.search(q, &coll)?)?)
    }

    /// Number of documents matching `q`.
    pub fn count_query(&self, q: &dyn Query) -> Result<usize> {
        Ok(self.reader.searcher().search(q, &Count)?)
    }

    /// Values of a numeric fast field (e.g. `alert_id`) for every document matching `q`, at most `cap`.
    pub fn collect_u64(&self, q: &dyn Query, field: &'static str, cap: usize) -> Result<Vec<u64>> {
        let mut v = self.reader.searcher().search(q, &U64Collector { field })?;
        v.truncate(cap);
        Ok(v)
    }

    /// Matching documents ordered by time, as search hits (with a one-line summary for events).
    pub fn hits(&self, q: &dyn Query, offset: usize, limit: usize, desc: bool) -> Result<(usize, Vec<Value>)> {
        let searcher = self.reader.searcher();
        let order = if desc { Order::Desc } else { Order::Asc };
        let top = TopDocs::with_limit(limit.clamp(1, 2000)).and_offset(offset).order_by_fast_field::<i64>("ts", order);
        let (total, docs) = searcher.search(q, &(Count, top))?;
        let mut out = Vec::with_capacity(docs.len());
        for (_ts, addr) in docs {
            let d: TantivyDocument = searcher.doc(addr)?;
            out.push(self.hit_json(&d, false));
        }
        Ok((total, out))
    }

    pub fn get_by_uid(&self, uid: i64) -> Result<Option<Value>> {
        let searcher = self.reader.searcher();
        let q = BooleanQuery::new(vec![
            (Occur::Must, Box::new(TermQuery::new(Term::from_field_u64(self.f.uid, uid as u64), IndexRecordOption::Basic)) as Box<dyn Query>),
            (Occur::Must, Box::new(TermQuery::new(Term::from_field_text(self.f.kind, "event"), IndexRecordOption::Basic))),
        ]);
        let top = searcher.search(&q, &TopDocs::with_limit(1).order_by_score())?;
        if let Some((_, addr)) = top.first() {
            let d: TantivyDocument = searcher.doc(*addr)?;
            return Ok(Some(self.hit_json(&d, true)));
        }
        Ok(None)
    }

    fn hit_json(&self, d: &TantivyDocument, include_raw: bool) -> Value {
        let f = &self.f;
        let s = |fld: Field| d.get_first(fld).and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
        let u = |fld: Field| d.get_first(fld).and_then(|v| v.as_u64()).unwrap_or(0);
        let i = |fld: Field| d.get_first(fld).and_then(|v| v.as_i64()).unwrap_or(0);
        let mut o = json!({
            "uid": u(f.uid) as i64, "kind": s(f.kind), "alert_id": u(f.alert_id), "ts": i(f.ts), "host": s(f.host),
            "computer": s(f.computer), "channel": s(f.channel), "provider": s(f.provider), "event_id": u(f.event_id),
            "record_id": u(f.record_id), "file_id": u(f.file_id), "level": u(f.level), "rule_id": s(f.rule_id),
            "rule_title": s(f.rule_title),
            "users": d.get_all(f.user).filter_map(|v| v.as_str().map(String::from)).collect::<Vec<_>>(),
            "ips": d.get_all(f.ip).filter_map(|v| v.as_str().map(String::from)).collect::<Vec<_>>(),
        });
        let raw = s(f.raw);
        if !raw.is_empty() {
            let rv: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
            o["summary"] = json!(event_summary(&rv));
            if include_raw {
                o["raw"] = rv;
            }
        }
        o
    }
}

/// One-line summary of the EventData for table rows.
/// Collects one numeric fast field of every matching document.
struct U64Collector {
    field: &'static str,
}
struct U64SegmentCollector {
    col: tantivy::columnar::Column<u64>,
    out: Vec<u64>,
}
impl tantivy::collector::Collector for U64Collector {
    type Fruit = Vec<u64>;
    type Child = U64SegmentCollector;
    fn for_segment(&self, _ord: tantivy::SegmentOrdinal, segment: &tantivy::SegmentReader) -> tantivy::Result<U64SegmentCollector> {
        Ok(U64SegmentCollector { col: segment.fast_fields().u64(self.field)?, out: Vec::new() })
    }
    fn requires_scoring(&self) -> bool {
        false
    }
    fn merge_fruits(&self, fruits: Vec<Vec<u64>>) -> tantivy::Result<Vec<u64>> {
        Ok(fruits.concat())
    }
}
impl tantivy::collector::SegmentCollector for U64SegmentCollector {
    type Fruit = Vec<u64>;
    fn collect(&mut self, doc: tantivy::DocId, _score: tantivy::Score) {
        if let Some(v) = self.col.first(doc) {
            self.out.push(v);
        }
    }
    fn harvest(self) -> Vec<u64> {
        self.out
    }
}

pub fn event_summary(raw: &Value) -> String {
    let ev = raw.get("Event").unwrap_or(raw);
    let mut parts = Vec::new();
    for sec in ["EventData", "UserData"] {
        if let Some(Value::Object(m)) = ev.get(sec) {
            let mut stack: Vec<&serde_json::Map<String, Value>> = vec![m];
            while let Some(mm) = stack.pop() {
                for (k, v) in mm {
                    if k == "#attributes" {
                        continue;
                    }
                    match v {
                        Value::Object(inner) => stack.push(inner),
                        Value::Null => {}
                        Value::String(s) if s.is_empty() || s == "-" => {}
                        o => parts.push(format!("{k}: {}", o.as_str().map(String::from).unwrap_or_else(|| o.to_string()))),
                    }
                    if parts.len() >= 12 {
                        break;
                    }
                }
            }
        }
    }
    let s = parts.join(" ¦ ");
    if s.len() > 400 { format!("{}…", &s[..s.char_indices().nth(400).map(|x| x.0).unwrap_or(s.len())]) } else { s }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SearchRequest {
    pub query: String,
    pub kind: String,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    pub hosts: Vec<String>,
    pub uids: Vec<i64>,
    pub min_level: Option<i64>,
    /// structured filters (filter builder, include / exclude); all must match
    pub filters: Vec<Filter>,
    pub offset: usize,
    pub limit: usize,
    pub desc: bool,
    pub include_raw: bool,
}
impl Default for SearchRequest {
    fn default() -> Self {
        Self { query: String::new(), kind: "event".into(), from_ts: None, to_ts: None, hosts: vec![], uids: vec![], min_level: None, filters: vec![], offset: 0, limit: 100, desc: false, include_raw: false }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct SearchResponse {
    pub total: usize,
    pub hits: Vec<Value>,
    pub took_ms: u64,
    pub warnings: Vec<String>,
    pub query_used: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small index with five events (fields as the EVTX parser writes them).
    fn index() -> (SearchIndex, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("soc-search-test-{}-{}", std::process::id(), rand_suffix()));
        let _ = std::fs::remove_dir_all(&dir);
        let ix = SearchIndex::open_or_create(&dir).unwrap();
        let mut w = ix.writer().unwrap();
        let ev = |uid: u64, eid: u64, host: &str, data: Value| {
            let f = &ix.f;
            let mut d = TantivyDocument::default();
            d.add_u64(f.uid, uid);
            d.add_text(f.kind, "event");
            d.add_i64(f.ts, 1_700_000_000_000_000 + uid as i64 * 1_000_000);
            d.add_text(f.host, host);
            d.add_text(f.channel, "Security");
            d.add_u64(f.event_id, eid);
            d.add_u64(f.level, 0);
            let m = data.as_object().unwrap().clone();
            d.add_text(f.text, m.values().map(|v| v.as_str().map(String::from).unwrap_or_else(|| v.to_string())).collect::<Vec<_>>().join(" "));
            d.add_object(f.data, m.into_iter().map(|(k, v)| (k, tantivy::schema::OwnedValue::from(v))).collect());
            d.add_text(f.raw, "{}");
            d
        };
        w.add_document(ev(1, 4625, "dc01", json!({"TargetUserName": "administrator", "IpAddress": "203.0.113.7", "LogonType": 3}))).unwrap();
        w.add_document(ev(2, 4624, "dc01", json!({"TargetUserName": "jdoe", "IpAddress": "10.0.0.5", "LogonType": 10}))).unwrap();
        w.add_document(ev(3, 4688, "ws01", json!({"NewProcessName": "C:\\Tools\\mimikatz.exe", "CommandLine": "mimikatz.exe privilege::debug", "User": "NT AUTHORITY\\SYSTEM"}))).unwrap();
        w.add_document(ev(4, 4688, "ws01", json!({"NewProcessName": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell -enc SQBFAFgA", "User": "CORP\\jdoe"}))).unwrap();
        w.add_document(ev(5, 4624, "ws01", json!({"TargetUserName": "administrator", "IpAddress": "10.0.0.9", "LogonType": 3}))).unwrap();
        w.commit().unwrap();
        ix.reload().unwrap();
        (ix, dir)
    }
    fn rand_suffix() -> u128 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    }
    fn uids(ix: &SearchIndex, q: &str, filters: Vec<Filter>) -> Vec<i64> {
        let r = ix.search(&SearchRequest { query: q.into(), filters, limit: 100, ..Default::default() }).unwrap();
        let mut v: Vec<i64> = r.hits.iter().map(|h| h["uid"].as_i64().unwrap()).collect();
        v.sort();
        v
    }
    fn f(field: &str, op: &str, value: &str, negate: bool) -> Filter {
        Filter { field: field.into(), op: op.into(), value: value.into(), negate, ..Default::default() }
    }

    #[test]
    fn free_text_and_fields_together() {
        let (ix, dir) = index();
        assert_eq!(uids(&ix, "mimikatz", vec![]), vec![3]);
        assert_eq!(uids(&ix, "administrator EventID:4625", vec![]), vec![1]);
        assert_eq!(uids(&ix, "EventID:4624 administrator", vec![]), vec![5]);
        // field names in any letter case, friendly names
        assert_eq!(uids(&ix, "targetusername:jdoe", vec![]), vec![2]);
        assert_eq!(uids(&ix, "eventid:4688 host:WS01", vec![]), vec![3, 4]);
        // numbers stored as JSON numbers
        assert_eq!(uids(&ix, "LogonType:3", vec![]), vec![1, 5]);
        // NOT in every position
        assert_eq!(uids(&ix, "NOT EventID:4688", vec![]), vec![1, 2, 5]);
        assert_eq!(uids(&ix, "EventID:4624 AND NOT host:dc01", vec![]), vec![5]);
        assert_eq!(uids(&ix, "(EventID:4624 OR EventID:4625) AND NOT TargetUserName:jdoe", vec![]), vec![1, 5]);
        assert_eq!(uids(&ix, "EventID:4624 -LogonType:10", vec![]), vec![5]);
        // Windows paths, backslashes in quotes, command-line switches
        assert_eq!(uids(&ix, r"C:\Tools\mimikatz.exe", vec![]), vec![3]);
        assert_eq!(uids(&ix, r#"User:"NT AUTHORITY\SYSTEM""#, vec![]), vec![3]);
        assert_eq!(uids(&ix, "powershell -enc", vec![]), vec![4]);
        // an unknown "field" is text (URL-like)
        assert!(uids(&ix, "http://example.com/x", vec![]).is_empty());
        drop(ix);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn structured_filters() {
        let (ix, dir) = index();
        assert_eq!(uids(&ix, "", vec![f("EventID", "is", "4688", false)]), vec![3, 4]);
        assert_eq!(uids(&ix, "", vec![f("EventID", "is", "4688", true)]), vec![1, 2, 5]);
        assert_eq!(uids(&ix, "", vec![f("TargetUserName", "is", "Administrator", false)]), vec![1, 5]);
        // contains: inside words
        assert_eq!(uids(&ix, "", vec![f("NewProcessName", "contains", "mimi", false)]), vec![3]);
        assert_eq!(uids(&ix, "", vec![f("newprocessname", "contains", "system32", false)]), vec![4]);
        assert_eq!(uids(&ix, "", vec![f("CommandLine", "contains", "privilege", true)]), vec![1, 2, 4, 5]);
        // exists
        assert_eq!(uids(&ix, "", vec![f("CommandLine", "exists", "", false)]), vec![3, 4]);
        assert_eq!(uids(&ix, "", vec![f("CommandLine", "exists", "", true)]), vec![1, 2, 5]);
        // one of / between
        assert_eq!(uids(&ix, "", vec![Filter { field: "IpAddress".into(), op: "one_of".into(), values: vec!["203.0.113.7".into(), "10.0.0.9".into()], ..Default::default() }]), vec![1, 5]);
        assert_eq!(uids(&ix, "", vec![Filter { field: "EventID".into(), op: "between".into(), values: vec!["4624".into(), "4625".into()], ..Default::default() }]), vec![1, 2, 5]);
        // filters and a free-text query together; a disabled filter does nothing
        assert_eq!(uids(&ix, "administrator", vec![f("host", "is", "WS01", false)]), vec![5]);
        assert_eq!(uids(&ix, "", vec![Filter { disabled: true, ..f("host", "is", "dc01", false) }]), vec![1, 2, 3, 4, 5]);
        // host keyword: contains
        assert_eq!(uids(&ix, "", vec![f("host", "contains", "ws", false)]), vec![3, 4, 5]);
        drop(ix);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn field_names_from_the_index() {
        let (ix, dir) = index();
        let fields = ix.data_fields();
        for x in ["CommandLine", "IpAddress", "LogonType", "NewProcessName", "TargetUserName", "User"] {
            assert!(fields.iter().any(|f| f == x), "{x} in {fields:?}");
        }
        drop(ix);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

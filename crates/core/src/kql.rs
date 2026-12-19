//! Query languages of the Search page: KQL (Kibana Query Language, the default) and Lucene, parsed into one
//! syntax tree. The tree is compiled to index queries by `discover` (detections) and `search` (raw events),
//! so both languages behave the same way on both data views.
//!
//! KQL (keywords `and` / `or` / `not` in any letter case):
//!   `Level:crit`  `EventID:4624 and LogonType:10`  `RuleTitle:"Mimikatz Use"`  `MitreTactics:*Lateral*`
//!   `Computer:(dc01 or dc02)`  `not Channel:Security`  `EventID >= 4624`  `TargetUserName:*`  (exists)
//! Lucene (operators `AND` / `OR` / `NOT` / `&&` / `||` / `!` / `+` / `-`, upper case only):
//!   `EventID:[4624 TO 4634]`  `RuleTitle:/mimi.*/`  `Comp?ter:dc01`  `_exists_:TargetUserName`  `+a -b`
//! Words next to each other without an operator must all match (AND), in both languages.
//!
//! Positions in errors and spans count UTF-16 code units, the way the browser counts them, so the query bar
//! can underline exactly the part that is wrong.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    Kql,
    Lucene,
}

impl Lang {
    pub fn parse(s: &str) -> Lang {
        if s.eq_ignore_ascii_case("lucene") {
            Lang::Lucene
        } else {
            Lang::Kql
        }
    }
}

/// A value to match.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", content = "text", rename_all = "lowercase")]
pub enum Val {
    /// one word or token, matched exactly on keyword fields and as a word on text fields
    Term(String),
    /// quoted text, matched as a phrase
    Phrase(String),
    /// contains `*` (any characters) or, in Lucene, `?` (one character)
    Wildcard(String),
    /// Lucene `/regular expression/`
    Regex(String),
}

impl Val {
    pub fn text(&self) -> &str {
        match self {
            Val::Term(s) | Val::Phrase(s) | Val::Wildcard(s) | Val::Regex(s) => s,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Bound {
    pub value: String,
    pub inclusive: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub enum Node {
    /// matches every document (empty query, `*`)
    All,
    And { items: Vec<Node> },
    Or { items: Vec<Node> },
    Not { item: Box<Node> },
    /// `field:value`, or free text when `field` is None
    Match { field: Option<String>, value: Val, span: (usize, usize) },
    Range { field: String, lo: Option<Bound>, hi: Option<Bound>, span: (usize, usize) },
    Exists { field: String, span: (usize, usize) },
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ParseError {
    pub message: String,
    /// UTF-16 offset of the problem and how many code units to underline
    pub pos: usize,
    pub len: usize,
    /// a corrected query to offer ("did you mean"), when there is an obvious one
    pub suggestion: Option<String>,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (at position {})", self.message, self.pos + 1)
    }
}

// ------------------------------------------------------------------ lexer

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    LParen,
    RParen,
    Colon,
    Lt,
    Le,
    Gt,
    Ge,
    /// quoted text (escapes removed)
    Str(String),
    /// unquoted word (escapes removed); `wild` when it holds an unescaped wildcard character
    Word { text: String, wild: bool },
    And,
    Or,
    Not,
    // Lucene only
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    To,
    Plus,
    Minus,
    Regex(String),
    Eof,
}

#[derive(Debug, Clone)]
struct Lexed {
    tok: Tok,
    /// UTF-16 offsets
    start: usize,
    end: usize,
}

struct Lexer<'a> {
    chars: Vec<char>,
    i: usize,
    /// UTF-16 offset of chars[i]
    u: usize,
    lang: Lang,
    src: &'a str,
}

fn u16len(c: char) -> usize {
    c.len_utf16()
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str, lang: Lang) -> Self {
        Lexer { chars: src.chars().collect(), i: 0, u: 0, lang, src }
    }
    fn peek(&self) -> Option<char> {
        self.chars.get(self.i).copied()
    }
    fn peek2(&self) -> Option<char> {
        self.chars.get(self.i + 1).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.chars.get(self.i).copied()?;
        self.i += 1;
        self.u += u16len(c);
        Some(c)
    }
    fn special(&self, c: char) -> bool {
        match self.lang {
            Lang::Kql => matches!(c, '(' | ')' | ':' | '<' | '>' | '"'),
            Lang::Lucene => matches!(c, '(' | ')' | ':' | '"' | '[' | ']' | '{' | '}' | '^' | '~'),
        }
    }
    fn all(mut self) -> Result<Vec<Lexed>, ParseError> {
        let _ = self.src;
        let mut out = Vec::new();
        loop {
            while self.peek().is_some_and(char::is_whitespace) {
                self.bump();
            }
            let start = self.u;
            let Some(c) = self.peek() else {
                out.push(Lexed { tok: Tok::Eof, start, end: start });
                return Ok(out);
            };
            let tok = match c {
                '(' => {
                    self.bump();
                    Tok::LParen
                }
                ')' => {
                    self.bump();
                    Tok::RParen
                }
                ':' => {
                    self.bump();
                    Tok::Colon
                }
                '"' => self.string()?,
                '<' | '>' if self.lang == Lang::Kql || out.last().map(|l: &Lexed| l.tok == Tok::Colon).unwrap_or(false) => {
                    self.bump();
                    let eq = self.peek() == Some('=');
                    if eq {
                        self.bump();
                    }
                    match (c, eq) {
                        ('<', false) => Tok::Lt,
                        ('<', true) => Tok::Le,
                        ('>', false) => Tok::Gt,
                        _ => Tok::Ge,
                    }
                }
                '[' if self.lang == Lang::Lucene => {
                    self.bump();
                    Tok::LBracket
                }
                ']' if self.lang == Lang::Lucene => {
                    self.bump();
                    Tok::RBracket
                }
                '{' if self.lang == Lang::Lucene => {
                    self.bump();
                    Tok::LBrace
                }
                '}' if self.lang == Lang::Lucene => {
                    self.bump();
                    Tok::RBrace
                }
                '/' if self.lang == Lang::Lucene && out.last().map(|l: &Lexed| l.tok == Tok::Colon).unwrap_or(false) => self.regex()?,
                '&' if self.lang == Lang::Lucene && self.peek2() == Some('&') => {
                    self.bump();
                    self.bump();
                    Tok::And
                }
                '|' if self.lang == Lang::Lucene && self.peek2() == Some('|') => {
                    self.bump();
                    self.bump();
                    Tok::Or
                }
                '!' if self.lang == Lang::Lucene => {
                    self.bump();
                    Tok::Not
                }
                '+' if self.lang == Lang::Lucene && self.at_term_start() => {
                    self.bump();
                    Tok::Plus
                }
                '-' if self.lang == Lang::Lucene && self.at_term_start() => {
                    self.bump();
                    Tok::Minus
                }
                '^' | '~' if self.lang == Lang::Lucene => {
                    // boosts and fuzziness have no meaning here: skip the operator and its number
                    self.bump();
                    while self.peek().is_some_and(|c| c.is_ascii_digit() || c == '.') {
                        self.bump();
                    }
                    continue;
                }
                _ => self.word()?,
            };
            out.push(Lexed { tok, start, end: self.u });
        }
    }
    /// `+` / `-` start an operator only right before a term (not "a - b", not "x-y" inside a word).
    fn at_term_start(&self) -> bool {
        let prev_ok = self.i == 0 || self.chars.get(self.i - 1).map(|c| c.is_whitespace() || *c == '(').unwrap_or(true);
        let next_ok = self.peek2().map(|c| !c.is_whitespace() && c != ')').unwrap_or(false);
        prev_ok && next_ok
    }
    fn string(&mut self) -> Result<Tok, ParseError> {
        let start = self.u;
        self.bump(); // opening quote
        let mut s = String::new();
        loop {
            match self.bump() {
                None => {
                    return Err(ParseError {
                        message: "This quote is never closed: add a closing \"".into(),
                        pos: start,
                        len: 1,
                        suggestion: Some(format!("{}\"", self.src)),
                    })
                }
                // inside quotes a backslash is a character (Windows paths), except before a quote
                Some('\\') if self.peek() == Some('"') => {
                    self.bump();
                    s.push('"');
                }
                Some('"') => return Ok(Tok::Str(s)),
                Some(c) => s.push(c),
            }
        }
    }
    fn regex(&mut self) -> Result<Tok, ParseError> {
        let start = self.u;
        self.bump();
        let mut s = String::new();
        loop {
            match self.bump() {
                None => return Err(ParseError { message: "This regular expression is never closed: add a closing /".into(), pos: start, len: 1, suggestion: Some(format!("{}/", self.src)) }),
                Some('\\') if self.peek() == Some('/') => {
                    self.bump();
                    s.push('/');
                }
                Some('/') => return Ok(Tok::Regex(s)),
                Some(c) => s.push(c),
            }
        }
    }
    fn word(&mut self) -> Result<Tok, ParseError> {
        let mut s = String::new();
        let mut wild = false;
        let mut escaped_any = false;
        while let Some(c) = self.peek() {
            if c.is_whitespace() || self.special(c) {
                break;
            }
            if c == '\\' {
                // an escape only before a character that would otherwise mean something; elsewhere a
                // backslash is a character (paths like C\:\Windows\System32 keep their other backslashes)
                match self.peek2() {
                    Some(n) if n.is_whitespace() || self.special(n) || matches!(n, '*' | '?' | '\\' | '/' | '+' | '-' | '!' | '&' | '|') => {
                        self.bump();
                        self.bump();
                        s.push(n);
                        escaped_any = true;
                        continue;
                    }
                    _ => {
                        self.bump();
                        s.push('\\');
                        continue;
                    }
                }
            }
            if c == '*' || (c == '?' && self.lang == Lang::Lucene) {
                wild = true;
            }
            self.bump();
            s.push(c);
        }
        // KQL: a keyword written with a leading backslash is the word itself (\and, \or, \not)
        if self.lang == Lang::Kql && !escaped_any && s.len() > 1 && s.starts_with('\\') && matches!(s[1..].to_ascii_lowercase().as_str(), "and" | "or" | "not") {
            return Ok(Tok::Word { text: s[1..].to_string(), wild: false });
        }
        if !escaped_any {
            match self.lang {
                Lang::Kql => match s.to_ascii_lowercase().as_str() {
                    "and" => return Ok(Tok::And),
                    "or" => return Ok(Tok::Or),
                    "not" => return Ok(Tok::Not),
                    _ => {}
                },
                Lang::Lucene => match s.as_str() {
                    "AND" => return Ok(Tok::And),
                    "OR" => return Ok(Tok::Or),
                    "NOT" => return Ok(Tok::Not),
                    "TO" => return Ok(Tok::To),
                    _ => {}
                },
            }
        }
        Ok(Tok::Word { text: s, wild })
    }
}

// ------------------------------------------------------------------ parser

struct Parser<'a> {
    toks: Vec<Lexed>,
    p: usize,
    lang: Lang,
    src: &'a str,
}

fn tok_name(t: &Tok) -> String {
    match t {
        Tok::LParen => "(".into(),
        Tok::RParen => ")".into(),
        Tok::Colon => ":".into(),
        Tok::Lt => "<".into(),
        Tok::Le => "<=".into(),
        Tok::Gt => ">".into(),
        Tok::Ge => ">=".into(),
        Tok::Str(s) => format!("\"{s}\""),
        Tok::Word { text, .. } => text.clone(),
        Tok::And => "AND".into(),
        Tok::Or => "OR".into(),
        Tok::Not => "NOT".into(),
        Tok::LBracket => "[".into(),
        Tok::RBracket => "]".into(),
        Tok::LBrace => "{".into(),
        Tok::RBrace => "}".into(),
        Tok::To => "TO".into(),
        Tok::Plus => "+".into(),
        Tok::Minus => "-".into(),
        Tok::Regex(r) => format!("/{r}/"),
        Tok::Eof => "the end of the query".into(),
    }
}

impl<'a> Parser<'a> {
    fn cur(&self) -> &Lexed {
        &self.toks[self.p.min(self.toks.len() - 1)]
    }
    fn at(&self, t: &Tok) -> bool {
        std::mem::discriminant(&self.cur().tok) == std::mem::discriminant(t)
    }
    fn next(&mut self) -> Lexed {
        let l = self.cur().clone();
        if self.p < self.toks.len() - 1 {
            self.p += 1;
        }
        l
    }
    fn err<T>(&self, msg: impl Into<String>, at: &Lexed) -> Result<T, ParseError> {
        Err(ParseError { message: msg.into(), pos: at.start, len: (at.end - at.start).max(1), suggestion: None })
    }
    fn query(&mut self) -> Result<Node, ParseError> {
        if self.at(&Tok::Eof) {
            return Ok(Node::All);
        }
        let n = self.or_expr()?;
        if !self.at(&Tok::Eof) {
            let c = self.cur().clone();
            if c.tok == Tok::RParen {
                let mut e = ParseError { message: "This ) has no matching (".into(), pos: c.start, len: 1, suggestion: None };
                let s16: Vec<u16> = self.src.encode_utf16().collect();
                let mut fixed = s16.clone();
                fixed.remove(c.start);
                e.suggestion = String::from_utf16(&fixed).ok();
                return Err(e);
            }
            return self.err(format!("Unexpected {}", tok_name(&c.tok)), &c);
        }
        Ok(n)
    }

    fn or_expr(&mut self) -> Result<Node, ParseError> {
        let mut items = vec![self.and_expr()?];
        while self.at(&Tok::Or) {
            let op = self.next();
            if matches!(self.cur().tok, Tok::Eof | Tok::RParen | Tok::Or | Tok::And) {
                return self.err(format!("{} needs something on its right", tok_name(&op.tok)), &op);
            }
            items.push(self.and_expr()?);
        }
        Ok(if items.len() == 1 { items.pop().unwrap() } else { Node::Or { items } })
    }

    fn and_expr(&mut self) -> Result<Node, ParseError> {
        let mut items = vec![self.unary()?];
        loop {
            if self.at(&Tok::And) {
                let op = self.next();
                if matches!(self.cur().tok, Tok::Eof | Tok::RParen | Tok::Or | Tok::And) {
                    return self.err(format!("{} needs something on its right", tok_name(&op.tok)), &op);
                }
                items.push(self.unary()?);
                continue;
            }
            // juxtaposition: an implicit AND
            if matches!(self.cur().tok, Tok::Eof | Tok::RParen | Tok::Or) {
                break;
            }
            items.push(self.unary()?);
        }
        Ok(if items.len() == 1 { items.pop().unwrap() } else { Node::And { items } })
    }

    fn unary(&mut self) -> Result<Node, ParseError> {
        match self.cur().tok {
            Tok::Not | Tok::Minus => {
                let op = self.next();
                if matches!(self.cur().tok, Tok::Eof | Tok::RParen | Tok::Or | Tok::And) {
                    return self.err(format!("{} needs something to exclude on its right", tok_name(&op.tok)), &op);
                }
                let inner = self.unary()?;
                Ok(Node::Not { item: Box::new(inner) })
            }
            Tok::Plus => {
                self.next();
                self.unary()
            }
            _ => self.primary(),
        }
    }

    fn primary(&mut self) -> Result<Node, ParseError> {
        let c = self.cur().clone();
        match &c.tok {
            Tok::LParen => {
                self.next();
                if self.at(&Tok::RParen) {
                    return self.err("Empty parentheses: put a condition between ( and )", &c);
                }
                let n = self.or_expr()?;
                if !self.at(&Tok::RParen) {
                    let mut e = ParseError { message: "This ( is never closed: add a )".into(), pos: c.start, len: 1, suggestion: None };
                    e.suggestion = Some(format!("{})", self.src.trim_end()));
                    return Err(e);
                }
                self.next();
                Ok(n)
            }
            Tok::Word { text, wild } => {
                let (text, wild) = (text.clone(), *wild);
                self.next();
                // field:value / field < value
                match self.cur().tok {
                    Tok::Colon => {
                        self.next();
                        return self.field_value(&text, &c);
                    }
                    Tok::Lt | Tok::Le | Tok::Gt | Tok::Ge if self.lang == Lang::Kql => {
                        let op = self.next();
                        let v = self.cur().clone();
                        let value = match &v.tok {
                            Tok::Word { text, .. } | Tok::Str(text) => text.clone(),
                            _ => return self.err(format!("{} needs a value on its right, e.g. {} {} 4624", tok_name(&op.tok), text, tok_name(&op.tok)), &op),
                        };
                        self.next();
                        let b = Bound { value, inclusive: matches!(op.tok, Tok::Le | Tok::Ge) };
                        let (lo, hi) = if matches!(op.tok, Tok::Gt | Tok::Ge) { (Some(b), None) } else { (None, Some(b)) };
                        return Ok(Node::Range { field: text, lo, hi, span: (c.start, v.end) });
                    }
                    _ => {}
                }
                if text == "*" {
                    return Ok(Node::All);
                }
                let value = if wild { Val::Wildcard(text) } else { Val::Term(text) };
                Ok(Node::Match { field: None, value, span: (c.start, c.end) })
            }
            Tok::Str(s) => {
                let s = s.clone();
                self.next();
                if self.at(&Tok::Colon) {
                    // a quoted field name ("my field":value)
                    self.next();
                    return self.field_value(&s, &c);
                }
                Ok(Node::Match { field: None, value: Val::Phrase(s), span: (c.start, c.end) })
            }
            Tok::Colon => self.err("A : needs a field name on its left, e.g. EventID:4624", &c),
            Tok::RParen => self.err("This ) has no matching (", &c),
            Tok::Eof => self.err("The query ends too early", &c),
            Tok::Lt | Tok::Le | Tok::Gt | Tok::Ge => self.err(format!("{} needs a field name on its left, e.g. EventID {} 4624", tok_name(&c.tok), tok_name(&c.tok)), &c),
            Tok::And | Tok::Or => self.err(format!("{} needs something on its left", tok_name(&c.tok)), &c),
            Tok::LBracket | Tok::LBrace => self.err("A range needs a field name, e.g. EventID:[4624 TO 4634]", &c),
            other => self.err(format!("Unexpected {}", tok_name(other)), &c),
        }
    }

    /// After `field:`.
    fn field_value(&mut self, field: &str, fstart: &Lexed) -> Result<Node, ParseError> {
        let v = self.cur().clone();
        let span = |end: usize| (fstart.start, end);
        match &v.tok {
            Tok::Word { text, wild } => {
                self.next();
                if text == "*" {
                    return Ok(Node::Exists { field: field.into(), span: span(v.end) });
                }
                let value = if *wild { Val::Wildcard(text.clone()) } else { Val::Term(text.clone()) };
                Ok(Node::Match { field: Some(field.into()), value, span: span(v.end) })
            }
            Tok::Str(s) => {
                self.next();
                Ok(Node::Match { field: Some(field.into()), value: Val::Phrase(s.clone()), span: span(v.end) })
            }
            Tok::Regex(r) => {
                self.next();
                Ok(Node::Match { field: Some(field.into()), value: Val::Regex(r.clone()), span: span(v.end) })
            }
            Tok::LParen => {
                // field:(a or b and not c): the field applies to every value inside
                self.next();
                if self.at(&Tok::RParen) {
                    return self.err("Empty parentheses after the field: put values between ( and )", &v);
                }
                let n = self.value_or(field, fstart)?;
                if !self.at(&Tok::RParen) {
                    return Err(ParseError { message: "This ( is never closed: add a )".into(), pos: v.start, len: 1, suggestion: Some(format!("{})", self.src.trim_end())) });
                }
                self.next();
                Ok(n)
            }
            Tok::Lt | Tok::Le | Tok::Gt | Tok::Ge => {
                // Lucene / Elasticsearch query_string: field:>=4624
                let op = self.next();
                let b = self.cur().clone();
                let value = match &b.tok {
                    Tok::Word { text, .. } | Tok::Str(text) => text.clone(),
                    _ => return self.err("A comparison needs a value on its right", &op),
                };
                self.next();
                let bound = Bound { value, inclusive: matches!(op.tok, Tok::Le | Tok::Ge) };
                let (lo, hi) = if matches!(op.tok, Tok::Gt | Tok::Ge) { (Some(bound), None) } else { (None, Some(bound)) };
                Ok(Node::Range { field: field.into(), lo, hi, span: span(b.end) })
            }
            Tok::LBracket | Tok::LBrace => self.lucene_range(field, fstart),
            Tok::Eof => {
                let mut e = ParseError { message: format!("{field}: needs a value, e.g. {field}:value (or {field}:* for \"has a value\")"), pos: fstart.start, len: v.start.saturating_sub(fstart.start).max(1), suggestion: None };
                e.suggestion = Some(format!("{}*", self.src));
                Err(e)
            }
            other => self.err(format!("{field}: needs a value, not {}", tok_name(other)), &v),
        }
    }

    fn value_or(&mut self, field: &str, fstart: &Lexed) -> Result<Node, ParseError> {
        let mut items = vec![self.value_and(field, fstart)?];
        while self.at(&Tok::Or) {
            self.next();
            items.push(self.value_and(field, fstart)?);
        }
        Ok(if items.len() == 1 { items.pop().unwrap() } else { Node::Or { items } })
    }
    fn value_and(&mut self, field: &str, fstart: &Lexed) -> Result<Node, ParseError> {
        let mut items = vec![self.value_not(field, fstart)?];
        loop {
            if self.at(&Tok::And) {
                self.next();
                items.push(self.value_not(field, fstart)?);
                continue;
            }
            if matches!(self.cur().tok, Tok::Eof | Tok::RParen | Tok::Or) {
                break;
            }
            items.push(self.value_not(field, fstart)?);
        }
        Ok(if items.len() == 1 { items.pop().unwrap() } else { Node::And { items } })
    }
    fn value_not(&mut self, field: &str, fstart: &Lexed) -> Result<Node, ParseError> {
        if matches!(self.cur().tok, Tok::Not | Tok::Minus) {
            self.next();
            let inner = self.value_not(field, fstart)?;
            return Ok(Node::Not { item: Box::new(inner) });
        }
        if self.at(&Tok::Plus) {
            self.next();
        }
        if self.at(&Tok::LParen) {
            let open = self.next();
            let n = self.value_or(field, fstart)?;
            if !self.at(&Tok::RParen) {
                return self.err("This ( is never closed: add a )", &open);
            }
            self.next();
            return Ok(n);
        }
        self.field_value(field, fstart)
    }

    fn lucene_range(&mut self, field: &str, fstart: &Lexed) -> Result<Node, ParseError> {
        let open = self.next();
        let lo_inc = open.tok == Tok::LBracket;
        let bound_val = |p: &mut Parser| -> Result<Option<String>, ParseError> {
            let t = p.cur().clone();
            match &t.tok {
                Tok::Word { text, .. } => {
                    p.next();
                    Ok(if text == "*" { None } else { Some(text.clone()) })
                }
                Tok::Str(s) => {
                    p.next();
                    Ok(Some(s.clone()))
                }
                _ => p.err("A range is written [low TO high] (* for open ends)", &t),
            }
        };
        let lo = bound_val(self)?;
        if !self.at(&Tok::To) {
            let t = self.cur().clone();
            return self.err("A range needs TO between its ends, e.g. EventID:[4624 TO 4634]", &t);
        }
        self.next();
        let hi = bound_val(self)?;
        let close = self.cur().clone();
        let hi_inc = match close.tok {
            Tok::RBracket => true,
            Tok::RBrace => false,
            _ => return self.err("Close the range with ] (inclusive) or } (exclusive)", &close),
        };
        self.next();
        Ok(Node::Range {
            field: field.into(),
            lo: lo.map(|value| Bound { value, inclusive: lo_inc }),
            hi: hi.map(|value| Bound { value, inclusive: hi_inc }),
            span: (fstart.start, close.end),
        })
    }
}

/// Parse a query in the given language. An empty query (or `*`) is `Node::All`.
pub fn parse(src: &str, lang: Lang) -> Result<Node, ParseError> {
    let toks = Lexer::new(src, lang).all()?;
    let mut p = Parser { toks, p: 0, lang, src };
    let mut n = p.query()?;
    // `_exists_:field` (Lucene) is an exists test
    fn fix(n: &mut Node) {
        match n {
            Node::And { items } | Node::Or { items } => items.iter_mut().for_each(fix),
            Node::Not { item } => fix(item),
            Node::Match { field: Some(f), value: Val::Term(v) | Val::Phrase(v), span } if f == "_exists_" => {
                *n = Node::Exists { field: v.clone(), span: *span };
            }
            _ => {}
        }
    }
    fix(&mut n);
    Ok(n)
}

/// Every field name used in the query, with the span that names it.
pub fn fields_used(n: &Node) -> Vec<(String, (usize, usize))> {
    let mut out = Vec::new();
    fn walk(n: &Node, out: &mut Vec<(String, (usize, usize))>) {
        match n {
            Node::And { items } | Node::Or { items } => items.iter().for_each(|x| walk(x, out)),
            Node::Not { item } => walk(item, out),
            Node::Match { field: Some(f), span, .. } | Node::Range { field: f, span, .. } | Node::Exists { field: f, span } => out.push((f.clone(), *span)),
            _ => {}
        }
    }
    walk(n, &mut out);
    out
}

/// Positive terms of the query (not under a NOT), for highlighting matches in the results.
pub fn highlight_terms(n: &Node) -> Vec<(Option<String>, Val)> {
    let mut out = Vec::new();
    fn walk(n: &Node, neg: bool, out: &mut Vec<(Option<String>, Val)>) {
        match n {
            Node::And { items } | Node::Or { items } => items.iter().for_each(|x| walk(x, neg, out)),
            Node::Not { item } => walk(item, !neg, out),
            Node::Match { field, value, .. } if !neg => out.push((field.clone(), value.clone())),
            _ => {}
        }
    }
    walk(n, false, &mut out);
    out
}

/// Case-insensitive edit distance (for "did you mean").
pub fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.to_lowercase().chars().collect();
    let b: Vec<char> = b.to_lowercase().chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// The closest candidate to `name` ("Computr" -> "Computer"), if one is close enough to be a typo.
pub fn did_you_mean<'a>(name: &str, candidates: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let lower = name.to_lowercase();
    let mut best: Option<(usize, &str)> = None;
    for c in candidates {
        let cl = c.to_lowercase();
        let d = if cl.starts_with(&lower) && lower.len() >= 3 { 1 } else { edit_distance(name, c) };
        let limit = if name.chars().count() <= 4 { 1 } else if name.chars().count() <= 8 { 2 } else { 3 };
        if d <= limit && best.map(|(bd, _)| d < bd).unwrap_or(true) {
            best = Some((d, c));
        }
    }
    best.map(|(_, c)| c.to_string())
}

/// Replace the UTF-16 range [pos, pos+len) of `src` with `with` (to build "did you mean" queries).
pub fn replace_utf16(src: &str, pos: usize, len: usize, with: &str) -> String {
    let s: Vec<u16> = src.encode_utf16().collect();
    let pos = pos.min(s.len());
    let end = (pos + len).min(s.len());
    let mut out: Vec<u16> = s[..pos].to_vec();
    out.extend(with.encode_utf16());
    out.extend_from_slice(&s[end..]);
    String::from_utf16_lossy(&out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(field: Option<&str>, v: Val) -> Node {
        Node::Match { field: field.map(String::from), value: v, span: (0, 0) }
    }
    /// spans zeroed so trees compare by shape
    fn strip(n: Node) -> Node {
        match n {
            Node::And { items } => Node::And { items: items.into_iter().map(strip).collect() },
            Node::Or { items } => Node::Or { items: items.into_iter().map(strip).collect() },
            Node::Not { item } => Node::Not { item: Box::new(strip(*item)) },
            Node::Match { field, value, .. } => Node::Match { field, value, span: (0, 0) },
            Node::Range { field, lo, hi, .. } => Node::Range { field, lo, hi, span: (0, 0) },
            Node::Exists { field, .. } => Node::Exists { field, span: (0, 0) },
            Node::All => Node::All,
        }
    }
    fn k(s: &str) -> Node {
        strip(parse(s, Lang::Kql).unwrap_or_else(|e| panic!("{s}: {e}")))
    }
    fn l(s: &str) -> Node {
        strip(parse(s, Lang::Lucene).unwrap_or_else(|e| panic!("{s}: {e}")))
    }
    fn t(s: &str) -> Val {
        Val::Term(s.into())
    }

    #[test]
    fn kql_basics() {
        assert_eq!(k(""), Node::All);
        assert_eq!(k("  *  "), Node::All);
        assert_eq!(k("Level:crit"), m(Some("Level"), t("crit")));
        assert_eq!(k("EventID:4624 AND LogonType:10"), Node::And { items: vec![m(Some("EventID"), t("4624")), m(Some("LogonType"), t("10"))] });
        assert_eq!(k("EventID:4624 and LogonType:10"), k("EventID:4624 AND LogonType:10"));
        assert_eq!(k("MitreTactics:*Lateral*"), m(Some("MitreTactics"), Val::Wildcard("*Lateral*".into())));
        assert_eq!(k("RuleTitle:\"Mimikatz Use\""), m(Some("RuleTitle"), Val::Phrase("Mimikatz Use".into())));
        assert_eq!(k("TargetUserName:*"), Node::Exists { field: "TargetUserName".into(), span: (0, 0) });
        assert_eq!(k("not Channel:Security"), Node::Not { item: Box::new(m(Some("Channel"), t("Security"))) });
    }

    #[test]
    fn kql_precedence_and_groups() {
        // and binds tighter than or
        assert_eq!(k("a or b and c"), Node::Or { items: vec![m(None, t("a")), Node::And { items: vec![m(None, t("b")), m(None, t("c"))] }] });
        assert_eq!(k("(a or b) and c"), Node::And { items: vec![Node::Or { items: vec![m(None, t("a")), m(None, t("b"))] }, m(None, t("c"))] });
        assert_eq!(k("Computer:(dc01 or dc02)"), Node::Or { items: vec![m(Some("Computer"), t("dc01")), m(Some("Computer"), t("dc02"))] });
        assert_eq!(k("Computer:(dc01 or not dc02)"), Node::Or { items: vec![m(Some("Computer"), t("dc01")), Node::Not { item: Box::new(m(Some("Computer"), t("dc02"))) }] });
        // implicit AND
        assert_eq!(k("mimikatz lsass"), Node::And { items: vec![m(None, t("mimikatz")), m(None, t("lsass"))] });
        assert_eq!(k("not (a and b)"), Node::Not { item: Box::new(Node::And { items: vec![m(None, t("a")), m(None, t("b"))] }) });
    }

    #[test]
    fn kql_ranges() {
        assert_eq!(k("EventID >= 4624"), Node::Range { field: "EventID".into(), lo: Some(Bound { value: "4624".into(), inclusive: true }), hi: None, span: (0, 0) });
        assert_eq!(k("EventID<4700"), Node::Range { field: "EventID".into(), lo: None, hi: Some(Bound { value: "4700".into(), inclusive: false }), span: (0, 0) });
        assert_eq!(k("Timestamp > \"2023-01-01\""), Node::Range { field: "Timestamp".into(), lo: Some(Bound { value: "2023-01-01".into(), inclusive: false }), hi: None, span: (0, 0) });
    }

    #[test]
    fn kql_escapes_and_paths() {
        assert_eq!(k(r#"Image:"C:\Windows\System32\cmd.exe""#), m(Some("Image"), Val::Phrase(r"C:\Windows\System32\cmd.exe".into())));
        assert_eq!(k(r"Image:C\:\Windows\cmd.exe"), m(Some("Image"), t(r"C:\Windows\cmd.exe")));
        assert_eq!(k(r"a\*b"), m(None, t("a*b")));
        // a keyword written escaped is a word
        assert_eq!(k(r"\and"), m(None, t("and")));
    }

    #[test]
    fn kql_errors_point_at_the_problem() {
        let e = parse("Level:crit and", Lang::Kql).unwrap_err();
        assert_eq!(e.pos, 11);
        let e = parse("(a or b", Lang::Kql).unwrap_err();
        assert_eq!(e.pos, 0);
        assert_eq!(e.suggestion.as_deref(), Some("(a or b)"));
        let e = parse("a or b)", Lang::Kql).unwrap_err();
        assert_eq!(e.pos, 6);
        assert_eq!(e.suggestion.as_deref(), Some("a or b"));
        let e = parse("RuleTitle:\"abc", Lang::Kql).unwrap_err();
        assert_eq!(e.pos, 10);
        let e = parse("EventID:", Lang::Kql).unwrap_err();
        assert!(e.message.contains("needs a value"));
        // UTF-16 positions: an emoji is two code units
        let e = parse("\u{1F600} or", Lang::Kql).unwrap_err();
        assert_eq!(e.pos, 3);
    }

    #[test]
    fn lucene() {
        assert_eq!(l("EventID:[4624 TO 4634]"), Node::Range { field: "EventID".into(), lo: Some(Bound { value: "4624".into(), inclusive: true }), hi: Some(Bound { value: "4634".into(), inclusive: true }), span: (0, 0) });
        assert_eq!(l("EventID:{* TO 4634]"), Node::Range { field: "EventID".into(), lo: None, hi: Some(Bound { value: "4634".into(), inclusive: true }), span: (0, 0) });
        assert_eq!(l("a AND NOT b"), Node::And { items: vec![m(None, t("a")), Node::Not { item: Box::new(m(None, t("b"))) }] });
        assert_eq!(l("+a -b"), Node::And { items: vec![m(None, t("a")), Node::Not { item: Box::new(m(None, t("b"))) }] });
        assert_eq!(l("a && b || c"), Node::Or { items: vec![Node::And { items: vec![m(None, t("a")), m(None, t("b"))] }, m(None, t("c"))] });
        assert_eq!(l("RuleTitle:/mimi.*/"), m(Some("RuleTitle"), Val::Regex("mimi.*".into())));
        assert_eq!(l("Comp?ter:dc01"), m(Some("Comp?ter"), t("dc01")));
        assert_eq!(l("Computer:dc0?"), m(Some("Computer"), Val::Wildcard("dc0?".into())));
        assert_eq!(l("_exists_:TargetUserName"), Node::Exists { field: "TargetUserName".into(), span: (0, 0) });
        // lower-case and/or are words in Lucene
        assert_eq!(l("a and b"), Node::And { items: vec![m(None, t("a")), m(None, t("and")), m(None, t("b"))] });
        assert_eq!(l("EventID:>=4624"), Node::Range { field: "EventID".into(), lo: Some(Bound { value: "4624".into(), inclusive: true }), hi: None, span: (0, 0) });
        // x-y inside a word is not an exclusion
        assert_eq!(l("WIN-DC01"), m(None, t("WIN-DC01")));
        assert_eq!(l("mimikatz^2 lsass~1"), Node::And { items: vec![m(None, t("mimikatz")), m(None, t("lsass"))] });
    }

    #[test]
    fn helpers() {
        assert_eq!(did_you_mean("Computr", ["Computer", "Channel", "EventID"]).as_deref(), Some("Computer"));
        assert_eq!(did_you_mean("evntid", ["Computer", "Channel", "EventID"]).as_deref(), Some("EventID"));
        assert_eq!(did_you_mean("zzzzzz", ["Computer"]), None);
        assert_eq!(replace_utf16("Computr:dc01", 0, 7, "Computer"), "Computer:dc01");
        let n = parse("Level:crit and not Computer:x and \"psexec\"", Lang::Kql).unwrap();
        let h = highlight_terms(&n);
        assert_eq!(h.len(), 2);
        assert_eq!(fields_used(&n).len(), 2);
    }
}

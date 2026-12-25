//! The compiled engine: domain tables plus regex sets, and the lookup that
//! decides what happens to a query.
//!
//! Priority (highest wins):
//! 1. user allow rules
//! 2. user block / rewrite rules
//! 3. list `@@...$important` exceptions
//! 4. list `$important` blocks / rewrites
//! 5. list exceptions (`@@`)
//! 6. list blocks / rewrites
//!
//! At equal priority an allow beats a rewrite, and a rewrite beats a block.

use std::collections::HashMap;
use std::net::IpAddr;

use regex::{RegexBuilder, RegexSet, RegexSetBuilder};
use rustc_hash::FxHashMap;

use crate::rule::{parse_line, Action, Parsed, Pattern, Rule, Skip};

/// Index of a source (a filter list or the user's own rules) in the engine.
pub type SourceId = u16;

/// Most regex rules kept per table. Lists with more are cut off and counted.
pub const MAX_REGEX_RULES: usize = 10_000;

const NONE: u32 = u32::MAX;
const REGEX_SIZE_LIMIT: usize = 1 << 20;

#[derive(Debug, Clone)]
pub struct Source {
    pub name: String,
    pub user: bool,
}

/// Counts from loading one list.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ListStats {
    pub rules: usize,
    pub comments: usize,
    pub unsupported: usize,
    pub invalid_regex: usize,
    pub regex_over_limit: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Block,
    Allow,
    Rewrite(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Meta {
    kind: Kind,
    prio: u8,
    source: SourceId,
}

impl Meta {
    fn rank(&self) -> u16 {
        let tie = match self.kind {
            Kind::Allow => 3,
            Kind::Rewrite(_) => 2,
            Kind::Block => 1,
        };
        self.prio as u16 * 4 + tie
    }
}

fn priority(user: bool, important: bool, allow: bool) -> u8 {
    match (user, important, allow) {
        (true, _, true) => 7,
        (true, _, false) => 6,
        (false, true, true) => 5,
        (false, true, false) => 4,
        (false, false, true) => 3,
        (false, false, false) => 2,
    }
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    exact: u32,
    sub: u32,
}

impl Default for Entry {
    fn default() -> Self {
        Entry { exact: NONE, sub: NONE }
    }
}

#[derive(Default)]
struct TableBuilder {
    domains: FxHashMap<Box<str>, Entry>,
    regex: Vec<(String, u32)>,
}

struct Table {
    domains: FxHashMap<Box<str>, Entry>,
    regex_set: Option<RegexSet>,
    regex_meta: Vec<u32>,
    regex_src: Vec<String>,
}

impl Table {
    fn empty() -> Self {
        Table {
            domains: FxHashMap::default(),
            regex_set: None,
            regex_meta: Vec::new(),
            regex_src: Vec::new(),
        }
    }
}

/// Builds an [`Engine`] from lists and user rules.
#[derive(Default)]
pub struct EngineBuilder {
    sources: Vec<Source>,
    metas: Vec<Meta>,
    meta_index: HashMap<Meta, u32>,
    rewrites: Vec<Vec<IpAddr>>,
    global: TableBuilder,
    apps: FxHashMap<String, TableBuilder>,
}

impl EngineBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a filter list (`user = false`) or the user's own rules (`user = true`).
    pub fn add_source(&mut self, name: impl Into<String>, user: bool) -> SourceId {
        self.sources.push(Source { name: name.into(), user });
        (self.sources.len() - 1) as SourceId
    }

    /// Parse every line of `text` and add the rules to `source`.
    pub fn add_text(&mut self, source: SourceId, text: &str) -> ListStats {
        let mut stats = ListStats::default();
        for line in text.lines() {
            match parse_line(line) {
                Parsed::Rules(rules) => {
                    for rule in rules {
                        self.add_rule_counted(source, rule, &mut stats);
                    }
                }
                Parsed::Skip(Skip::Empty) => {}
                Parsed::Skip(Skip::Comment) => stats.comments += 1,
                Parsed::Skip(Skip::Unsupported) => stats.unsupported += 1,
            }
        }
        stats
    }

    /// Add one already-parsed rule.
    pub fn add_rule(&mut self, source: SourceId, rule: Rule) -> ListStats {
        let mut stats = ListStats::default();
        self.add_rule_counted(source, rule, &mut stats);
        stats
    }

    fn add_rule_counted(&mut self, source: SourceId, rule: Rule, stats: &mut ListStats) {
        let user = self.sources[source as usize].user;
        let allow = rule.action == Action::Allow;
        let prio = priority(user, rule.important, allow);

        if let Pattern::Regex(re) = &rule.pattern {
            if RegexBuilder::new(re)
                .case_insensitive(true)
                .size_limit(REGEX_SIZE_LIMIT)
                .build()
                .is_err()
            {
                stats.invalid_regex += 1;
                return;
            }
        }

        let tables: Vec<Option<String>> = if rule.apps.is_empty() {
            vec![None]
        } else {
            rule.apps.iter().cloned().map(Some).collect()
        };

        for app in tables {
            let kind = match &rule.action {
                Action::Block => Kind::Block,
                Action::Allow => Kind::Allow,
                Action::Rewrite(ips) => {
                    self.rewrites.push(ips.clone());
                    Kind::Rewrite((self.rewrites.len() - 1) as u32)
                }
            };
            let meta = Meta { kind, prio, source };
            let id = self.intern(meta);
            let table = match app {
                None => &mut self.global,
                Some(a) => self.apps.entry(a).or_default(),
            };
            match &rule.pattern {
                Pattern::Exact(d) | Pattern::Subdomains(d) => {
                    let exact = matches!(rule.pattern, Pattern::Exact(_));
                    let entry = table.domains.entry(d.as_str().into()).or_default();
                    let slot = if exact { &mut entry.exact } else { &mut entry.sub };
                    *slot = merge(&mut self.metas, &mut self.meta_index, &mut self.rewrites, *slot, id);
                }
                Pattern::Regex(re) => {
                    if table.regex.len() >= MAX_REGEX_RULES {
                        stats.regex_over_limit += 1;
                        return;
                    }
                    table.regex.push((re.clone(), id));
                }
            }
        }
        stats.rules += 1;
    }

    fn intern(&mut self, meta: Meta) -> u32 {
        intern(&mut self.metas, &mut self.meta_index, meta)
    }

    /// Compile everything into a read-only engine.
    pub fn build(self) -> Engine {
        let global = build_table(self.global);
        let apps = self
            .apps
            .into_iter()
            .map(|(k, t)| (k, build_table(t)))
            .collect();
        Engine {
            sources: self.sources,
            metas: self.metas,
            rewrites: self.rewrites,
            global,
            apps,
        }
    }
}

fn intern(metas: &mut Vec<Meta>, index: &mut HashMap<Meta, u32>, meta: Meta) -> u32 {
    *index.entry(meta).or_insert_with(|| {
        metas.push(meta);
        (metas.len() - 1) as u32
    })
}

/// Keep whichever of two rules on the same slot wins. Two rewrites at the same
/// level merge their addresses, so an A and an AAAA rewrite can live together.
fn merge(
    metas: &mut Vec<Meta>,
    index: &mut HashMap<Meta, u32>,
    rewrites: &mut Vec<Vec<IpAddr>>,
    old: u32,
    new: u32,
) -> u32 {
    if old == NONE {
        return new;
    }
    let (o, n) = (metas[old as usize], metas[new as usize]);
    if let (Kind::Rewrite(a), Kind::Rewrite(b)) = (o.kind, n.kind) {
        if o.prio == n.prio {
            let mut ips = rewrites[a as usize].clone();
            for ip in &rewrites[b as usize] {
                if !ips.contains(ip) {
                    ips.push(*ip);
                }
            }
            rewrites.push(ips);
            let merged = Meta {
                kind: Kind::Rewrite((rewrites.len() - 1) as u32),
                ..n
            };
            return intern(metas, index, merged);
        }
    }
    if n.rank() > o.rank() {
        new
    } else {
        old
    }
}

fn build_table(t: TableBuilder) -> Table {
    let mut domains = t.domains;
    domains.shrink_to_fit();
    if t.regex.is_empty() {
        return Table { domains, ..Table::empty() };
    }
    let (src, meta): (Vec<String>, Vec<u32>) = t.regex.into_iter().unzip();
    let set = RegexSetBuilder::new(&src)
        .case_insensitive(true)
        .size_limit(REGEX_SIZE_LIMIT * 64)
        .build()
        .ok();
    Table {
        domains,
        regex_set: set,
        regex_meta: meta,
        regex_src: src,
    }
}

/// How a rule matched the queried name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchKind {
    /// Matched `domain` exactly.
    Exact(String),
    /// `domain` or one of its subdomains.
    Subdomain(String),
    /// Regex or wildcard rule.
    Regex(String),
}

impl MatchKind {
    /// The rule written back in Adblock syntax, for logs and the dashboard.
    pub fn display_rule(&self, allow: bool) -> String {
        let at = if allow { "@@" } else { "" };
        match self {
            MatchKind::Exact(d) => format!("{at}|{d}^"),
            MatchKind::Subdomain(d) => format!("{at}||{d}^"),
            MatchKind::Regex(r) => format!("{at}/{r}/"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict<'a> {
    /// No rule matched.
    Pass,
    /// An exception rule matched.
    Allow,
    Block,
    Rewrite(&'a [IpAddr]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision<'a> {
    pub verdict: Verdict<'a>,
    /// Name of the list or "User rules" that decided, if any rule matched.
    pub source: Option<&'a str>,
    pub matched: Option<MatchKind>,
    /// True when the rule came from an `$app=` table.
    pub app_rule: bool,
}

impl Decision<'_> {
    pub fn is_blocked(&self) -> bool {
        matches!(self.verdict, Verdict::Block)
    }
}

/// Counts for a built engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineStats {
    pub domains: usize,
    pub regex: usize,
    pub app_tables: usize,
}

pub struct Engine {
    sources: Vec<Source>,
    metas: Vec<Meta>,
    rewrites: Vec<Vec<IpAddr>>,
    global: Table,
    apps: FxHashMap<String, Table>,
}

impl Default for Engine {
    fn default() -> Self {
        EngineBuilder::new().build()
    }
}

struct Best {
    meta: u32,
    rank: u16,
    kind: MatchKind,
    app: bool,
}

impl Engine {
    pub fn sources(&self) -> &[Source] {
        &self.sources
    }

    pub fn stats(&self) -> EngineStats {
        EngineStats {
            domains: self.global.domains.len()
                + self.apps.values().map(|t| t.domains.len()).sum::<usize>(),
            regex: self.global.regex_meta.len()
                + self.apps.values().map(|t| t.regex_meta.len()).sum::<usize>(),
            app_tables: self.apps.len(),
        }
    }

    /// Decide what to do with `domain`, optionally for the app (exe name) that asked.
    /// `domain` may be any case and may end with a dot.
    pub fn check(&self, domain: &str, app: Option<&str>) -> Decision<'_> {
        let name = normalize(domain);
        let mut best: Option<Best> = None;
        self.check_table(&self.global, &name, false, &mut best);
        if let Some(app) = app {
            let app = app.to_ascii_lowercase();
            if let Some(t) = self.apps.get(&app) {
                self.check_table(t, &name, true, &mut best);
            }
        }
        match best {
            None => Decision {
                verdict: Verdict::Pass,
                source: None,
                matched: None,
                app_rule: false,
            },
            Some(b) => {
                let meta = self.metas[b.meta as usize];
                let verdict = match meta.kind {
                    Kind::Allow => Verdict::Allow,
                    Kind::Block => Verdict::Block,
                    Kind::Rewrite(i) => Verdict::Rewrite(&self.rewrites[i as usize]),
                };
                Decision {
                    verdict,
                    source: Some(self.sources[meta.source as usize].name.as_str()),
                    matched: Some(b.kind),
                    app_rule: b.app,
                }
            }
        }
    }

    fn consider(&self, best: &mut Option<Best>, meta: u32, kind: impl FnOnce() -> MatchKind, app: bool) {
        if meta == NONE {
            return;
        }
        let rank = self.metas[meta as usize].rank();
        if best.as_ref().is_none_or(|b| rank > b.rank) {
            *best = Some(Best {
                meta,
                rank,
                kind: kind(),
                app,
            });
        }
    }

    fn check_table(&self, t: &Table, name: &str, app: bool, best: &mut Option<Best>) {
        if name.is_empty() {
            return;
        }
        let mut s = name;
        let mut first = true;
        loop {
            if let Some(e) = t.domains.get(s) {
                if first {
                    self.consider(best, e.exact, || MatchKind::Exact(s.to_string()), app);
                }
                self.consider(best, e.sub, || MatchKind::Subdomain(s.to_string()), app);
            }
            match s.find('.') {
                Some(i) => {
                    s = &s[i + 1..];
                    first = false;
                }
                None => break,
            }
        }
        if let Some(set) = &t.regex_set {
            for i in set.matches(name).iter() {
                self.consider(best, t.regex_meta[i], || MatchKind::Regex(t.regex_src[i].clone()), app);
            }
        }
    }
}

/// Lowercase and drop a trailing dot.
pub fn normalize(domain: &str) -> std::borrow::Cow<'_, str> {
    let d = domain.strip_suffix('.').unwrap_or(domain);
    if d.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(d.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(list: &str, user: &str) -> Engine {
        let mut b = EngineBuilder::new();
        let l = b.add_source("Test list", false);
        b.add_text(l, list);
        let u = b.add_source("User rules", true);
        b.add_text(u, user);
        b.build()
    }

    #[test]
    fn subdomain_walk() {
        let e = engine("||doubleclick.net^\nexact.com\n", "");
        assert!(e.check("doubleclick.net", None).is_blocked());
        assert!(e.check("ad.g.DoubleClick.net.", None).is_blocked());
        assert!(!e.check("notdoubleclick.net", None).is_blocked());
        assert!(e.check("exact.com", None).is_blocked());
        assert!(!e.check("www.exact.com", None).is_blocked());
        assert_eq!(e.check("example.org", None).verdict, Verdict::Pass);
    }

    #[test]
    fn exceptions_and_priority() {
        let list = "||example.com^\n@@||cdn.example.com^\n||evil.com^$important\n@@||evil.com^\n";
        let e = engine(list, "");
        assert!(e.check("ads.example.com", None).is_blocked());
        assert_eq!(e.check("img.cdn.example.com", None).verdict, Verdict::Allow);
        // $important beats a list exception
        assert!(e.check("evil.com", None).is_blocked());

        // user allow beats everything; user block beats list allow
        let e = engine(list, "@@||evil.com^\n||cdn.example.com^\n");
        assert_eq!(e.check("evil.com", None).verdict, Verdict::Allow);
        let d = e.check("cdn.example.com", None);
        assert!(d.is_blocked());
        assert_eq!(d.source, Some("User rules"));
    }

    #[test]
    fn rewrites_merge() {
        let e = engine("", "||nas.home^$dnsrewrite=192.168.1.20\n||nas.home^$dnsrewrite=fd00::20\n");
        match e.check("nas.home", None).verdict {
            Verdict::Rewrite(ips) => assert_eq!(ips.len(), 2),
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn regex_and_wildcards() {
        let e = engine("/^ad[0-9]+\\./\n||ads*.example.com^\n", "");
        assert!(e.check("ad42.foo.com", None).is_blocked());
        assert!(!e.check("add.foo.com", None).is_blocked());
        assert!(e.check("ads-eu.example.com", None).is_blocked());
        assert!(e.check("x.ads1.example.com", None).is_blocked());
        let d = e.check("ad1.x.com", None);
        assert_eq!(d.matched, Some(MatchKind::Regex("^ad[0-9]+\\.".into())));
    }

    #[test]
    fn app_rules() {
        let e = engine("", "||game.com^$app=steam.exe\n");
        assert!(!e.check("game.com", None).is_blocked());
        assert!(!e.check("game.com", Some("chrome.exe")).is_blocked());
        let d = e.check("cdn.game.com", Some("Steam.exe"));
        assert!(d.is_blocked());
        assert!(d.app_rule);
    }

    #[test]
    fn stats_count() {
        let mut b = EngineBuilder::new();
        let s = b.add_source("l", false);
        let st = b.add_text(s, "! c\n||a.com^\nb.com##.x\n/[/\n0.0.0.0 c.com d.com\n");
        assert_eq!(st.rules, 3);
        assert_eq!(st.comments, 1);
        assert_eq!(st.unsupported, 1);
        assert_eq!(st.invalid_regex, 1);
    }
}

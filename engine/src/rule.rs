//! Parsing of individual filter-list lines into [`Rule`]s.
//!
//! Supported formats:
//! - hosts files: `0.0.0.0 ads.example.com tracker.example.com`
//! - plain domain lists: `ads.example.com`
//! - Adblock-style DNS rules: `||example.com^`, `@@||cdn.example.com^`,
//!   `|exact.example.com^`, wildcards (`||ads*.example.com^`), regex (`/^ad[0-9]+\./`)
//! - modifiers: `$important`, `$dnsrewrite=<ip>` (or `NOERROR;A;<ip>` / `NOERROR;AAAA;<ip>`),
//!   `$app=steam.exe|discord.exe` (MetrrGuard extension)
//!
//! Anything that only makes sense in a browser (cosmetic rules, URL paths,
//! `$third-party`, `$script`, ...) is reported as [`Skip::Unsupported`] so the
//! caller can count it without failing.

use std::net::IpAddr;

/// What part of a domain name a rule matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pattern {
    /// Exactly this domain.
    Exact(String),
    /// This domain and every subdomain of it.
    Subdomains(String),
    /// A regular expression tested against the whole (lowercase) domain.
    Regex(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Block,
    Allow,
    /// Answer with these addresses instead of asking upstream.
    Rewrite(Vec<IpAddr>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub pattern: Pattern,
    pub action: Action,
    pub important: bool,
    /// Lowercase executable names this rule is limited to. Empty = every app.
    pub apps: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    Empty,
    Comment,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Rules(Vec<Rule>),
    Skip(Skip),
}

const LOCAL_HOST_NAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
];

/// Parse one line of a filter list.
pub fn parse_line(line: &str) -> Parsed {
    let line = line.trim();
    if line.is_empty() {
        return Parsed::Skip(Skip::Empty);
    }
    if line.starts_with('!') || line.starts_with('[') {
        return Parsed::Skip(Skip::Comment);
    }
    if is_cosmetic(line) {
        return Parsed::Skip(Skip::Unsupported);
    }
    if line.starts_with('#') {
        return Parsed::Skip(Skip::Comment);
    }

    let first = line.split_whitespace().next().unwrap_or("");
    if let Ok(ip) = first.parse::<IpAddr>() {
        return parse_hosts(ip, line);
    }
    parse_adblock(line)
}

fn is_cosmetic(line: &str) -> bool {
    ["##", "#@#", "#?#", "#$#", "#%#", "#@$#", "#@?#", "#@%#"]
        .iter()
        .any(|m| line.contains(m))
}

fn parse_hosts(ip: IpAddr, line: &str) -> Parsed {
    let blocking = ip.is_unspecified() || ip.is_loopback();
    let mut rules = Vec::new();
    for token in line.split_whitespace().skip(1) {
        if token.starts_with('#') {
            break;
        }
        let name = token.trim_end_matches('.').to_ascii_lowercase();
        if LOCAL_HOST_NAMES.contains(&name.as_str()) || !is_domain(&name) {
            continue;
        }
        let action = if blocking {
            Action::Block
        } else {
            Action::Rewrite(vec![ip])
        };
        rules.push(Rule {
            pattern: Pattern::Exact(name),
            action,
            important: false,
            apps: Vec::new(),
        });
    }
    if rules.is_empty() {
        Parsed::Skip(Skip::Comment)
    } else {
        Parsed::Rules(rules)
    }
}

fn parse_adblock(line: &str) -> Parsed {
    let (allow, body) = match line.strip_prefix("@@") {
        Some(rest) => (true, rest),
        None => (false, line),
    };

    // Split off modifiers. Regex rules need care: `$` can appear inside them.
    let (pattern, mods) = if let Some(after) = body.strip_prefix('/') {
        match after.rfind('/') {
            Some(i) => {
                let end = i + 1;
                let rest = &body[end + 1..];
                if rest.is_empty() {
                    (&body[..=end], "")
                } else if let Some(m) = rest.strip_prefix('$') {
                    (&body[..=end], m)
                } else {
                    return Parsed::Skip(Skip::Unsupported);
                }
            }
            None => return Parsed::Skip(Skip::Unsupported),
        }
    } else {
        match body.rfind('$') {
            Some(i) => (&body[..i], &body[i + 1..]),
            None => (body, ""),
        }
    };

    let mut important = false;
    let mut apps = Vec::new();
    let mut rewrite: Option<Vec<IpAddr>> = None;
    if !mods.is_empty() {
        for m in mods.split(',') {
            let m = m.trim();
            if m == "important" {
                important = true;
            } else if let Some(v) = m.strip_prefix("app=") {
                for a in v.split('|') {
                    let a = a.trim().to_ascii_lowercase();
                    if a.is_empty() || a.starts_with('~') {
                        return Parsed::Skip(Skip::Unsupported);
                    }
                    apps.push(a);
                }
            } else if let Some(v) = m.strip_prefix("dnsrewrite=") {
                match parse_rewrite(v) {
                    Some(ip) => rewrite = Some(vec![ip]),
                    None => return Parsed::Skip(Skip::Unsupported),
                }
            } else {
                return Parsed::Skip(Skip::Unsupported);
            }
        }
    }
    if allow && rewrite.is_some() {
        return Parsed::Skip(Skip::Unsupported);
    }
    let action = match (allow, rewrite) {
        (true, _) => Action::Allow,
        (false, Some(ips)) => Action::Rewrite(ips),
        (false, None) => Action::Block,
    };

    let pattern = match parse_pattern(pattern) {
        Some(p) => p,
        None => return Parsed::Skip(Skip::Unsupported),
    };
    Parsed::Rules(vec![Rule {
        pattern,
        action,
        important,
        apps,
    }])
}

fn parse_rewrite(v: &str) -> Option<IpAddr> {
    if let Ok(ip) = v.trim().parse::<IpAddr>() {
        return Some(ip);
    }
    // NOERROR;A;1.2.3.4 or NOERROR;AAAA;::1
    let parts: Vec<&str> = v.split(';').map(str::trim).collect();
    if parts.len() == 3 && parts[0].eq_ignore_ascii_case("NOERROR") {
        let ip: IpAddr = parts[2].parse().ok()?;
        let ok = match parts[1].to_ascii_uppercase().as_str() {
            "A" => ip.is_ipv4(),
            "AAAA" => ip.is_ipv6(),
            _ => false,
        };
        if ok {
            return Some(ip);
        }
    }
    None
}

fn parse_pattern(p: &str) -> Option<Pattern> {
    if p.len() >= 2 && p.starts_with('/') && p.ends_with('/') {
        let re = &p[1..p.len() - 1];
        if re.is_empty() {
            return None;
        }
        return Some(Pattern::Regex(re.to_string()));
    }

    let plain = !p.contains(['|', '^']);
    let (start, rest) = if let Some(r) = p.strip_prefix("||") {
        (Anchor::Domain, r)
    } else if let Some(r) = p.strip_prefix('|') {
        (Anchor::Exact, r)
    } else {
        (Anchor::None, p)
    };
    let mut body = rest;
    let mut end_anchored = false;
    for suffix in ["^|", "^", "|"] {
        if let Some(b) = body.strip_suffix(suffix) {
            body = b;
            end_anchored = true;
            break;
        }
    }
    let body = body.trim_end_matches('.').to_ascii_lowercase();
    if body.is_empty() || body.contains(['/', ':', '?', '=', '&', '^', '|', ' ']) {
        return None;
    }

    if body.contains('*') {
        if !body.chars().all(|c| c == '*' || is_domain_char(c)) || body.chars().all(|c| c == '*' || c == '.') {
            return None;
        }
        let glob = regex::escape(&body).replace(r"\*", "[a-z0-9._-]*");
        let start_re = match start {
            Anchor::Domain => r"(?:^|\.)",
            Anchor::Exact => "^",
            Anchor::None if plain => "^",
            Anchor::None => "",
        };
        let end_re = if end_anchored || plain { "$" } else { "" };
        return Some(Pattern::Regex(format!("{start_re}{glob}{end_re}")));
    }

    let body = body.trim_start_matches('.').to_string();
    if !is_domain(&body) {
        return None;
    }
    Some(match start {
        Anchor::Domain => Pattern::Subdomains(body),
        Anchor::Exact => Pattern::Exact(body),
        // `example.com^` matches example.com and anything ending in .example.com
        Anchor::None if end_anchored => Pattern::Subdomains(body),
        Anchor::None => Pattern::Exact(body),
    })
}

#[derive(Clone, Copy)]
enum Anchor {
    Domain,
    Exact,
    None,
}

fn is_domain_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_'
}

/// Loose domain check: ASCII letters, digits, `-`, `_`, dots between labels.
pub fn is_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.chars().all(is_domain_char)
        && s.split('.').all(|l| !l.is_empty() && l.len() <= 63)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(line: &str) -> Rule {
        match parse_line(line) {
            Parsed::Rules(mut r) => {
                assert_eq!(r.len(), 1, "{line}");
                r.remove(0)
            }
            other => panic!("{line} -> {other:?}"),
        }
    }

    fn skip(line: &str) -> Skip {
        match parse_line(line) {
            Parsed::Skip(s) => s,
            other => panic!("{line} -> {other:?}"),
        }
    }

    #[test]
    fn hosts_lines() {
        match parse_line("0.0.0.0 ads.example.com Tracker.Example.com # comment") {
            Parsed::Rules(r) => {
                assert_eq!(r.len(), 2);
                assert_eq!(r[1].pattern, Pattern::Exact("tracker.example.com".into()));
                assert_eq!(r[0].action, Action::Block);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(skip("127.0.0.1 localhost"), Skip::Comment);
        let r = one("192.168.1.20 nas.home");
        assert_eq!(r.action, Action::Rewrite(vec!["192.168.1.20".parse().unwrap()]));
        assert_eq!(one("::1 ads.example.com").action, Action::Block);
    }

    #[test]
    fn plain_and_adblock() {
        assert_eq!(one("ads.example.com").pattern, Pattern::Exact("ads.example.com".into()));
        assert_eq!(one("||example.com^").pattern, Pattern::Subdomains("example.com".into()));
        assert_eq!(one("||example.com").pattern, Pattern::Subdomains("example.com".into()));
        assert_eq!(one("|example.com^").pattern, Pattern::Exact("example.com".into()));
        assert_eq!(one("example.com^").pattern, Pattern::Subdomains("example.com".into()));
        let a = one("@@||cdn.example.com^");
        assert_eq!(a.action, Action::Allow);
        assert!(one("||x.com^$important").important);
    }

    #[test]
    fn modifiers() {
        let r = one("||nas.home^$dnsrewrite=192.168.1.20");
        assert_eq!(r.action, Action::Rewrite(vec!["192.168.1.20".parse().unwrap()]));
        let r = one("||nas.home^$dnsrewrite=NOERROR;AAAA;fd00::20");
        assert_eq!(r.action, Action::Rewrite(vec!["fd00::20".parse().unwrap()]));
        let r = one("||game.com^$app=Steam.exe|discord.exe");
        assert_eq!(r.apps, vec!["steam.exe", "discord.exe"]);
        assert_eq!(skip("||example.com^$third-party"), Skip::Unsupported);
        assert_eq!(skip("@@||x.com^$dnsrewrite=1.2.3.4"), Skip::Unsupported);
    }

    #[test]
    fn wildcard_and_regex() {
        assert_eq!(
            one("||ads*.example.com^").pattern,
            Pattern::Regex(r"(?:^|\.)ads[a-z0-9._-]*\.example\.com$".into())
        );
        assert_eq!(one("/^ad[0-9]+\\./").pattern, Pattern::Regex("^ad[0-9]+\\.".into()));
        assert_eq!(one("/ads$/$important").pattern, Pattern::Regex("ads$".into()));
        assert_eq!(one("*.example.com").pattern, Pattern::Regex(r"^[a-z0-9._-]*\.example\.com$".into()));
    }

    #[test]
    fn skipped() {
        assert_eq!(skip(""), Skip::Empty);
        assert_eq!(skip("! Title: list"), Skip::Comment);
        assert_eq!(skip("# comment"), Skip::Comment);
        assert_eq!(skip("[Adblock Plus 2.0]"), Skip::Comment);
        assert_eq!(skip("example.com##.ad-banner"), Skip::Unsupported);
        assert_eq!(skip("##.ad"), Skip::Unsupported);
        assert_eq!(skip("||example.com/ads/banner.js"), Skip::Unsupported);
        assert_eq!(skip("||*^"), Skip::Unsupported);
    }
}

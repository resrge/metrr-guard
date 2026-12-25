//! Load filter lists and measure parse time, memory and lookup speed.
//!
//!     cargo run --release -p metrrguard-engine --example bench -- list1.txt list2.txt

use std::time::Instant;

use metrrguard_engine::{parse_line, EngineBuilder, Parsed, Pattern};

fn rss_mb() -> Option<f64> {
    // Linux only; prints "n/a" elsewhere.
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmRSS:"))?;
    let kb: f64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb / 1024.0)
}

fn fmt_mb(v: Option<f64>) -> String {
    v.map_or("n/a".into(), |m| format!("{m:.1} MB"))
}

fn main() {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    if paths.is_empty() {
        eprintln!("usage: bench <list files...>");
        std::process::exit(2);
    }

    let texts: Vec<(String, String)> = paths
        .iter()
        .map(|p| (p.clone(), std::fs::read_to_string(p).expect("read list")))
        .collect();

    // Sample real domains from the lists to use as "blocked" queries.
    let mut hits = Vec::new();
    for (_, t) in &texts {
        for line in t.lines().step_by(50) {
            if let Parsed::Rules(r) = parse_line(line) {
                if let Pattern::Exact(d) | Pattern::Subdomains(d) = &r[0].pattern {
                    hits.push(format!("x.{d}"));
                }
            }
        }
    }
    let misses: Vec<String> = (0..hits.len().max(1000))
        .map(|i| format!("www.site{i}.example-not-listed.org"))
        .collect();

    let before = rss_mb();
    let t0 = Instant::now();
    let mut b = EngineBuilder::new();
    for (name, text) in &texts {
        let s = b.add_source(name.clone(), false);
        let st = b.add_text(s, text);
        println!("{name}: {st:?}");
    }
    let engine = b.build();
    let load = t0.elapsed();
    drop(texts);
    let after = rss_mb();
    println!("engine: {:?}", engine.stats());
    println!("load + compile: {load:.2?}");
    println!("memory: before {} / after {}", fmt_mb(before), fmt_mb(after));

    for (label, set) in [("listed (blocked)", &hits), ("not listed", &misses)] {
        let rounds = (2_000_000 / set.len().max(1)).max(1);
        let t = Instant::now();
        let mut blocked = 0usize;
        for _ in 0..rounds {
            for q in set.iter() {
                if engine.check(q, None).is_blocked() {
                    blocked += 1;
                }
            }
        }
        let n = rounds * set.len();
        let el = t.elapsed();
        println!(
            "{label}: {n} lookups in {el:.2?} = {:.0} ns/lookup, {:.1}M/s, blocked {:.1}%",
            el.as_nanos() as f64 / n as f64,
            n as f64 / el.as_secs_f64() / 1e6,
            100.0 * blocked as f64 / n as f64
        );
    }
}

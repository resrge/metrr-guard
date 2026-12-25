//! MetrrGuard filter engine.
//!
//! ```
//! use metrrguard_engine::{EngineBuilder, Verdict};
//!
//! let mut b = EngineBuilder::new();
//! let list = b.add_source("Example list", false);
//! b.add_text(list, "||doubleclick.net^\n@@||safe.doubleclick.net^\n");
//! let engine = b.build();
//!
//! assert!(engine.check("ad.doubleclick.net", None).is_blocked());
//! assert_eq!(engine.check("safe.doubleclick.net", None).verdict, Verdict::Allow);
//! ```

mod engine;
pub mod rule;

pub use engine::{
    normalize, Decision, Engine, EngineBuilder, EngineStats, ListStats, MatchKind, Source,
    SourceId, Verdict, MAX_REGEX_RULES,
};
pub use rule::{parse_line, Action, Parsed, Pattern, Rule, Skip};

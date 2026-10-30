use serde::{Deserialize, Serialize};

use crate::config::arg::ArgStyle;

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Subcommand {
    pub name: String,

    /// Override `arg_style` for this subcommand level (inherits parent if `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg_style: Option<ArgStyle>,

    /// Flag-group names to resolve from `Config.flag_groups`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flag_groups: Vec<String>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,

    /// Allowed arguments. May contain:
    ///   - literal strings: "--porcelain", "-n"
    ///   - templates:         "{string}", "{int}", "{any}", "{port}", "{int|string}"
    ///   - inline templates:  "--depth={int}"
    ///
    /// - Patterns are tried in declaration order at each positional token, and one
    ///   pattern may claim several tokens, so order decides which pattern wins a
    ///   token.
    /// - Bare templates are order-independent for the match outcome: a value that
    ///   fails validation is skipped, and the next pattern may claim the same token.
    /// - Anchored patterns are not order-independent: an inline template or a
    ///   template with a literal prefix/suffix that fails validation fails the rule,
    ///   so moving a looser sibling ahead of it can turn a denial into a match.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,

    /// Static args injected after this subcommand name at execution time.
    /// `{name}` / `{name:-default}` placeholders are substituted from match captures.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_args: Vec<String>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subcommands: Vec<Subcommand>,
}

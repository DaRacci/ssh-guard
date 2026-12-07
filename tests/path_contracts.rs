use ssh_guard::config::Config;
use ssh_guard::engine::match_command;
use ssh_guard::errors::{GuardError, MatchFailure};
use std::fs::{create_dir_all, write};
use std::path::Path;

fn argv(tokens: &[String]) -> Vec<String> {
    tokens.to_vec()
}

fn token(s: &str) -> String {
    s.to_string()
}

fn toml_path(path: &Path) -> String {
    path.display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

fn no_match_failures(err: GuardError) -> Vec<MatchFailure> {
    match err {
        GuardError::NoMatch { failures, .. } => failures,
        other => panic!("expected NoMatch, got {other:?}"),
    }
}

fn path_contract_config(root: &Path, args: &str) -> Config {
    toml::from_str(&format!(
        r#"
roots = ["{}"]

[contracts.allowed_path]
type = "path"
root_set = "roots"
must_exist = false

[[rules]]
command = "cmd"
action = {{ type = "noop" }}
args = {args}
"#,
        toml_path(root)
    ))
    .unwrap()
}

#[test]
fn test_inline_flag_in_flags_matches_inline_value() {
    let cfg: Config = toml::from_str(
        r#"
[contracts.lines]
type = "int_range"
min = 1
max = 10

[[rules]]
command = "tail"
action = { type = "noop" }
arg_style = "gnu_long"
flags = ["--lines={lines}"]
"#,
    )
    .unwrap();

    let result = match_command(&cfg, &argv(&[token("tail"), token("--lines=3")]));
    assert!(result.is_ok(), "expected --lines=3 to match: {result:?}");
    let matched = result.unwrap();
    assert_eq!(matched.captures.get("lines").map(String::as_str), Some("3"));
}

#[test]
fn test_inline_flag_in_flags_matches_separate_value() {
    let cfg: Config = toml::from_str(
        r#"
[contracts.lines]
type = "int_range"
min = 1
max = 10

[[rules]]
command = "tail"
action = { type = "noop" }
arg_style = "gnu_long"
flags = ["--lines={lines}"]
"#,
    )
    .unwrap();

    let result = match_command(&cfg, &argv(&[token("tail"), token("--lines"), token("3")]));
    assert!(result.is_ok(), "expected --lines 3 to match: {result:?}");
    let matched = result.unwrap();
    assert_eq!(matched.captures.get("lines").map(String::as_str), Some("3"));
}

#[test]
fn test_escaped_braces_in_flags_match_literally() {
    // TOML literal string: the config value seen by the parser is
    // `--format=\{\{.Names\}\}` (docker-style Go template flag).
    let cfg: Config = toml::from_str(
        r#"
[[rules]]
command = "ps"
action = { type = "noop" }
arg_style = "gnu_long"
flags = ['--format=\{\{.Names\}\}']
"#,
    )
    .unwrap();

    // Escaped braces are literal, so no template/capture is created.
    assert!(
        cfg.validate_semantics().is_ok(),
        "escaped braces should not be treated as a template: {:?}",
        cfg.validate_semantics()
    );

    let result = match_command(&cfg, &argv(&[token("ps"), token("--format={{.Names}}")]));
    assert!(
        result.is_ok(),
        "expected literal-brace flag to match: {result:?}"
    );
}

#[test]
fn test_path_contract_matches_existing_path_with_spaces_in_roots() {
    let root = tempfile::tempdir().unwrap();
    let file_path = root.path().join("hello world.txt");
    write(&file_path, "ok").unwrap();

    let cfg: Config = toml::from_str(&format!(
        r#"
roots = ["{}"]

[contracts.allowed_path]
type = "path"
root_set = "roots"

[[rules]]
command = "cat"
action = {{ type = "noop" }}
args = ["{{allowed_path}}"]
"#,
        toml_path(root.path())
    ))
    .unwrap();

    let result = match_command(
        &cfg,
        &argv(&[token("cat"), file_path.to_string_lossy().to_string()]),
    );
    assert!(result.is_ok(), "expected rooted path to match: {result:?}");
    let matched = result.unwrap();
    assert_eq!(
        matched.captures.get("allowed_path").map(String::as_str),
        Some(file_path.to_string_lossy().as_ref())
    );
}

#[test]
fn test_path_contract_rejects_nonexistent_path_by_default() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("missing.txt");

    let cfg: Config = toml::from_str(&format!(
        r#"
roots = ["{}"]

[contracts.allowed_path]
type = "path"
root_set = "roots"

[[rules]]
command = "cat"
action = {{ type = "noop" }}
args = ["{{allowed_path}}"]
"#,
        toml_path(root.path())
    ))
    .unwrap();

    let failures = no_match_failures(
        match_command(
            &cfg,
            &argv(&[token("cat"), missing.to_string_lossy().to_string()]),
        )
        .unwrap_err(),
    );
    assert!(
        failures
            .iter()
            .any(|f| f.reason.contains("cannot resolve path")),
        "expected canonicalize failure, got {failures:?}"
    );
}

#[test]
fn test_path_contract_allows_nonexistent_path_when_must_exist_false() {
    let root = tempfile::tempdir().unwrap();
    let target_dir = root.path().join("uploads");
    create_dir_all(&target_dir).unwrap();
    let missing = target_dir.join("new file.txt");

    let cfg: Config = toml::from_str(&format!(
        r#"
roots = ["{}"]

[contracts.output_path]
type = "path"
root_set = "roots"
must_exist = false

[[rules]]
command = "write"
action = {{ type = "noop" }}
args = ["{{output_path}}"]
"#,
        toml_path(root.path())
    ))
    .unwrap();

    let result = match_command(
        &cfg,
        &argv(&[token("write"), missing.to_string_lossy().to_string()]),
    );
    assert!(
        result.is_ok(),
        "expected missing path under allowed root to match: {result:?}"
    );
    let matched = result.unwrap();
    assert_eq!(
        matched.captures.get("output_path").map(String::as_str),
        Some(missing.to_string_lossy().as_ref())
    );
}

#[test]
fn test_path_contract_rejects_escape_when_must_exist_false() {
    let root = tempfile::tempdir().unwrap();
    let subdir = root.path().join("uploads");
    create_dir_all(&subdir).unwrap();
    let escaped = subdir.join("..").join("..").join("escape.txt");

    let cfg: Config = toml::from_str(&format!(
        r#"
roots = ["{}"]

[contracts.output_path]
type = "path"
root_set = "roots"
must_exist = false

[[rules]]
command = "write"
action = {{ type = "noop" }}
args = ["{{output_path}}"]
"#,
        toml_path(root.path())
    ))
    .unwrap();

    let failures = no_match_failures(
        match_command(
            &cfg,
            &argv(&[token("write"), escaped.to_string_lossy().to_string()]),
        )
        .unwrap_err(),
    );
    assert!(
        failures
            .iter()
            .any(|f| f.reason.contains("not within any allowed root")),
        "expected root escape rejection, got {failures:?}"
    );
}

#[test]
fn test_path_contract_rejects_broken_symlink_prefix_when_must_exist_false() {
    let root = tempfile::tempdir().unwrap();
    let broken_target = root
        .path()
        .join("..")
        .join("outside")
        .join("missing-target");
    let link_path = root.path().join("broken-link");
    std::os::unix::fs::symlink(&broken_target, &link_path).unwrap();
    let escaped = link_path.join("..").join("evil.txt");

    let cfg: Config = toml::from_str(&format!(
        r#"
roots = ["{}"]

[contracts.output_path]
type = "path"
root_set = "roots"
must_exist = false

[[rules]]
command = "write"
action = {{ type = "noop" }}
args = ["{{output_path}}"]
"#,
        toml_path(root.path())
    ))
    .unwrap();

    let failures = no_match_failures(
        match_command(
            &cfg,
            &argv(&[token("write"), escaped.to_string_lossy().to_string()]),
        )
        .unwrap_err(),
    );
    assert!(
        failures
            .iter()
            .any(|f| f.reason.contains("cannot resolve path")),
        "expected broken symlink rejection, got {failures:?}"
    );
}

#[test]
fn test_path_contract_unknown_root_set_fails_semantic_validation() {
    let cfg: Config = toml::from_str(
        r#"
[contracts.allowed_path]
type = "path"
root_set = "missing"

[[rules]]
command = "cat"
action = { type = "noop" }
args = ["{allowed_path}"]
"#,
    )
    .unwrap();

    let err = cfg.validate_semantics().unwrap_err().to_string();
    assert!(err.contains("unknown root set 'missing'"), "got: {err}");
}

#[test]
fn test_profile_path_contract_with_profile_root_set_passes_validation() {
    let cfg: Config = toml::from_str(
        r#"
[[rules]]
command = "help"
action = { type = "noop" }

[profiles.deploy]
users = ["deploy"]

[profiles.deploy.root_sets]
release = ["/srv/app/releases"]

[profiles.deploy.contracts.release_path]
type = "path"
root_set = "release"

[[profiles.deploy.rules]]
command = "show-release"
action = { type = "noop" }
args = ["{release_path}"]
"#,
    )
    .unwrap();

    let result = cfg.validate_semantics();
    assert!(result.is_ok(), "expected Ok, got: {result:?}");
}

#[test]
fn test_path_contract_pattern_order_does_not_change_match() {
    let root = tempfile::tempdir().unwrap();
    let valid = root.path().join("valid");
    let valid_token = valid.to_string_lossy().to_string();
    let tokens = &[token("cmd"), token(&valid_token), token("foo")];

    let path_first = path_contract_config(root.path(), r#"["{p:allowed_path}", "{string}"]"#);
    let matched = match_command(&path_first, &argv(tokens));
    assert!(
        matched.is_ok(),
        "path-first patterns should match a token set both patterns accept: {matched:?}"
    );
    let matched = matched.unwrap();
    assert_eq!(
        matched.captures.get("p").map(String::as_str),
        Some(valid_token.as_str()),
        "path-first should capture the path under 'p'"
    );
    assert_eq!(
        matched.captures.get("arg_0").map(String::as_str),
        Some("foo"),
        "path-first should capture the bare string positionally"
    );

    // `{string}` claims the first token when declared first, so only the match
    // outcome is compared across orders here; the captures the widening admits
    // are pinned in test_path_contract_mixed_list_admits_out_of_root_token_in_both_orders.
    let string_first = path_contract_config(root.path(), r#"["{string}", "{p:allowed_path}"]"#);
    let matched = match_command(&string_first, &argv(tokens));
    assert!(
        matched.is_ok(),
        "string-first patterns should match the same tokens: {matched:?}"
    );
}

#[test]
fn test_path_contract_mixed_list_admits_out_of_root_token_in_both_orders() {
    let root = tempfile::tempdir().unwrap();
    let outside = &[token("cmd"), token("/etc/passwd"), token("foo")];

    // A mixed list where `{string}` can claim the token the path contract rejects.
    // Backtracking from a bare template lets the walk accept the command in either
    // order, capturing the out-of-root token as `arg_0`; the contract never claims
    // it. Path-first was a denial before that backtrack landed, so this pins the
    // accepted set this change widens: if the rejection ever sticks again, the
    // contract behaviour changed and this test must be updated deliberately.
    for patterns in [
        r#"["{p:allowed_path}", "{string}"]"#,
        r#"["{string}", "{p:allowed_path}"]"#,
    ] {
        let cfg = path_contract_config(root.path(), patterns);
        let matched = match_command(&cfg, &argv(outside)).unwrap_or_else(|err| {
            panic!("{patterns} should accept a token the contract rejects: {err:?}")
        });
        assert_eq!(
            matched.captures.get("arg_0").map(String::as_str),
            Some("/etc/passwd"),
            "{patterns}: `{{string}}` should claim the out-of-root token"
        );
        assert_eq!(
            matched.captures.get("arg_1").map(String::as_str),
            Some("foo"),
            "{patterns}: the remaining token should be captured positionally"
        );
        assert!(
            !matched.captures.contains_key("p"),
            "{patterns}: the path contract must not claim the out-of-root token"
        );
    }
}

#[test]
fn test_path_contract_patterns_match_in_any_argument_position() {
    let root = tempfile::tempdir().unwrap();
    let valid = root.path().join("valid");
    let valid_token = valid.to_string_lossy().to_string();

    let cfg = path_contract_config(root.path(), r#"["{p:allowed_path}", "{string}"]"#);
    let result = match_command(
        &cfg,
        &argv(&[token("cmd"), token("foo"), token(&valid_token)]),
    );
    assert!(
        result.is_ok(),
        "path pattern should match the second positional too: {result:?}"
    );
    let matched = result.unwrap();
    assert_eq!(
        matched.captures.get("p").map(String::as_str),
        Some(valid_token.as_str())
    );
    assert_eq!(
        matched.captures.get("arg_0").map(String::as_str),
        Some("foo")
    );
}

#[test]
fn test_path_contract_single_pattern_still_denies_outside_root() {
    let root = tempfile::tempdir().unwrap();
    let cfg = path_contract_config(root.path(), r#"["{p:allowed_path}"]"#);

    let failures = no_match_failures(
        match_command(&cfg, &argv(&[token("cmd"), token("foo"), token("bar")])).unwrap_err(),
    );
    assert!(
        failures
            .iter()
            .any(|f| f.reason.contains("not within any allowed root")),
        "expected root escape rejection, got {failures:?}"
    );
}

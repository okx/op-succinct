//! Enforcing coverage test: every in-scope service entrypoint must invoke the
//! shared startup config resolver (`init_startup_config`) before it first reads
//! configuration from the environment. A new in-scope binary that omits the call,
//! or orders it after its first `from_env(`, fails this test. This is a
//! filesystem scan — it needs no build of the binaries and stays correct as new
//! entrypoints are added. zkVM guest programs and test binaries are out of scope.
//!
//! Config reads may live in helper functions of the same file (upstream factors
//! `L1BlockSelectionConfig::from_env()` into helpers such as `update_fdg_config`).
//! For those, every call to the helper from `main` must come after the resolver call;
//! a helper that reads config and is called before the resolver fails the test.

// In-scope resolver-consuming bin dirs (workspace-root-relative); zkVM guests + tests/* excluded.
const IN_SCOPE_BIN_DIRS: &[&str] =
    &["validity/bin", "fault-proof/bin", "scripts/prove/bin", "scripts/utils/bin"];

/// Byte range of the body of `fn main` (from its signature to the end of the file or the next
/// top-level item after it).
fn main_body(src: &str) -> Option<std::ops::Range<usize>> {
    let start = src.find("async fn main(").or_else(|| src.find("fn main("))?;
    let end = src[start..].find("\n}\n").map(|i| start + i + 3).unwrap_or(src.len());
    Some(start..end)
}

/// Name of the nearest top-level-looking `fn` declared before `pos`.
fn enclosing_fn_name(src: &str, pos: usize) -> Option<&str> {
    let decl = src[..pos].rfind("fn ")?;
    let rest = &src[decl + 3..];
    let name_end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_'))?;
    Some(&rest[..name_end])
}

fn check_entrypoint(p: &std::path::Path, src: &str) {
    let main = main_body(src).unwrap_or_else(|| panic!("{p:?} has no fn main"));
    let call = src
        .find("init_startup_config")
        .unwrap_or_else(|| panic!("{p:?} missing init_startup_config"));
    assert!(main.contains(&call), "{p:?}: init_startup_config must be called from main");

    for (read, _) in src.match_indices("from_env(") {
        if main.contains(&read) {
            assert!(call < read, "{p:?}: startup resolver must precede first from_env(");
            continue;
        }
        // Config read inside a helper fn: every call from main must follow the resolver.
        let helper = enclosing_fn_name(src, read)
            .unwrap_or_else(|| panic!("{p:?}: from_env( outside any fn"));
        let needle = format!("{helper}(");
        for (use_site, _) in src[main.clone()].match_indices(&needle) {
            assert!(
                call < main.start + use_site,
                "{p:?}: `{helper}` reads config and is called before the startup resolver"
            );
        }
    }
}

#[test]
fn every_in_scope_entrypoint_calls_startup_resolver_before_first_config_read() {
    let ws = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."); // utils/config-kms -> repo root
    let mut checked = 0;
    for dir in IN_SCOPE_BIN_DIRS {
        for entry in std::fs::read_dir(ws.join(dir)).expect("bin dir exists") {
            let p = entry.unwrap().path();
            if p.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let src = std::fs::read_to_string(&p).unwrap();
            check_entrypoint(&p, &src);
            checked += 1;
        }
    }
    assert_eq!(checked, 14, "expected 14 in-scope entrypoints");
}

#[test]
fn helper_config_read_called_before_resolver_is_rejected() {
    let bad = "fn read() { L1BlockSelectionConfig::from_env(); }\n\
               async fn main() {\n    read();\n    op_succinct_config_kms::init_startup_config();\n}\n";
    let result = std::panic::catch_unwind(|| check_entrypoint(std::path::Path::new("bad.rs"), bad));
    assert!(result.is_err(), "helper read before the resolver must fail the guard");

    let good = "fn read() { L1BlockSelectionConfig::from_env(); }\n\
                async fn main() {\n    op_succinct_config_kms::init_startup_config();\n    read();\n}\n";
    check_entrypoint(std::path::Path::new("good.rs"), good);
}

#[test]
fn direct_config_read_before_resolver_is_rejected() {
    let bad = "async fn main() {\n    let c = Config::from_env();\n    \
               op_succinct_config_kms::init_startup_config();\n}\n";
    let result = std::panic::catch_unwind(|| check_entrypoint(std::path::Path::new("bad.rs"), bad));
    assert!(result.is_err(), "direct read before the resolver must fail the guard");
}

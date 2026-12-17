//! VerifiedMark Core v0.1 (`Scenario` clock control, `Simulate` pre-state & bounds) parser and conformance tests.

use std::fs;
use std::path::Path;

use plimsoll_core::spec::parse_document;

#[test]
fn parses_core_clock_scenario_and_simulate_prestate() {
    let spec_md = r#"# Sessions/TokenCache

## Permissions
- Only: `alloc, db, fs, http, io, clock, rng`

## Behavior

### `validate_session(token: bytes) -> bytes`

#### Scenario: token expires after advancing virtual clock
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `db["sess:tok1"] = '{"expires":"2026-01-01T00:05:00Z"}'`
- Given `fs["cache/revoked.txt"] is absent`
- Given `http GET "https://auth.test/check/tok1" -> timeout`
- When `validate_session("tok1")`
- Then `returns == "valid"`
- Then `stdout contains "tok1"`
- When `advance_clock(6m)`
- When `validate_session("tok1")`
- Then `returns == "expired"`

#### Simulate (10 seeds, seed_start: 100)
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `db["sess:tok1"] = '{"expires":"2026-01-01T00:05:00Z"}'`
- `validate_session("tok1") == "valid"`
"#;

    let res = parse_document(spec_md, Some("TokenCache.rs.v.md"));
    assert!(res.passed(), "diagnostics: {:?}", res.diagnostics);
    let doc = res.spec.expect("valid Core spec");
    assert_eq!(doc.functions.len(), 1);
    let func = &doc.functions[0];
    assert_eq!(func.scenarios.len(), 1);
    assert_eq!(func.scenarios[0].steps.len(), 10);
    assert_eq!(func.simulate.len(), 1);
    assert_eq!(func.simulate[0].seeds, 10);
    assert_eq!(func.simulate[0].seed_start, 100);
    assert_eq!(func.simulate[0].given.len(), 2);
    assert_eq!(
        func.simulate[0].properties,
        vec![r#"validate_session("tok1") == "valid""#.to_string()]
    );
}

#[test]
fn rejects_invalid_simulate_headers_prestate_and_core_faults() {
    let invalid_cases = [
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (0 seeds)\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (10001 seeds)\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (5 seeds, seed_start: 9223372036854775807)\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (5 seeds, bogus: 1)\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (5 seeds)\n- Given `clock = \"2026-01-01T00:00:00Z\"`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (5 seeds)\n- Given `seed = 42`\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (5 seeds)\n- `f()`\n- Given `clock = \"2026-01-01T00:00:00Z\"`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (5 seeds)\n- Fault `http fail_rate = 0.1`\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Scenario: bad\n- Fault `fs disk_full = true`\n- When `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (1 seed)\n- f()\n",
    ];

    for bad in invalid_cases {
        let res = parse_document(bad, None);
        assert!(!res.passed(), "expected parse error for:\n{bad}");
    }
}

#[test]
fn sibling_verifiedmark_conformance_corpus_matches_when_present() {
    let sibling = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../verifiedmark/conformance");
    if !sibling.join("valid").is_dir() || !sibling.join("invalid").is_dir() {
        return;
    }

    for entry in fs::read_dir(sibling.join("valid")).expect("read valid") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|s| s.to_str()) == Some("md") {
            let text = fs::read_to_string(&path).expect("read fixture");
            let res = parse_document(&text, path.to_str());
            assert!(
                res.passed(),
                "valid Core fixture failed ({}): {:?}",
                path.display(),
                res.diagnostics
            );
        }
    }

    for entry in fs::read_dir(sibling.join("invalid")).expect("read invalid") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|s| s.to_str()) == Some("md") {
            let text = fs::read_to_string(&path).expect("read fixture");
            let res = parse_document(&text, path.to_str());
            assert!(
                !res.passed(),
                "invalid Core fixture unexpectedly passed: {}",
                path.display()
            );
        }
    }

    for entry in fs::read_dir(sibling.join("profiles/rust")).expect("read rust profile") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|s| s.to_str()) == Some("md") {
            let text = fs::read_to_string(&path).expect("read fixture");
            let res = parse_document(&text, path.to_str());
            assert!(
                res.passed(),
                "Rust profile fixture failed ({}): {:?}",
                path.display(),
                res.diagnostics
            );
        }
    }
}

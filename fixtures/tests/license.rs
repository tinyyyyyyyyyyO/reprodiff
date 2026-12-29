//! License gate unit tests, including the ADR 0001 examples.

use reprodiff_fixtures::license::{audit_metadata, expression_allowed};

#[test]
fn allow_list_cases_from_adr_0001() {
    for ok in [
        "MIT",
        "Apache-2.0",
        "MIT OR Apache-2.0",
        "MIT/Apache-2.0",
        "Apache-2.0 WITH LLVM-exception",
        "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
        "BSD-3-Clause AND BSD-2-Clause",
        "0BSD OR MIT OR Apache-2.0",
        "MIT OR Zlib OR Apache-2.0",
        "CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception",
        "Unlicense OR MIT",
        "(MIT OR Apache-2.0) AND Unicode-3.0",
        "MIT OR Apache-2.0 OR LGPL-2.1-or-later",
        "ISC",
        "BSL-1.0",
        "MIT-0",
    ] {
        assert!(expression_allowed(ok), "{ok} should pass");
    }
    for bad in [
        "GPL-3.0",
        "GPL-2.0-only",
        "AGPL-3.0",
        "LGPL-2.1-only",
        "LGPL-3.0-or-later",
        "MPL-2.0",
        "MIT AND GPL-3.0",
        "GPL-3.0 OR LGPL-2.1",
        "Unknown-License",
        "",
        "MIT OR",
        "(MIT",
    ] {
        assert!(!expression_allowed(bad), "{bad:?} should fail");
    }
}

#[test]
fn metadata_audit_flags_bad_and_missing_licenses() {
    let json = r#"{
      "packages": [
        {"name": "good", "version": "1.0.0", "id": "good 1.0.0", "license": "MIT OR Apache-2.0"},
        {"name": "copyleft", "version": "1.0.0", "id": "copyleft 1.0.0", "license": "GPL-3.0-only"},
        {"name": "nolicense", "version": "0.1.0", "id": "nolicense 0.1.0", "license": null},
        {"name": "own", "version": "0.1.0", "id": "own 0.1.0", "license": null}
      ],
      "workspace_members": ["own 0.1.0"]
    }"#;
    let pkgs = audit_metadata(json).unwrap();
    let verdict = |n: &str| pkgs.iter().find(|p| p.name == n).unwrap().allowed;
    assert!(verdict("good"));
    assert!(!verdict("copyleft"));
    assert!(!verdict("nolicense"));
    assert!(verdict("own"));
}

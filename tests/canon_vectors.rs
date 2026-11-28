use eg_ledger::canon::{Canon, CanonError, canonicalize};
use std::fs;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/canon/");

const JCS_VALID: [&str; 9] = [
    "non-ascii-path",
    "emoji",
    "1e20",
    "neg-zero",
    "surrogate-pair",
    "escaped-slash",
    "control-chars",
    "empty-object",
    "nested-arrays",
];

const PYJSON_VALID: [&str; 10] = [
    "non-ascii-path",
    "emoji",
    "1e20",
    "neg-zero",
    "surrogate-pair",
    "escaped-slash",
    "control-chars",
    "empty-object",
    "nested-arrays",
    "large-integer",
];

fn input(name: &str) -> Vec<u8> {
    fs::read(format!("{ROOT}{name}.input")).unwrap()
}

fn expected(name: &str, ext: &str) -> Vec<u8> {
    fs::read(format!("{ROOT}{name}.{ext}")).unwrap()
}

#[test]
fn jcs_golden_vectors() {
    for name in JCS_VALID {
        assert_eq!(
            canonicalize(&input(name), Canon::Jcs).unwrap(),
            expected(name, "jcs"),
            "{name}"
        );
    }
}

#[test]
fn jcs_rejects_large_integer() {
    assert_eq!(
        canonicalize(&input("large-integer"), Canon::Jcs),
        Err(CanonError::InexactNumber)
    );
}

#[test]
fn pyjson_golden_vectors() {
    for name in PYJSON_VALID {
        assert_eq!(
            canonicalize(&input(name), Canon::PyJson).unwrap(),
            expected(name, "pyjson"),
            "{name}"
        );
    }
}

#[test]
fn vector_set_is_frozen() {
    let mut names: Vec<String> = fs::read_dir(ROOT)
        .unwrap()
        .filter_map(|entry| {
            entry
                .unwrap()
                .file_name()
                .into_string()
                .unwrap()
                .strip_suffix(".input")
                .map(str::to_owned)
        })
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "1e20",
            "control-chars",
            "duplicate-keys",
            "emoji",
            "empty-object",
            "escaped-slash",
            "invalid-nan",
            "large-integer",
            "neg-zero",
            "nested-arrays",
            "non-ascii-path",
            "surrogate-pair",
        ]
    );
}

#[test]
fn rejects_duplicate_keys() {
    for mode in [Canon::Jcs, Canon::PyJson] {
        assert_eq!(
            canonicalize(&input("duplicate-keys"), mode),
            Err(CanonError::DuplicateKey)
        );
    }
}

#[test]
fn rejects_invalid_nan() {
    for mode in [Canon::Jcs, Canon::PyJson] {
        assert_eq!(
            canonicalize(&input("invalid-nan"), mode),
            Err(CanonError::InvalidJson)
        );
    }
}

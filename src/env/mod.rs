use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};

pub fn is_scrubbed(name: impl AsRef<OsStr>) -> bool {
    let name = name.as_ref();
    if name == "PATH" || name == "HOME" {
        return false;
    }
    let name = name.to_string_lossy();
    name.starts_with("EG_")
        || name.starts_with("EG_LEDGER_")
        || name.starts_with("EPISTEMIC_GUARD_")
}

pub fn scrub<I, K, V>(vars: I) -> BTreeMap<OsString, OsString>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<OsString>,
    V: Into<OsString>,
{
    vars.into_iter()
        .map(|(name, value)| (name.into(), value.into()))
        .filter(|(name, _)| !is_scrubbed(name))
        .collect()
}

pub fn child_env() -> BTreeMap<OsString, OsString> {
    scrub(std::env::vars_os())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn removes_only_guarded_prefixes() {
        let vars = vec![
            (OsString::from("EG_TEST_SECRET"), OsString::from("x")),
            (OsString::from("EG_LEDGER_TEST"), OsString::from("x")),
            (OsString::from("EPISTEMIC_GUARD_TEST"), OsString::from("x")),
            (OsString::from("PATH"), OsString::from("/usr/bin")),
            (OsString::from("HOME"), OsString::from("/home/u")),
            (OsString::from("EGGS"), OsString::from("x")),
            (OsString::from("MY_EG_TEST"), OsString::from("x")),
        ];
        let scrubbed = scrub(vars);
        let value = |name: &str| scrubbed.get(OsStr::new(name));
        assert!(value("EG_TEST_SECRET").is_none());
        assert!(value("EG_LEDGER_TEST").is_none());
        assert!(value("EPISTEMIC_GUARD_TEST").is_none());
        assert_eq!(value("PATH").unwrap(), "/usr/bin");
        assert_eq!(value("HOME").unwrap(), "/home/u");
        assert_eq!(value("EGGS").unwrap(), "x");
        assert_eq!(value("MY_EG_TEST").unwrap(), "x");
    }

    #[test]
    fn recognises_each_prefix() {
        assert!(is_scrubbed("EG_"));
        assert!(is_scrubbed("EG_LEDGER_"));
        assert!(is_scrubbed("EPISTEMIC_GUARD_"));
        assert!(!is_scrubbed("PATH"));
        assert!(!is_scrubbed("EG"));
    }
}

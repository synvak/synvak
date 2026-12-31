//! Signal IDs are permanent: this list may only grow (ADR-0009 §1,
//! ADR-0018 §5).

use synvak_core::analyzers::signals::{
    SVK_AUTORUN_MATCH, SVK_CASE_COLLISION, SVK_CONFIG_EXPIRY, SVK_CONFIG_TAMPER, SVK_DUPLICATE_KEY,
    SVK_GITATTRIBUTES_EVASION, SVK_SENSITIVE_FILENAME, SVK_SUSPICIOUS_MODE, SVK_SYMLINK_ANOMALY,
    SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY,
};
use synvak_core::explain::SIGNALS;

/// Every built-in `signals.rs` constant pinned to its permanent ID. Appending
/// a new pair is the only allowed edit.
const FROZEN_BUILTIN_SIGNAL_IDS: &[(&str, &str)] = &[
    (SVK_AUTORUN_MATCH, "SVK1001"), // also ADR-0009 §1, ADR-0011
    (SVK_DUPLICATE_KEY, "SVK5001"),
    (SVK_CASE_COLLISION, "SVK5002"),
    (SVK_SYMLINK_ANOMALY, "SVK5003"),
    (SVK_SUSPICIOUS_MODE, "SVK5004"),
    (SVK_SENSITIVE_FILENAME, "SVK5005"),
    (SVK_GITATTRIBUTES_EVASION, "SVK5006"),
    (SVK_UNANALYZED_FILE, "SVK9002"), // also ADR-0016
    (SVK_UNANALYZED_TREE_ENTRY, "SVK9003"),
    (SVK_CONFIG_TAMPER, "SVK9004"),
    (SVK_CONFIG_EXPIRY, "SVK9005"),
];

/// ADR-documented IDs that no built-in constant emits yet. `SVK9999` is the
/// range upper bound, not an allocated signal.
const FROZEN_ADR_SIGNAL_IDS: &[&str] = &[
    "SVK5007", // ADR-0016
    "SVK9001", // ADR-0009 §2
];

#[test]
fn frozen_signal_ids_never_disappear() {
    let mut builtin_ids: Vec<&str> = Vec::with_capacity(FROZEN_BUILTIN_SIGNAL_IDS.len());
    for &(constant, frozen) in FROZEN_BUILTIN_SIGNAL_IDS {
        assert_eq!(
            constant, frozen,
            "constant {constant} was moved or renumbered from {frozen}"
        );
        assert!(
            !builtin_ids.contains(&constant),
            "duplicate built-in signal id {constant}"
        );
        builtin_ids.push(constant);
    }

    let mut all_ids = builtin_ids.clone();
    for &id in FROZEN_ADR_SIGNAL_IDS {
        assert!(
            !builtin_ids.contains(&id),
            "{id} is now built-in; remove it from FROZEN_ADR_SIGNAL_IDS"
        );
        all_ids.push(id);
    }
    all_ids.sort_unstable();
    for pair in all_ids.windows(2) {
        assert!(
            pair[0] < pair[1],
            "frozen list must be unique: {} then {}",
            pair[0],
            pair[1]
        );
    }

    assert_eq!(
        builtin_ids.len(),
        SIGNALS.len(),
        "built-in constants and explain::SIGNALS differ"
    );
    for signal in SIGNALS {
        assert!(
            builtin_ids.contains(&signal.id),
            "{} is emitted but missing from FROZEN_BUILTIN_SIGNAL_IDS",
            signal.id
        );
    }
}

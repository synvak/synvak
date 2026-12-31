//! Signal IDs are permanent: this list may only grow (ADR-0009 §1,
//! ADR-0018 §5).

use synvak_core::analyzers::signals::{
    SVK_AUTORUN_MATCH, SVK_CASE_COLLISION, SVK_CONFIG_EXPIRY, SVK_CONFIG_TAMPER, SVK_DUPLICATE_KEY,
    SVK_GITATTRIBUTES_EVASION, SVK_SENSITIVE_FILENAME, SVK_SUSPICIOUS_MODE, SVK_SYMLINK_ANOMALY,
    SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY,
};
use synvak_core::explain::SIGNALS;

/// Every ID ever emitted or documented, in order. Appending a new ID is the
/// only allowed edit.
const FROZEN_SIGNAL_IDS: &[&str] = &[
    "SVK1001", // built-in; also ADR-0009 §1, ADR-0011
    "SVK5001", // built-in
    "SVK5002", // built-in
    "SVK5003", // built-in
    "SVK5004", // built-in
    "SVK5005", // built-in
    "SVK5006", // built-in
    "SVK5007", // ADR-0016 (reserved; not emitted yet)
    "SVK9001", // ADR-0009 §2 (reserved; not emitted yet)
    "SVK9002", // built-in; also ADR-0016
    "SVK9003", // built-in
    "SVK9004", // built-in
    "SVK9005", // built-in
    "SVK9999", // ADR-0009 §1 (range upper bound)
];

/// ADR-documented IDs that no built-in constant emits yet.
const ADR_DOCUMENTED_ONLY: &[&str] = &[
    "SVK5007", // ADR-0016
    "SVK9001", // ADR-0009 §2
    "SVK9999", // ADR-0009 §1
];

#[test]
fn frozen_signal_ids_never_disappear() {
    for pair in FROZEN_SIGNAL_IDS.windows(2) {
        assert!(
            pair[0] < pair[1],
            "frozen list must be sorted and unique: {} then {}",
            pair[0],
            pair[1]
        );
    }

    let builtins = [
        SVK_AUTORUN_MATCH,
        SVK_DUPLICATE_KEY,
        SVK_CASE_COLLISION,
        SVK_SYMLINK_ANOMALY,
        SVK_SUSPICIOUS_MODE,
        SVK_SENSITIVE_FILENAME,
        SVK_GITATTRIBUTES_EVASION,
        SVK_UNANALYZED_FILE,
        SVK_UNANALYZED_TREE_ENTRY,
        SVK_CONFIG_TAMPER,
        SVK_CONFIG_EXPIRY,
    ];

    for id in FROZEN_SIGNAL_IDS {
        assert!(
            builtins.contains(id) || ADR_DOCUMENTED_ONLY.contains(id),
            "{id} disappeared; signal IDs are never deleted or reused"
        );
    }
    for id in builtins {
        assert!(
            FROZEN_SIGNAL_IDS.contains(&id),
            "{id} is new; append it to FROZEN_SIGNAL_IDS"
        );
    }
    for signal in SIGNALS {
        assert!(
            FROZEN_SIGNAL_IDS.contains(&signal.id),
            "{} is new; append it to FROZEN_SIGNAL_IDS",
            signal.id
        );
    }
}

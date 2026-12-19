//! Strict `YYYY-MM-DD` expiry date parsing and UTC day math (zero deps, ADR-0006/0007).

use std::collections::BTreeSet;

use crate::analyzers::signals::{SVK_CONFIG_EXPIRY, simple_finding};
use crate::finding::{Finding, Severity};
use crate::path::RepoPath;

use super::{CONFIG_FILENAME, ConfigError, IgnoreRule};

/// Seconds per UTC calendar day.
const SECS_PER_DAY: i64 = 86_400;

/// Maximum days into the future a suppression `expires` date may be from `ref_time` (ADR-0007 §3).
pub const MAX_EXPIRY_DAYS: i64 = 365;

/// Validated proleptic Gregorian calendar date (`0001-01-01`..=`9999-12-31`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExpiryDate {
    raw: String,
    days_since_epoch: i64,
}

/// Evaluation result of an `[[ignore]]` rule's optional `expires` constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExpiryStatus {
    /// Active (no `expires`, or `0 <= expires_day - ref_day <= MAX_EXPIRY_DAYS`).
    Active,
    /// `expires` is strictly before `ref_day` (UTC).
    Expired,
    /// `expires` is more than [`MAX_EXPIRY_DAYS`] days after `ref_day` (or overflows).
    OverCap,
    /// Rule specifies `expires`, but no `base` commit committer date was available.
    MissingRefTime,
}

impl ExpiryDate {
    pub(crate) fn parse(raw: &str) -> Result<Self, ConfigError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return Err(ConfigError::InvalidExpiry);
        }
        let year = parse_digits(&bytes[0..4])?;
        let month =
            u8::try_from(parse_digits(&bytes[5..7])?).map_err(|_| ConfigError::InvalidExpiry)?;
        let day =
            u8::try_from(parse_digits(&bytes[8..10])?).map_err(|_| ConfigError::InvalidExpiry)?;
        if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
            return Err(ConfigError::InvalidExpiry);
        }
        if day < 1 || day > days_in_month(year, month) {
            return Err(ConfigError::InvalidExpiry);
        }
        Ok(Self {
            raw: raw.to_owned(),
            days_since_epoch: days_from_civil(i64::from(year), month, day),
        })
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.raw
    }

    pub(crate) fn evaluate(&self, ref_time: Option<i64>) -> ExpiryStatus {
        let Some(secs) = ref_time else {
            return ExpiryStatus::MissingRefTime;
        };
        let ref_day = secs.div_euclid(SECS_PER_DAY);
        let Some(delta) = self.days_since_epoch.checked_sub(ref_day) else {
            return ExpiryStatus::OverCap;
        };
        if delta < 0 {
            ExpiryStatus::Expired
        } else if delta > MAX_EXPIRY_DAYS {
            ExpiryStatus::OverCap
        } else {
            ExpiryStatus::Active
        }
    }
}

/// Emits deduplicated `SVK9005` (`Medium`) findings for every rule whose
/// `expires` date is expired, over-cap, or unverifiable without `ref_time`.
pub(crate) fn config_expiry_findings(
    rules: &[IgnoreRule],
    ref_time: Option<i64>,
) -> BTreeSet<Finding> {
    let mut findings = BTreeSet::new();
    let Ok(path) = RepoPath::new(CONFIG_FILENAME.as_bytes().to_vec()) else {
        return findings;
    };
    for rule in rules {
        let msg = match rule.expiry_status(ref_time) {
            ExpiryStatus::Active => continue,
            ExpiryStatus::Expired => "synvak.toml ignore rule has expired and was not applied",
            ExpiryStatus::OverCap => {
                "synvak.toml ignore rule expires more than 365 days from base commit and was not applied"
            }
            ExpiryStatus::MissingRefTime => {
                "synvak.toml ignore rule with expires was not applied without a base commit date"
            }
        };
        findings.insert(simple_finding(
            Severity::Medium,
            SVK_CONFIG_EXPIRY,
            path.clone(),
            msg,
        ));
    }
    findings
}

fn parse_digits(slice: &[u8]) -> Result<u32, ConfigError> {
    let mut value = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return Err(ConfigError::InvalidExpiry);
        }
        value = value * 10 + u32::from(b - b'0');
    }
    Ok(value)
}

const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Converts a proleptic Gregorian calendar date to days since 1970-01-01
/// (Howard Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

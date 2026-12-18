//! Cross-platform, read-only SMART health.
//!
//! [`read_smart_health`] asks `smartctl` (smartmontools, available on macOS, Linux and
//! Windows) for the drive's health verdict and error counters, and falls back to what
//! the operating system exposes without it:
//!
//! - Linux: drive temperature from `hwmon` in sysfs (`/sys/block/<dev>/device/...`);
//! - macOS: `diskutil info -plist` (`SMARTStatus`);
//! - Windows: PowerShell `Get-PhysicalDisk` / `Get-StorageReliabilityCounter`.
//!
//! Nothing here writes to the drive or starts a self-test. Missing tools, missing
//! privileges and unsupported bridges all yield [`SmartStatus::Unknown`]. Commands are
//! run without a shell, with a timeout, and device names are validated first.
//!
//! Any sign of media damage (reallocated, pending or uncorrectable sectors, NVMe media
//! errors, a failed health check) sets [`SmartHealth::recommend_image_first`]: every
//! extra pass over a failing drive risks losing more data, so it should be imaged once
//! and the image scanned instead.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Overall drive health.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmartStatus {
    /// The drive passes its health check and reports no media errors.
    Healthy,
    /// The drive works but reports media damage or heavy wear.
    Warning,
    /// The drive reports that it is failing.
    Failing,
    /// No SMART data could be read.
    #[default]
    Unknown,
}

/// SMART health of one drive, as shown before a scan.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SmartHealth {
    /// Overall verdict.
    pub status: SmartStatus,
    /// `true` when the drive should be imaged before it is scanned (status
    /// [`SmartStatus::Warning`] or [`SmartStatus::Failing`]).
    pub recommend_image_first: bool,
    /// Current temperature in °C.
    pub temperature_c: Option<i32>,
    /// Power-on hours.
    pub power_on_hours: Option<u64>,
    /// Reallocated sectors (ATA attribute 5, SCSI grown defects).
    pub reallocated_sectors: Option<u64>,
    /// Sectors waiting to be remapped after a failed read (ATA attribute 197).
    pub pending_sectors: Option<u64>,
    /// Uncorrectable sectors or errors (ATA attributes 198/187, SCSI and Windows
    /// uncorrected error counters).
    pub uncorrectable_sectors: Option<u64>,
    /// NVMe media and data integrity errors.
    pub nvme_media_errors: Option<u64>,
    /// NVMe "percentage used" endurance estimate (or the SSD wear the OS reports).
    pub nvme_wear_pct: Option<u8>,
    /// `true` when the drive is identified as Shingled Magnetic Recording (DM-SMR or
    /// HM-SMR), where drive-managed TRIM/garbage collection may discard deleted sectors
    /// similarly to an SSD.
    #[serde(default)]
    pub is_smr: bool,
    /// Explanation of why the drive was identified as SMR (known model family, ZAC/ZBC
    /// zoning mode, or ATA TRIM reported on a rotational HDD).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smr_reason: Option<String>,
    /// One-sentence explanation for the user.
    pub summary: String,
}

impl SmartHealth {
    /// Enriches `self` with SMR detection using `model` if SMR was not already detected
    /// from SMART telemetry.
    pub fn enrich_smr(&mut self, model: &str) {
        if !self.is_smr {
            if let Some(reason) = detect_smr_model(model, Some(self)) {
                self.is_smr = true;
                self.smr_reason = Some(reason);
            }
        }
    }
}

/// Checks whether a token matches `<prefix><1+ digits><suffix>` (e.g. `ST1000LM035` or
/// `WD40NDZW`).
fn matches_numbered_family(upper: &str, prefix: &str, suffix: &str) -> bool {
    for tok in upper.split(|c: char| !c.is_ascii_alphanumeric()) {
        if let Some(rest) = tok.strip_prefix(prefix) {
            if let Some(mid) = rest.strip_suffix(suffix) {
                if !mid.is_empty() && mid.bytes().all(|b| b.is_ascii_digit()) {
                    return true;
                }
            }
        }
    }
    false
}

/// Detects well-known Drive-Managed (DM-SMR) and Host-Managed (HM-SMR) hard drive model
/// families, as well as ZAC/ZBC or TRIM-on-rotational-HDD cues captured in `smart_attrs`.
///
/// Returns `Some(reason)` explaining the match, or `None` for CMR HDDs, SSDs, and
/// unrecognized models.
pub fn detect_smr_model(model: &str, smart_attrs: Option<&SmartHealth>) -> Option<String> {
    if let Some(s) = smart_attrs {
        if s.is_smr || s.smr_reason.is_some() {
            return s.smr_reason.clone().or_else(|| {
                Some("SMART telemetry indicates Shingled Magnetic Recording (SMR)".into())
            });
        }
    }
    let upper = model.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return None;
    }

    // Explicit SMR / ZAC markings in model or family string.
    if upper.contains("HM-SMR")
        || upper.contains("DM-SMR")
        || upper.contains("(SMR)")
        || upper.contains("HOST-MANAGED")
        || upper.contains("HOST MANAGED")
        || upper.contains(" ZAC")
    {
        return Some(format!(
            "Model `{}` explicitly indicates Shingled Magnetic Recording (SMR)",
            model.trim()
        ));
    }

    // Seagate Rosewood / 2.5" mobile DM-SMR families.
    for suffix in ["LM035", "LM048", "LM049", "LM007", "LM015", "LM024"] {
        if matches_numbered_family(&upper, "ST", suffix) {
            return Some(format!(
                "Seagate Rosewood 2.5\" DM-SMR family (`ST*{suffix}`)"
            ));
        }
    }
    if upper.contains("ST5000LM000") {
        return Some("Seagate BarraCuda 2.5\" 5TB DM-SMR (`ST5000LM000`)".into());
    }

    // Seagate BarraCuda Compute / Desktop 3.5" & Archive DM-SMR.
    for exact in [
        "ST2000DM008",
        "ST3000DM007",
        "ST4000DM004",
        "ST6000DM003",
        "ST8000DM004",
    ] {
        if upper.contains(exact) {
            return Some(format!(
                "Seagate BarraCuda Compute DM-SMR model (`{exact}`)"
            ));
        }
    }
    for prefix in ["ST5000AS", "ST6000AS", "ST8000AS"] {
        if upper.contains(prefix) {
            return Some(format!("Seagate Archive DM-SMR model (`{prefix}*`)"));
        }
    }

    // Seagate Backup Plus / Expansion Slim & Portable USB enclosures (Rosewood SMR).
    let is_seagate_usb =
        upper.contains("BACKUP PLUS") || upper.contains("BUP ") || upper.contains("EXPANSION");
    if is_seagate_usb && (upper.contains("SLIM") || upper.contains("PORTABLE")) {
        return Some(
            "Seagate Backup Plus / Expansion portable enclosure (typically Rosewood DM-SMR)".into(),
        );
    }

    // Western Digital Blue 3.5" DM-SMR.
    for exact in ["WD20EZAZ", "WD40EZAZ", "WD60EZAZ", "WD20EZBX"] {
        if upper.contains(exact) {
            return Some(format!("Western Digital Blue DM-SMR model (`{exact}`)"));
        }
    }

    // Western Digital Red DM-SMR (2–6 TB EFAX; 8 TB+ EFAX are CMR).
    for exact in ["WD20EFAX", "WD30EFAX", "WD40EFAX", "WD60EFAX"] {
        if upper.contains(exact) {
            return Some(format!("Western Digital Red DM-SMR model (`{exact}`)"));
        }
    }

    // Western Digital 2.5" Blue / My Passport / Elements DM-SMR.
    for suffix in ["NDZW", "SPZX", "SDRW", "SMZW", "SDZW", "EDAZ"] {
        if matches_numbered_family(&upper, "WD", suffix) {
            return Some(format!(
                "Western Digital 2.5\" DM-SMR family (`WD*{suffix}`)"
            ));
        }
    }

    // Toshiba DM-SMR families.
    for (prefix, label) in [
        ("MQ04AB", "Toshiba MQ04AB 2.5\" DM-SMR family"),
        ("HDWD2", "Toshiba P300 DM-SMR family (`HDWD2*`)"),
        ("DT02ABA", "Toshiba DT02ABA DM-SMR family"),
        ("HDWL1", "Toshiba L200 slim DM-SMR family (`HDWL1*`)"),
    ] {
        if upper.contains(prefix) {
            return Some(label.into());
        }
    }

    None
}

/// Raw facts gathered from one source, before a verdict is reached.
#[derive(Debug, Default, Clone)]
struct Readings {
    /// The drive's own overall verdict, if it gave one.
    passed: Option<bool>,
    /// Something the drive reports as failing right now (attribute at threshold, NVMe
    /// reliability degraded, OS says unhealthy).
    failing_reason: Option<String>,
    /// Something worth a warning that is not captured by a counter.
    warning_reason: Option<String>,
    temperature_c: Option<i32>,
    power_on_hours: Option<u64>,
    reallocated: Option<u64>,
    pending: Option<u64>,
    uncorrectable: Option<u64>,
    media_errors: Option<u64>,
    wear_pct: Option<u8>,
    smr_reason: Option<String>,
    /// Why no data was available.
    unavailable: Option<String>,
}

impl Readings {
    fn has_counters(&self) -> bool {
        self.reallocated.is_some()
            || self.pending.is_some()
            || self.uncorrectable.is_some()
            || self.media_errors.is_some()
    }

    fn has_verdict(&self) -> bool {
        self.passed.is_some() || self.failing_reason.is_some() || self.has_counters()
    }

    /// Fills fields this source lacks from `other`.
    fn merge(mut self, other: Readings) -> Readings {
        self.passed = self.passed.or(other.passed);
        self.failing_reason = self.failing_reason.or(other.failing_reason);
        self.warning_reason = self.warning_reason.or(other.warning_reason);
        self.temperature_c = self.temperature_c.or(other.temperature_c);
        self.power_on_hours = self.power_on_hours.or(other.power_on_hours);
        self.reallocated = self.reallocated.or(other.reallocated);
        self.pending = self.pending.or(other.pending);
        self.uncorrectable = self.uncorrectable.or(other.uncorrectable);
        self.media_errors = self.media_errors.or(other.media_errors);
        self.wear_pct = self.wear_pct.or(other.wear_pct);
        self.smr_reason = self.smr_reason.or(other.smr_reason);
        if self.has_verdict() {
            self.unavailable = None;
        } else {
            self.unavailable = self.unavailable.or(other.unavailable);
        }
        self
    }

    fn finish(self) -> SmartHealth {
        let nz = |v: Option<u64>| v.unwrap_or(0) > 0;
        let mut problems: Vec<String> = Vec::new();
        let mut add = |v: Option<u64>, what: &str| {
            if let Some(n) = v.filter(|&n| n > 0) {
                problems.push(format!("{n} {what}"));
            }
        };
        add(self.reallocated, "reallocated sectors");
        add(self.pending, "pending sectors");
        add(self.uncorrectable, "uncorrectable sectors");
        add(self.media_errors, "NVMe media errors");
        let worn = self.wear_pct.is_some_and(|w| w >= 90);
        let damaged = nz(self.reallocated)
            || nz(self.pending)
            || nz(self.uncorrectable)
            || nz(self.media_errors);

        let status = if self.passed == Some(false) || self.failing_reason.is_some() {
            SmartStatus::Failing
        } else if damaged || worn || self.warning_reason.is_some() {
            SmartStatus::Warning
        } else if self.passed == Some(true) || self.has_counters() {
            SmartStatus::Healthy
        } else {
            SmartStatus::Unknown
        };

        let summary = match status {
            SmartStatus::Failing => {
                let why = self
                    .failing_reason
                    .clone()
                    .unwrap_or_else(|| "the drive's SMART health check failed".into());
                let extra = if problems.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", problems.join(", "))
                };
                format!("Failing: {why}{extra}. Image this drive before scanning it.")
            }
            SmartStatus::Warning => {
                let mut why = problems.clone();
                if worn {
                    why.push(format!(
                        "{}% of rated endurance used",
                        self.wear_pct.unwrap_or(0)
                    ));
                }
                if let Some(w) = &self.warning_reason {
                    why.push(w.clone());
                }
                format!(
                    "Warning: {}. Image this drive before scanning it.",
                    why.join(", ")
                )
            }
            SmartStatus::Healthy => "Healthy: SMART reports no media errors.".to_string(),
            SmartStatus::Unknown => match &self.unavailable {
                Some(why) => format!("SMART data unavailable: {why}."),
                None => "SMART data unavailable for this device.".to_string(),
            },
        };

        SmartHealth {
            status,
            recommend_image_first: matches!(status, SmartStatus::Warning | SmartStatus::Failing),
            temperature_c: self.temperature_c,
            power_on_hours: self.power_on_hours,
            reallocated_sectors: self.reallocated,
            pending_sectors: self.pending,
            uncorrectable_sectors: self.uncorrectable,
            nvme_media_errors: self.media_errors,
            nvme_wear_pct: self.wear_pct,
            is_smr: self.smr_reason.is_some(),
            smr_reason: self.smr_reason,
            summary,
        }
    }
}

// ------------------------------------------------------------------------- smartctl

fn as_u64(v: Option<&Value>) -> Option<u64> {
    let v = v?;
    v.as_u64()
        .or_else(|| v.as_i64().and_then(|i| u64::try_from(i).ok()))
        .or_else(|| v.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
}

fn readings_from_smartctl(v: &Value) -> Readings {
    let mut r = Readings::default();
    let exit = as_u64(v.pointer("/smartctl/exit_status")).unwrap_or(0);
    r.passed = v.pointer("/smart_status/passed").and_then(Value::as_bool);
    if exit & 8 != 0 {
        r.passed = Some(false);
    }
    if exit & 16 != 0 {
        r.failing_reason = Some("a pre-failure attribute is at or below its threshold".into());
    }
    r.temperature_c = as_u64(v.pointer("/temperature/current")).and_then(|t| i32::try_from(t).ok());
    r.power_on_hours = as_u64(v.pointer("/power_on_time/hours"));

    // ATA attributes. Raw values can pack vendor data in the upper bytes; the counters
    // live in the low 32 bits (temperature in the low byte).
    if let Some(table) = v
        .pointer("/ata_smart_attributes/table")
        .and_then(Value::as_array)
    {
        let mut uncorrectable: Option<u64> = None;
        for attr in table {
            let id = as_u64(attr.get("id")).unwrap_or(0);
            let raw = as_u64(attr.pointer("/raw/value")).map(|x| x & 0xFFFF_FFFF);
            let name = attr
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("attribute");
            match attr
                .get("when_failed")
                .and_then(Value::as_str)
                .unwrap_or("")
            {
                "now" => {
                    r.failing_reason
                        .get_or_insert_with(|| format!("SMART attribute {name} has failed"));
                }
                "past" => {
                    r.warning_reason.get_or_insert_with(|| {
                        format!("SMART attribute {name} failed in the past")
                    });
                }
                _ => {}
            }
            match id {
                5 => r.reallocated = raw,
                197 => r.pending = raw,
                187 | 198 => {
                    if let Some(n) = raw {
                        uncorrectable = Some(uncorrectable.unwrap_or(0).max(n));
                    }
                }
                9 if r.power_on_hours.is_none() => r.power_on_hours = raw,
                194 | 190 if r.temperature_c.is_none() => {
                    r.temperature_c = raw.map(|t| (t & 0xFF) as i32);
                }
                _ => {}
            }
        }
        r.uncorrectable = uncorrectable;
    }

    // NVMe health log.
    if let Some(log) = v.get("nvme_smart_health_information_log") {
        let crit = as_u64(log.get("critical_warning")).unwrap_or(0);
        if crit & 0b1100 != 0 {
            r.failing_reason = Some(if crit & 0b1000 != 0 {
                "the NVMe drive has switched to read-only mode".into()
            } else {
                "the NVMe drive reports degraded reliability".into()
            });
        } else if crit & 0b1_0011 != 0 {
            r.warning_reason = Some(if crit & 1 != 0 {
                "NVMe spare capacity is below its threshold".into()
            } else if crit & 2 != 0 {
                "the NVMe drive is overheating".into()
            } else {
                "the NVMe drive reports a critical warning".into()
            });
        }
        r.media_errors = as_u64(log.get("media_errors"));
        r.wear_pct = as_u64(log.get("percentage_used")).map(|p| p.min(255) as u8);
        if r.temperature_c.is_none() {
            r.temperature_c = as_u64(log.get("temperature")).and_then(|t| i32::try_from(t).ok());
        }
        if r.power_on_hours.is_none() {
            r.power_on_hours = as_u64(log.get("power_on_hours"));
        }
    }

    // SCSI / SAS.
    if let Some(n) = as_u64(v.get("scsi_grown_defect_list")) {
        r.reallocated = Some(n);
    }
    if let Some(log) = v.get("scsi_error_counter_log") {
        let read = as_u64(log.pointer("/read/total_uncorrected_errors"));
        let write = as_u64(log.pointer("/write/total_uncorrected_errors"));
        if read.is_some() || write.is_some() {
            r.uncorrectable = Some(read.unwrap_or(0) + write.unwrap_or(0));
        }
    }

    // SMR detection from ZAC/ZBC zoning, TRIM-on-rotational-HDD, or model name/family.
    let zoned = v.get("zoned").and_then(Value::as_str).unwrap_or("");
    let zoned_lower = zoned.to_ascii_lowercase();
    if zoned_lower.contains("managed") || zoned_lower.contains("aware") {
        r.smr_reason = Some(format!(
            "Drive reports ZAC/ZBC zoned SMR capability ({zoned})"
        ));
    }
    if r.smr_reason.is_none() {
        let rpm = as_u64(v.get("rotation_rate")).unwrap_or(0);
        let trim_supported = v
            .pointer("/trim/supported")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if rpm > 0 && trim_supported {
            r.smr_reason = Some(format!(
                "Rotational HDD ({rpm} RPM) reports ATA TRIM support, indicating DM-SMR firmware"
            ));
        }
    }
    if r.smr_reason.is_none() {
        if let Some(model) = v.get("model_name").and_then(Value::as_str) {
            r.smr_reason = detect_smr_model(model, None);
        }
    }
    if r.smr_reason.is_none() {
        if let Some(family) = v.get("model_family").and_then(Value::as_str) {
            r.smr_reason = detect_smr_model(family, None);
        }
    }

    if !r.has_verdict() {
        let msg = v
            .pointer("/smartctl/messages")
            .and_then(Value::as_array)
            .and_then(|m| {
                m.iter()
                    .filter_map(|e| e.get("string").and_then(Value::as_str))
                    .next()
            })
            .map(str::to_string)
            .unwrap_or_else(|| "smartctl returned no health data".into());
        r.unavailable = Some(msg);
    }
    r
}

/// Interprets the JSON printed by `smartctl -j -H -A <device>`. Returns `None` if the
/// text is not smartctl JSON.
pub fn parse_smartctl_json(json: &str) -> Option<SmartHealth> {
    let v: Value = serde_json::from_str(json).ok()?;
    v.get("smartctl")?;
    Some(readings_from_smartctl(&v).finish())
}

// ------------------------------------------------------------------------- macOS

fn readings_from_diskutil(plist_bytes: &[u8]) -> Option<Readings> {
    let v = plist::Value::from_reader_xml(std::io::Cursor::new(plist_bytes)).ok()?;
    let status = v
        .as_dictionary()?
        .get("SMARTStatus")?
        .as_string()?
        .to_string();
    let mut r = Readings::default();
    let lower = status.to_ascii_lowercase();
    if lower == "verified" {
        r.passed = Some(true);
    } else if lower.contains("fail") {
        r.passed = Some(false);
        r.failing_reason = Some(format!("macOS reports SMART status \"{status}\""));
    } else {
        r.unavailable = Some(format!("macOS reports SMART status \"{status}\""));
    }
    Some(r)
}

/// Interprets `diskutil info -plist <disk>` output (its `SMARTStatus` key).
pub fn parse_diskutil_plist(plist_bytes: &[u8]) -> Option<SmartHealth> {
    readings_from_diskutil(plist_bytes).map(Readings::finish)
}

// ------------------------------------------------------------------------- Windows

/// The PowerShell query whose JSON [`parse_windows_reliability_json`] reads, for
/// physical disk number `disk` (only digits are ever interpolated).
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_query(disk: u32) -> String {
    format!(
        "$ErrorActionPreference='Stop'; \
         $d = Get-PhysicalDisk | Where-Object {{ $_.DeviceId -eq '{disk}' }} | Select-Object -First 1; \
         if ($null -eq $d) {{ exit 3 }}; \
         $r = try {{ $d | Get-StorageReliabilityCounter -ErrorAction Stop }} catch {{ $null }}; \
         [pscustomobject]@{{ HealthStatus = [string]$d.HealthStatus; \
           OperationalStatus = [string]($d.OperationalStatus -join ','); \
           MediaType = [string]$d.MediaType; BusType = [string]$d.BusType; \
           Temperature = $r.Temperature; PowerOnHours = $r.PowerOnHours; \
           ReadErrorsUncorrected = $r.ReadErrorsUncorrected; \
           WriteErrorsUncorrected = $r.WriteErrorsUncorrected; Wear = $r.Wear }} \
         | ConvertTo-Json -Compress"
    )
}

fn readings_from_windows(v: &Value) -> Readings {
    let mut r = Readings::default();
    let health = match v.get("HealthStatus") {
        Some(Value::String(s)) => s.to_ascii_lowercase(),
        Some(n) => match as_u64(Some(n)) {
            Some(0) => "healthy".into(),
            Some(1) => "warning".into(),
            Some(2) => "unhealthy".into(),
            _ => "unknown".into(),
        },
        None => "unknown".into(),
    };
    match health.as_str() {
        "healthy" => r.passed = Some(true),
        "warning" => r.warning_reason = Some("Windows reports the disk health as Warning".into()),
        "unhealthy" => {
            r.passed = Some(false);
            r.failing_reason = Some("Windows reports the disk as Unhealthy".into());
        }
        _ => {}
    }
    r.temperature_c = as_u64(v.get("Temperature"))
        .filter(|&t| t > 0)
        .and_then(|t| i32::try_from(t).ok());
    r.power_on_hours = as_u64(v.get("PowerOnHours"));
    let read = as_u64(v.get("ReadErrorsUncorrected"));
    let write = as_u64(v.get("WriteErrorsUncorrected"));
    if read.is_some() || write.is_some() {
        r.uncorrectable = Some(read.unwrap_or(0) + write.unwrap_or(0));
    }
    r.wear_pct = as_u64(v.get("Wear")).map(|w| w.min(255) as u8);
    if !r.has_verdict() && r.warning_reason.is_none() {
        r.unavailable = Some("Windows did not report reliability counters for this disk".into());
    }
    r
}

/// Interprets the JSON object produced by the `Get-PhysicalDisk` /
/// `Get-StorageReliabilityCounter` query (`HealthStatus`, `Temperature`,
/// `PowerOnHours`, `ReadErrorsUncorrected`, `WriteErrorsUncorrected`, `Wear`).
pub fn parse_windows_reliability_json(json: &str) -> Option<SmartHealth> {
    let v: Value = serde_json::from_str(json).ok()?;
    let v = match v {
        Value::Array(mut a) if !a.is_empty() => a.swap_remove(0),
        other => other,
    };
    v.as_object()?;
    Some(readings_from_windows(&v).finish())
}

// ------------------------------------------------------------------------- device names

/// Rejects names that could be mistaken for options or carry control characters.
fn valid_node(node: &str) -> bool {
    !node.is_empty()
        && !node.starts_with('-')
        && node.len() < 512
        && !node.chars().any(|c| c.is_control())
}

/// Maps a partition or raw node to its whole-disk node:
/// `/dev/sda3` → `/dev/sda`, `/dev/nvme0n1p2` → `/dev/nvme0n1`,
/// `/dev/mmcblk0p1` → `/dev/mmcblk0`, `/dev/rdisk4s2` → `/dev/disk4`.
pub fn whole_disk_node(node: &str) -> String {
    let (dir, name) = match node.rfind('/') {
        Some(i) => (
            node.get(..=i).unwrap_or(""),
            node.get(i + 1..).unwrap_or(""),
        ),
        None => ("", node),
    };
    let strip_p = |n: &str| -> Option<String> {
        // `<base>p<digits>` where base ends in a digit.
        let p = n.rfind('p')?;
        let (base, digits) = (n.get(..p)?, n.get(p + 1..)?);
        (!digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && base.bytes().last().is_some_and(|b| b.is_ascii_digit()))
        .then(|| base.to_string())
    };
    let name = if let Some(rest) = name.strip_prefix("rdisk") {
        format!("disk{rest}")
    } else {
        name.to_string()
    };
    let whole = if let Some(rest) = name.strip_prefix("disk") {
        // macOS: disk4s2 → disk4.
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            name.clone()
        } else {
            format!("disk{digits}")
        }
    } else if name.starts_with("nvme") || name.starts_with("mmcblk") || name.starts_with("loop") {
        strip_p(&name).unwrap_or(name.clone())
    } else if name.starts_with("sd")
        || name.starts_with("hd")
        || name.starts_with("vd")
        || name.starts_with("xvd")
    {
        name.trim_end_matches(|c: char| c.is_ascii_digit())
            .to_string()
    } else {
        name.clone()
    };
    format!("{dir}{whole}")
}

/// Extracts `N` from `\\.\PhysicalDriveN` (or a bare number).
fn windows_disk_number(node: &str) -> Option<u32> {
    let lower = node.to_ascii_lowercase();
    let digits: String = lower
        .rsplit(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap_or("")
        .to_string();
    if digits.is_empty()
        || !(lower.contains("physicaldrive")
            || lower.chars().all(|c| c.is_ascii_digit())
            || lower.starts_with("/dev/pd"))
    {
        return None;
    }
    digits.parse().ok()
}

// ------------------------------------------------------------------------- running tools

const TOOL_TIMEOUT: Duration = Duration::from_secs(20);

/// Runs `program args...` without a shell; returns stdout if the program started and
/// finished within the timeout (whatever its exit code).
enum ToolRun {
    NotFound,
    Output(Vec<u8>),
    Failed,
}

fn run_tool_checked(program: &str, args: &[&str]) -> ToolRun {
    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ToolRun::NotFound,
        Err(_) => return ToolRun::Failed,
    };
    let Some(mut stdout) = child.stdout.take() else {
        return ToolRun::Failed;
    };
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.by_ref().take(16 << 20).read_to_end(&mut out);
        out
    });
    let deadline = Instant::now() + TOOL_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return ToolRun::Failed;
            }
        }
    }
    match reader.join() {
        Ok(out) => ToolRun::Output(out),
        Err(_) => ToolRun::Failed,
    }
}

#[cfg(any(target_os = "macos", windows))]
fn run_tool(program: &str, args: &[&str]) -> Option<Vec<u8>> {
    match run_tool_checked(program, args) {
        ToolRun::Output(out) => Some(out),
        ToolRun::NotFound | ToolRun::Failed => None,
    }
}

fn smartctl_candidates() -> Vec<String> {
    let mut v = vec!["smartctl".to_string()];
    if cfg!(target_os = "macos") {
        v.push("/opt/homebrew/sbin/smartctl".into());
        v.push("/usr/local/sbin/smartctl".into());
        v.push("/opt/local/sbin/smartctl".into());
    } else if cfg!(windows) {
        v.push(r"C:\Program Files\smartmontools\bin\smartctl.exe".into());
    } else {
        v.push("/usr/sbin/smartctl".into());
        v.push("/usr/local/sbin/smartctl".into());
    }
    v
}

fn smartctl_device_arg(node: &str) -> String {
    if cfg!(windows) {
        if let Some(n) = windows_disk_number(node) {
            return format!("/dev/pd{n}");
        }
        return node.to_string();
    }
    whole_disk_node(node)
}

fn read_smartctl(node: &str) -> Option<Readings> {
    let dev = smartctl_device_arg(node);
    for program in smartctl_candidates() {
        match run_tool_checked(&program, &["-j", "-H", "-A", &dev]) {
            ToolRun::NotFound => continue,
            ToolRun::Failed => return None,
            ToolRun::Output(out) => {
                let text = String::from_utf8_lossy(&out);
                if let Ok(v) = serde_json::from_str::<Value>(&text) {
                    if v.get("smartctl").is_some() {
                        return Some(readings_from_smartctl(&v));
                    }
                }
                return None;
            }
        }
    }
    None
}

/// Linux: temperature from hwmon (`drivetemp` for SATA, the NVMe driver's own sensor).
#[cfg(target_os = "linux")]
fn read_native(node: &str) -> Option<Readings> {
    let whole = whole_disk_node(node);
    let name = whole.rsplit('/').next()?.to_string();
    if name.is_empty() || name.contains("..") {
        return None;
    }
    let device = std::path::Path::new("/sys/block")
        .join(&name)
        .join("device");
    let mut dirs = Vec::new();
    for base in [device.clone(), device.join("hwmon")] {
        if let Ok(rd) = std::fs::read_dir(&base) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with("hwmon") {
                    dirs.push(e.path());
                }
            }
        }
    }
    let temp = dirs.iter().find_map(|d| {
        let s = std::fs::read_to_string(d.join("temp1_input")).ok()?;
        let milli: i64 = s.trim().parse().ok()?;
        i32::try_from(milli / 1000).ok()
    });
    Some(Readings {
        temperature_c: temp,
        unavailable: Some(
            "install smartmontools and grant read access to the device to read SMART \
             counters"
                .into(),
        ),
        ..Readings::default()
    })
}

/// macOS: `diskutil info -plist` reports the drive's own SMART verdict.
#[cfg(target_os = "macos")]
fn read_native(node: &str) -> Option<Readings> {
    let whole = whole_disk_node(node);
    let out = run_tool("/usr/sbin/diskutil", &["info", "-plist", &whole])?;
    readings_from_diskutil(&out)
}

/// Windows: Storage Management API reliability counters through PowerShell.
#[cfg(windows)]
fn read_native(node: &str) -> Option<Readings> {
    let disk = windows_disk_number(node)?;
    let script = windows_query(disk);
    let out = run_tool(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    )?;
    let text = String::from_utf8_lossy(&out);
    let v: Value = serde_json::from_str(text.trim()).ok()?;
    Some(readings_from_windows(&v))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn read_native(_node: &str) -> Option<Readings> {
    None
}

/// Reads the SMART health of the drive behind `device_node` (`/dev/sda`, `/dev/nvme0n1`,
/// `/dev/disk2`, `\\.\PhysicalDrive1`, or one of their partitions). Never panics and never
/// writes; returns [`SmartStatus::Unknown`] when no source has data.
pub fn read_smart_health(device_node: &str) -> SmartHealth {
    if !valid_node(device_node) {
        return Readings {
            unavailable: Some("invalid device name".into()),
            ..Readings::default()
        }
        .finish();
    }
    let primary = read_smartctl(device_node);
    let needs_native = primary
        .as_ref()
        .is_none_or(|r| !r.has_verdict() || r.temperature_c.is_none());
    let native = if needs_native {
        read_native(device_node)
    } else {
        None
    };
    let readings = match (primary, native) {
        (Some(p), Some(n)) => p.merge(n),
        (Some(p), None) => p,
        (None, Some(n)) => n,
        (None, None) => Readings {
            unavailable: Some("smartctl (smartmontools) is not installed".into()),
            ..Readings::default()
        },
    };
    readings.finish()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const NVME_HEALTHY: &str = include_str!("../tests/fixtures/smart/smartctl_nvme_healthy.json");
    const SATA_SSD_HEALTHY: &str =
        include_str!("../tests/fixtures/smart/smartctl_sata_ssd_healthy.json");
    const HDD_FAILING: &str = include_str!("../tests/fixtures/smart/smartctl_hdd_failing.json");
    const HDD_PENDING: &str = include_str!("../tests/fixtures/smart/smartctl_hdd_pending.json");
    const NVME_WORN: &str = include_str!("../tests/fixtures/smart/smartctl_nvme_media_errors.json");
    const DENIED: &str = include_str!("../tests/fixtures/smart/smartctl_permission_denied.json");
    const SAS: &str = include_str!("../tests/fixtures/smart/smartctl_scsi.json");
    const DISKUTIL_VERIFIED: &[u8] =
        include_bytes!("../tests/fixtures/smart/diskutil_verified.plist");
    const DISKUTIL_FAILING: &[u8] =
        include_bytes!("../tests/fixtures/smart/diskutil_failing.plist");
    const DISKUTIL_USB: &[u8] =
        include_bytes!("../tests/fixtures/smart/diskutil_not_supported.plist");
    const WIN_HEALTHY: &str = include_str!("../tests/fixtures/smart/windows_healthy.json");
    const WIN_ERRORS: &str = include_str!("../tests/fixtures/smart/windows_unhealthy.json");

    #[test]
    fn healthy_nvme() {
        let h = parse_smartctl_json(NVME_HEALTHY).unwrap();
        assert_eq!(h.status, SmartStatus::Healthy);
        assert!(!h.recommend_image_first);
        assert_eq!(h.temperature_c, Some(36));
        assert_eq!(h.power_on_hours, Some(4321));
        assert_eq!(h.nvme_media_errors, Some(0));
        assert_eq!(h.nvme_wear_pct, Some(2));
        assert_eq!(h.reallocated_sectors, None);
    }

    #[test]
    fn healthy_sata_ssd() {
        let h = parse_smartctl_json(SATA_SSD_HEALTHY).unwrap();
        assert_eq!(h.status, SmartStatus::Healthy);
        assert!(!h.recommend_image_first);
        assert_eq!(h.reallocated_sectors, Some(0));
        assert_eq!(h.pending_sectors, None); // this SSD has no attribute 197
        assert_eq!(h.uncorrectable_sectors, Some(0));
        assert_eq!(h.temperature_c, Some(31));
        assert_eq!(h.power_on_hours, Some(15_210));
    }

    #[test]
    fn failing_hdd() {
        let h = parse_smartctl_json(HDD_FAILING).unwrap();
        assert_eq!(h.status, SmartStatus::Failing);
        assert!(h.recommend_image_first);
        assert_eq!(h.reallocated_sectors, Some(1872));
        assert_eq!(h.pending_sectors, Some(56));
        assert_eq!(h.uncorrectable_sectors, Some(56));
        assert_eq!(h.temperature_c, Some(44));
        assert!(h.summary.starts_with("Failing"), "{}", h.summary);
        assert!(h.summary.contains("1872 reallocated sectors"));
    }

    #[test]
    fn passing_hdd_with_pending_sectors_warns() {
        let h = parse_smartctl_json(HDD_PENDING).unwrap();
        assert_eq!(h.status, SmartStatus::Warning);
        assert!(h.recommend_image_first);
        assert_eq!(h.reallocated_sectors, Some(8));
        assert_eq!(h.pending_sectors, Some(3));
        // Attribute 187 reports more uncorrectable errors than 198.
        assert_eq!(h.uncorrectable_sectors, Some(2));
        // Vendor bytes above the low 32 bits of attribute 9 are ignored.
        assert_eq!(h.power_on_hours, Some(30_112));
        assert!(h.summary.contains("3 pending sectors"), "{}", h.summary);
    }

    #[test]
    fn nvme_media_errors_and_wear() {
        let h = parse_smartctl_json(NVME_WORN).unwrap();
        assert_eq!(h.status, SmartStatus::Warning);
        assert!(h.recommend_image_first);
        assert_eq!(h.nvme_media_errors, Some(12));
        assert_eq!(h.nvme_wear_pct, Some(97));
        assert!(h.summary.contains("12 NVMe media errors"));
    }

    #[test]
    fn unprivileged_is_unknown() {
        let h = parse_smartctl_json(DENIED).unwrap();
        assert_eq!(h.status, SmartStatus::Unknown);
        assert!(!h.recommend_image_first);
        assert!(h.summary.contains("Permission denied"), "{}", h.summary);
        assert!(parse_smartctl_json("not json").is_none());
        assert!(parse_smartctl_json("{\"foo\": 1}").is_none());
    }

    #[test]
    fn scsi_counters() {
        let h = parse_smartctl_json(SAS).unwrap();
        assert_eq!(h.status, SmartStatus::Warning);
        assert_eq!(h.reallocated_sectors, Some(14));
        assert_eq!(h.uncorrectable_sectors, Some(0));
    }

    #[test]
    fn macos_diskutil() {
        let h = parse_diskutil_plist(DISKUTIL_VERIFIED).unwrap();
        assert_eq!(h.status, SmartStatus::Healthy);
        let h = parse_diskutil_plist(DISKUTIL_FAILING).unwrap();
        assert_eq!(h.status, SmartStatus::Failing);
        assert!(h.recommend_image_first);
        let h = parse_diskutil_plist(DISKUTIL_USB).unwrap();
        assert_eq!(h.status, SmartStatus::Unknown);
        assert!(h.summary.contains("Not Supported"));
        assert!(parse_diskutil_plist(b"<plist>").is_none());
    }

    #[test]
    fn windows_reliability_counters() {
        let h = parse_windows_reliability_json(WIN_HEALTHY).unwrap();
        assert_eq!(h.status, SmartStatus::Healthy);
        assert_eq!(h.temperature_c, Some(38));
        assert_eq!(h.power_on_hours, Some(2_045));
        assert_eq!(h.nvme_wear_pct, Some(1));
        assert_eq!(h.uncorrectable_sectors, Some(0));
        let h = parse_windows_reliability_json(WIN_ERRORS).unwrap();
        assert_eq!(h.status, SmartStatus::Failing);
        assert!(h.recommend_image_first);
        assert_eq!(h.uncorrectable_sectors, Some(19));
        // Numeric HealthStatus (no [string] cast) and an array wrapper also parse.
        let h = parse_windows_reliability_json(r#"[{"HealthStatus":1,"Temperature":0}]"#).unwrap();
        assert_eq!(h.status, SmartStatus::Warning);
        assert_eq!(h.temperature_c, None);
        assert!(parse_windows_reliability_json("[]").is_none());
        assert!(windows_query(3).contains("DeviceId -eq '3'"));
    }

    #[test]
    fn serializes_snake_case() {
        let h = parse_smartctl_json(HDD_PENDING).unwrap();
        let j = serde_json::to_value(&h).unwrap();
        assert_eq!(j["status"], "warning");
        assert_eq!(j["recommend_image_first"], true);
        let back: SmartHealth = serde_json::from_value(j).unwrap();
        assert_eq!(back, h);
    }

    #[test]
    fn device_names() {
        assert_eq!(whole_disk_node("/dev/sda3"), "/dev/sda");
        assert_eq!(whole_disk_node("/dev/sdab"), "/dev/sdab");
        assert_eq!(whole_disk_node("/dev/nvme0n1p2"), "/dev/nvme0n1");
        assert_eq!(whole_disk_node("/dev/nvme0n1"), "/dev/nvme0n1");
        assert_eq!(whole_disk_node("/dev/mmcblk0p1"), "/dev/mmcblk0");
        assert_eq!(whole_disk_node("/dev/rdisk4s2"), "/dev/disk4");
        assert_eq!(whole_disk_node("/dev/disk10"), "/dev/disk10");
        assert_eq!(
            whole_disk_node(r"\\.\PhysicalDrive1"),
            r"\\.\PhysicalDrive1"
        );
        assert_eq!(windows_disk_number(r"\\.\PhysicalDrive12"), Some(12));
        assert_eq!(windows_disk_number("3"), Some(3));
        assert_eq!(windows_disk_number("/dev/sda"), None);
        assert!(!valid_node("-a"));
        assert!(!valid_node(""));
        assert!(!valid_node("/dev/sda\n--all"));
        assert!(valid_node("/dev/sda"));
    }

    #[test]
    fn reading_a_bad_node_is_unknown_not_a_panic() {
        let h = read_smart_health("--scan");
        assert_eq!(h.status, SmartStatus::Unknown);
        let h = read_smart_health("/dev/bib-io-no-such-device");
        assert_eq!(h.status, SmartStatus::Unknown);
        assert!(!h.recommend_image_first);
    }

    #[test]
    fn smr_model_and_smartctl_cues_detection() {
        // Known SMR families across Seagate, WD, and Toshiba.
        for smr_model in [
            "ST1000LM035-1RK172",
            "ST2000LM048",
            "ST1000LM049-2GH172",
            "ST2000DM008-2FR102",
            "ST4000DM004-2CV104",
            "ST6000DM003-2CY186",
            "ST8000DM004-2CX188",
            "Seagate Backup Plus Slim",
            "Seagate Expansion Portable",
            "WDC WD20EZAZ-00GGJB0",
            "WDC WD40EZAZ-00SF3B0",
            "WDC WD60EZAZ-00ZGHB0",
            "WDC WD20EFAX-68FB5N0",
            "WDC WD30EFAX-68JH4N0",
            "WDC WD40EFAX-68JH4N0",
            "WDC WD60EFAX-68SHWN0",
            "WDC WD40NDZW-11MR8S1",
            "WDC WD20SPZX-22UA7T0",
            "WDC WD50SDRW-11BGAA0",
            "TOSHIBA MQ04ABF100",
            "TOSHIBA HDWD240",
            "TOSHIBA DT02ABA400",
        ] {
            assert!(
                detect_smr_model(smr_model, None).is_some(),
                "expected SMR match for {smr_model}"
            );
        }

        // CMR HDDs and SSDs must NOT false-positive.
        for cmr_or_ssd in [
            "WDC WD10EZEX-08WN4A0",
            "WDC WD80EFAX-68LHPN0",
            "WDC WD40EFZX-68AWUN0",
            "ST1000DM010-2EP102",
            "ST16000NM001G-2KK103",
            "Samsung SSD 860 EVO 500GB",
            "TOSHIBA HDWD110",
            "",
        ] {
            assert!(
                detect_smr_model(cmr_or_ssd, None).is_none(),
                "unexpected SMR false positive for {cmr_or_ssd}"
            );
        }

        // Existing non-SMR smartctl fixtures remain is_smr = false.
        let cmr_hdd = parse_smartctl_json(HDD_FAILING).unwrap();
        assert!(!cmr_hdd.is_smr);
        assert!(cmr_hdd.smr_reason.is_none());
        let ssd = parse_smartctl_json(SATA_SSD_HEALTHY).unwrap();
        assert!(!ssd.is_smr);

        // smartctl JSON with rotational HDD + TRIM supported triggers DM-SMR detection.
        let trim_hdd_json = r#"{
            "smartctl": { "exit_status": 0 },
            "model_name": "GENERIC 4TB HDD",
            "rotation_rate": 5400,
            "trim": { "supported": true },
            "smart_status": { "passed": true }
        }"#;
        let h_trim = parse_smartctl_json(trim_hdd_json).unwrap();
        assert!(h_trim.is_smr);
        assert!(h_trim.smr_reason.as_deref().unwrap().contains("TRIM"));
        assert_eq!(h_trim.status, SmartStatus::Healthy);
        assert!(detect_smr_model("GENERIC 4TB HDD", Some(&h_trim)).is_some());

        // smartctl JSON with ZAC/ZBC zoned field triggers HM-SMR detection.
        let zac_json = r#"{
            "smartctl": { "exit_status": 0 },
            "model_name": "HGST ULTRASTAR 14TB",
            "zoned": "host-managed",
            "smart_status": { "passed": true }
        }"#;
        let h_zac = parse_smartctl_json(zac_json).unwrap();
        assert!(h_zac.is_smr);
        assert!(h_zac.smr_reason.as_deref().unwrap().contains("ZAC/ZBC"));

        // enrich_smr populates from model name.
        let mut h = SmartHealth::default();
        h.enrich_smr("WDC WD40EFAX-68JH4N0");
        assert!(h.is_smr);
        assert!(h.smr_reason.is_some());
    }
}

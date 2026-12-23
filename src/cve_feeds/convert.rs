//! Optional conversions from [`CveRecord`] to consumer-specific shapes.

use super::{CveRecord, SeverityType};

/// Simplified severity bucket for reporting UIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CvssBucket {
    Critical,
    High,
    Medium,
    Low,
    None,
}

impl CvssBucket {
    pub fn from_score(score: f32) -> Self {
        if score >= 9.0 {
            Self::Critical
        } else if score >= 7.0 {
            Self::High
        } else if score >= 4.0 {
            Self::Medium
        } else if score > 0.0 {
            Self::Low
        } else {
            Self::None
        }
    }

    pub fn from_nvd_severity_label(label: &str) -> Self {
        match label.to_ascii_uppercase().as_str() {
            "CRITICAL" => Self::Critical,
            "HIGH" => Self::High,
            "MEDIUM" => Self::Medium,
            "LOW" => Self::Low,
            _ => Self::None,
        }
    }
}

/// Map a [`CveRecord`] into a flat summary useful for eggsec recon-style reports.
#[derive(Debug, Clone)]
pub struct CveSummary {
    pub id: String,
    pub description: String,
    pub cvss_score: f32,
    pub severity: CvssBucket,
    pub published: String,
    pub references: Vec<String>,
    pub cwe: Option<String>,
    pub known_exploited: bool,
}

impl From<CveRecord> for CveSummary {
    fn from(record: CveRecord) -> Self {
        let cvss_score = record.severity.unwrap_or(0.0);
        let cwe = record.weaknesses.first().cloned();
        Self {
            id: record.id,
            description: record.description,
            severity: CvssBucket::from_score(cvss_score),
            cvss_score,
            published: record.published.unwrap_or_default(),
            references: record.references,
            cwe,
            known_exploited: record.known_exploited,
        }
    }
}

/// NVD base-severity string when CVSS 3.1 metric metadata is available on the record.
pub fn severity_type_label(ty: SeverityType) -> &'static str {
    match ty {
        SeverityType::CvssV31 => "CVSS 3.1",
        SeverityType::CvssV3 => "CVSS 3.0",
        SeverityType::CvssV2 => "CVSS 2.0",
        SeverityType::None => "unknown",
    }
}

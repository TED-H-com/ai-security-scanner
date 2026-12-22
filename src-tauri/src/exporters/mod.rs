pub mod framework_report;
pub mod ocsf;
pub mod oscal;
pub(crate) mod source_audit;

use crate::domain::{AssessmentCase, ScanRun};
use crate::error::{AppError, AppResult};

pub use framework_report::{export_master_framework_report, export_master_framework_report_bytes};
pub use ocsf::{export_ocsf_finding_events, export_ocsf_finding_events_bytes};
pub use oscal::{export_oscal_assessment_results, export_oscal_assessment_results_bytes};

pub(crate) fn checked_run<'a>(case: &'a AssessmentCase, run_id: &str) -> AppResult<&'a ScanRun> {
    crate::agent_audit_admission::check_format(case)?;
    let run = case
        .scan_runs
        .iter()
        .find(|run| run.id == run_id)
        .ok_or_else(|| AppError::InvalidRequest(format!("scan run not found: {run_id}")))?;
    if run.case_id != case.id {
        return Err(AppError::InvalidRequest(
            "scan run does not belong to the selected case".into(),
        ));
    }
    Ok(run)
}

pub(crate) fn terminal_run<'a>(case: &'a AssessmentCase, run_id: &str) -> AppResult<&'a ScanRun> {
    let run = checked_run(case, run_id)?;
    if !run.has_reportable_outcome() {
        return Err(AppError::NotAvailable("scan is in progress".into()));
    }
    source_audit::validate(case, run)?;
    Ok(run)
}

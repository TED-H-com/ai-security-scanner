import type { BeginnerMasterReport, BeginnerReportFinding, Finding, ScanRun } from "./types";

/**
 * Whether a value shown in the desktop came from a Cloudflare source audit,
 * a Preview route. One rule for every place that marks it:
 *
 * - a task or run is an audit when its task kind is `agent_audit` (admitted)
 *   or `agent_audit_failure` (did not start / ended before completion);
 * - a finding is an audit finding when `sourceAudit` is set. The core and the
 *   native adapter set it only when the finding's evidence carries an admission
 *   provider record, which only source audit admission writes.
 */
const sourceAuditTaskKinds: ReadonlySet<string> = new Set(["agent_audit", "agent_audit_failure"]);

export const isSourceAuditTaskKind = (kind: string | undefined): boolean =>
  kind !== undefined && sourceAuditTaskKinds.has(kind);

export const isSourceAuditRun = (
  run: { engineRuns?: ReadonlyArray<Pick<ScanRun["engineRuns"][number], "taskKind">> } | undefined,
): boolean => run?.engineRuns?.some((task) => isSourceAuditTaskKind(task.taskKind?.kind)) ?? false;

export const isSourceAuditFinding = (
  finding: Pick<Finding, "sourceAudit"> | Pick<BeginnerReportFinding, "sourceAudit"> | undefined,
): boolean => finding?.sourceAudit === true;

/** A report check, gap or next step keyed by a task ID uses the same task-kind rule. */
export const isSourceAuditReportTask = (
  report: Pick<BeginnerMasterReport, "technicalDetails">,
  taskId: string | undefined,
  run?: Pick<ScanRun, "engineRuns">,
): boolean => taskId !== undefined && isSourceAuditTaskKind(
  run?.engineRuns.find((task) => task.id === taskId)?.taskKind?.kind
    ?? report.technicalDetails.tasks.find((task) => task.taskId === taskId)?.execution.kind,
);

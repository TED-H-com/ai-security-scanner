import { cleanup, fireEvent, render, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { FindingsPage } from "../../src/pages/FindingsPage";
import { ProgressPage } from "../../src/pages/ProgressPage";
import { SourceAuditResults } from "../../src/components/SourceAuditResults";
import { I18nProvider, localeStorageKey } from "../../src/i18n";
import { latestProblemCount } from "../../src/latestProblemCount";
import { auditFinding, auditReport, auditRun, sourceAudit } from "../support/sourceAudit";
import type { BeginnerMasterReport, BeginnerReportFinding } from "../../src/types";

afterEach(() => { cleanup(); localStorage.clear(); vi.restoreAllMocks(); });
const show = (report: BeginnerMasterReport) => render(<I18nProvider><FindingsPage
  report={report} selectedRunId={report.runId} findings={[]} findingGroups={[]} findingGroupEvents={[]} runs={[auditRun()]}
  focusedFindingId={report.findings[0]?.findingId} workflowEvents={[]} busy={false}
  onUpdateWorkflow={async () => true} onGroupFindings={async () => true} onUngroupFindings={async () => {}}
  onOpenCoverage={vi.fn()} onOpenProgress={vi.fn()} onOpenExport={vi.fn()}
/></I18nProvider>);

const countCases = [
  {
    units: 3, candidates: 2,
    en: ["Source audit incomplete: 3 units remain. Continue with the listed paths.", "2 candidate findings remain unresolved."],
    "zh-TW": ["原始碼稽核未完成：尚有 3 個單元未完成。請從列出的路徑繼續。", "尚有 2 個候選問題未解決。"],
    ja: ["ソースコード監査は未完了です。対象ユニットが 3 件残っています。記載されたパスから続行してください。", "検出結果の候補が 2 件未解決です。"],
  },
  {
    units: 0, candidates: 2,
    en: ["Source audit incomplete: 2 candidate findings remain unresolved.", "2 candidate findings remain unresolved."],
    "zh-TW": ["原始碼稽核未完成：尚有 2 個候選問題未解決。", "尚有 2 個候選問題未解決。"],
    ja: ["ソースコード監査は未完了です。検出結果の候補が 2 件未解決です。", "検出結果の候補が 2 件未解決です。"],
  },
  {
    units: 1, candidates: 1,
    en: ["Source audit incomplete: 1 unit remains. Continue with the listed paths.", "1 candidate finding remains unresolved."],
    "zh-TW": ["原始碼稽核未完成：尚有 1 個單元未完成。請從列出的路徑繼續。", "尚有 1 個候選問題未解決。"],
    ja: ["ソースコード監査は未完了です。対象ユニットが 1 件残っています。記載されたパスから続行してください。", "検出結果の候補が 1 件未解決です。"],
  },
  {
    units: 0, candidates: 1,
    en: ["Source audit incomplete: 1 candidate finding remains unresolved.", "1 candidate finding remains unresolved."],
    "zh-TW": ["原始碼稽核未完成：尚有 1 個候選問題未解決。", "尚有 1 個候選問題未解決。"],
    ja: ["ソースコード監査は未完了です。検出結果の候補が 1 件未解決です。", "検出結果の候補が 1 件未解決です。"],
  },
] as const;

for (const locale of ["en", "zh-TW", "ja"] as const) {
  for (const example of countCases) test(`${locale}: audit results localize ${example.units} remaining units and ${example.candidates} unresolved candidates`, () => {
    localStorage.setItem(localeStorageKey, locale);
    const audit = sourceAudit();
    const [remaining, excluded] = audit.coverage_gaps;
    audit.coverage_gaps = [
      ...Array.from({ length: example.units }, (_, i) => ({ ...remaining!, coverage_id: `unit-${i}` })),
      excluded!,
    ];
    audit.unresolved_candidates = Array.from({ length: example.candidates }, (_, i) => `candidate-${i}`);
    audit.outcome.incomplete_reason = null;
    audit.to_validate = [];
    const { container } = render(<I18nProvider><SourceAuditResults audits={[audit]} /></I18nProvider>);
    const paragraphs = [...container.querySelectorAll(".source-audit > p")].map((node) => node.textContent);
    for (const expected of example[locale]) expect(paragraphs).toContain(expected);
    if (locale === "ja") expect(paragraphs.join(" ")).not.toMatch(/Source audit incomplete|candidate findings? remain/u);
  });
}

const coverageCountCases = [
  { reason: "1 unit remains.", en: "1 unit remains.", "zh-TW": "尚有 1 個單元未完成。", ja: "対象ユニットが 1 件残っています。" },
  { reason: "3 units remain.", en: "3 units remain.", "zh-TW": "尚有 3 個單元未完成。", ja: "対象ユニットが 3 件残っています。" },
  { reason: "1 unit is outside the audit scope.", en: "1 unit is outside the audit scope.", "zh-TW": "有 1 個單元不在稽核範圍內。", ja: "対象ユニットが 1 件、監査の対象外です。" },
  { reason: "2 units are outside the audit scope.", en: "2 units are outside the audit scope.", "zh-TW": "有 2 個單元不在稽核範圍內。", ja: "対象ユニットが 2 件、監査の対象外です。" },
] as const;

for (const locale of ["en", "zh-TW", "ja"] as const) {
  for (const example of coverageCountCases) test(`${locale}: source audit coverage displays ${example.reason}`, () => {
    localStorage.setItem(localeStorageKey, locale);
    const report = auditReport();
    report.coverageGaps[0]!.reason = example.reason;
    if (example.reason.includes("outside the audit scope")) {
      report.coverageGaps[0]!.kind = "excluded";
    }
    const { container } = show(report);
    const reportText = [...container.querySelectorAll(".coverage-card, .report-outcome-strip")]
      .map((node) => node.textContent).join(" ");
    expect(reportText).toContain(example[locale]);
    if (locale === "ja") expect(reportText).not.toContain(example.reason);
  });
}

for (const locale of ["en", "zh-TW"]) {
  test(`${locale}: results show candidates separately, readable gaps, and collapsed native technical details`, () => {
    localStorage.setItem(localeStorageKey, locale);
    const report = auditReport();
    const { container } = show(report);
    const audit = container.querySelector('.source-audit')!;
    expect(audit.textContent).toContain(locale === "en" ? "Source audit incomplete: 1 unit remains. Continue with the listed paths." : "原始碼稽核未完成：尚有 1 個單元未完成。請從列出的路徑繼續。");
    expect(audit.textContent).toContain(locale === "en" ? "1 candidate finding remains unresolved." : "尚有 1 個候選問題未解決。");
    expect(audit.textContent).toContain(locale === "en" ? "No confirmed findings in the recorded checks." : "已記錄的檢查中未發現已確認問題。");
    const candidate = audit.querySelector('.source-audit-candidate')!;
    for (const value of ["Candidate title", "Candidate description", "Candidate claim", "src/example.ts:12 — Candidate evidence", "Needs a deployment", "Inspect locally", "Inspect deployment"]) expect(candidate.textContent).toContain(value);
    expect(candidate.querySelector('.status-pill')).toBeNull();
    expect(candidate.querySelector('[class*=severity]')).toBeNull();
    expect(audit.textContent).toContain(locale === "en" ? "Local check" : "本機檢查");
    expect(audit.textContent).toContain(locale === "en" ? "Deployment check" : "部署環境檢查");
    const remaining = within(audit as HTMLElement).getByText(/Injection — request handler/).closest('li')!;
    expect(remaining.textContent).toContain(locale === "en" ? "Blocked" : "受阻");
    expect(remaining.textContent).toContain("src/example.ts");
    expect(remaining.textContent).not.toContain("coverage-one");
    const excluded = within(audit as HTMLElement).getByText(/Authentication — deployment/).closest('li')!;
    expect(excluded.textContent).toContain(locale === "en" ? "Outside the audit scope" : "不在稽核範圍內");
    expect(excluded.textContent).not.toContain(locale === "en" ? "Continue with these paths" : "請從這些路徑繼續");
    const details = audit.querySelector('details')!;
    expect(details.open).toBe(false);
    for (const value of ["synthetic-upstream", "counts_by_role", "counts_by_state", "workflow_recorded", "validators_reexecuted", "projection-digest", "admission-digest", "coverage-one"]) expect(details.textContent).toContain(value);
    expect(latestProblemCount({ runs: [auditRun()], beginnerReports: [report], findings: [], isDemo: false }).count).toBe(0);
    expect(container.textContent).not.toMatch(/not executed|invalid task|retry|Check fixes|尚未執行|重試/iu);
  });

  for (const [units, candidates] of [[0, 0], [0, 1], [0, 2], [1, 0], [2, 0]] as const) {
    test(`${locale}: incomplete framing with ${units} units and ${candidates} candidates`, () => {
      localStorage.setItem(localeStorageKey, locale);
      const audit = sourceAudit();
      audit.coverage_gaps = Array.from({ length: units }, (_, i) => ({ ...audit.coverage_gaps[0]!, coverage_id: `unit-${i}` }));
      audit.unresolved_candidates = Array.from({ length: candidates }, (_, i) => `candidate-${i}`);
      audit.to_validate = [];
      const { container } = render(<I18nProvider><SourceAuditResults audits={[audit]} /></I18nProvider>);
      const expected = units ? locale === "en"
        ? `Source audit incomplete: ${units} ${units === 1 ? "unit remains" : "units remain"}. Continue with the listed paths.`
        : `原始碼稽核未完成：尚有 ${units} 個單元未完成。請從列出的路徑繼續。`
        : candidates ? locale === "en"
          ? `Source audit incomplete: ${candidates} ${candidates === 1 ? "candidate finding remains" : "candidate findings remain"} unresolved.`
          : `原始碼稽核未完成：尚有 ${candidates} 個候選問題未解決。`
          : locale === "en" ? "Source audit incomplete." : "原始碼稽核未完成。";
      expect(container.textContent).toContain(expected);
      if (!units) expect(container.textContent).not.toContain(locale === "en" ? "What was not tested" : "未測試項目");
    });
  }

  test(`${locale}: confirmed findings keep native impact and remediation in priority and detail`, () => {
    localStorage.setItem(localeStorageKey, locale);
    const report = auditReport();
    report.findings = [auditFinding()];
    report.nextSteps = [{ priority: 1, code: "review_finding", findingId: "confirmed-one", family: "source_code", action: report.findings[0]!.nextStep, reason: "Confirmed native title" }];
    const { container } = show(report);
    const priority = container.querySelector('.priority-card')!;
    expect(priority.textContent).toContain("Native impact\nsecond line");
    expect(priority.textContent).toContain("Native remediation\nsecond line");
    fireEvent.click(priority);
    const detail = container.querySelector('.finding-detail')!;
    expect(detail.textContent).toContain("Native impact\nsecond line");
    expect(detail.textContent).toContain("Native remediation\nsecond line");
    expect(detail.textContent).toContain("agent_audit");
    expect(detail.textContent).toContain("admission-one");
    expect(latestProblemCount({ runs: [auditRun()], beginnerReports: [report], findings: [], isDemo: false }).count).toBe(1);
  });
}

const hostile = '</script><script>alert(1)</script>\n<img src=x onerror=alert(1)><svg onload=alert(2)>\n[link](https://evil.example) ![image](data:image/svg+xml,x) javascript:alert(1) data:text/html,x file:///private\n\u202E\u0001\nconst x = `<tag>`;\nreturn x;';
for (const locale of ["en", "zh-TW"]) test(`${locale}: provider strings remain literal text in audit, confirmed finding, and technical details`, () => {
  localStorage.setItem(localeStorageKey, locale);
  const report = auditReport();
  const audit = report.sourceAudits![0]!;
  audit.to_validate[0]!.native_record = { title: hostile, description: hostile, claimed_root_cause: hostile, blockers: [hostile], evidence: [{ file: hostile, line: 1, description: hostile }], validation_plan: { local: hostile, deployment: hostile } };
  audit.coverage_gaps[0]!.label = hostile;
  audit.coverage_gaps[0]!.continuation_paths = [hostile];
  audit.technical_detail.lineage = { [hostile]: hostile };
  audit.method.provider = hostile;
  audit.outcome.incomplete_reason = hostile;
  const finding = auditFinding();
  finding.title = hostile; finding.possibleImpact = hostile; finding.nextStep = hostile; finding.officialReferences = [hostile];
  finding.evidenceReferences[0]!.scannerDetails = { description: hostile, remediation: hostile };
  report.findings = [finding];
  const { container } = show(report);
  expect(container.textContent).toContain(hostile);
  for (const node of container.querySelectorAll('.provider-text')) {
    if (node.textContent === hostile) expect(node.querySelector('a,img,svg,script')).toBeNull();
  }
  expect(container.querySelector('script,img,[onerror],[onload]')).toBeNull();
  for (const node of container.querySelectorAll('[href],[src]')) {
    expect(node.getAttribute('href') ?? node.getAttribute('src')).not.toMatch(/evil|javascript:|data:|file:|private/u);
  }
});

for (const [status, en, zh] of [
  ['planned', 'Not started', '尚未開始'], ['in_progress', 'In progress', '進行中'],
  ['blocked', 'Blocked', '受阻'], ['deferred', 'Deferred', '已延後'],
  ['candidate', 'Unresolved candidate', '候選問題未解決'], ['out_of_scope', 'Outside the audit scope', '不在稽核範圍內'],
] as const) test(`unit status ${status} follows the shared report in both locales`, () => {
  for (const [locale, expected] of [['en', en], ['zh-TW', zh]]) {
    localStorage.setItem(localeStorageKey, locale!);
    const audit = sourceAudit();
    audit.coverage_gaps = [{ ...audit.coverage_gaps[0]!, status }];
    const { container, unmount } = render(<I18nProvider><SourceAuditResults audits={[audit]} /></I18nProvider>);
    const gap = within(container).getByText(/Injection — request handler/).closest('li')!;
    expect(gap.textContent).toContain(expected);
    expect(gap.textContent!.includes('src/example.ts')).toBe(status !== 'out_of_scope');
    unmount();
  }
});

for (const locale of ['en', 'zh-TW']) test(`${locale}: audit progress has no start, restart, pause, cancel, retry, or recovery action`, async () => {
  const { ProgressPage } = await import('../../src/pages/ProgressPage');
  localStorage.setItem(localeStorageKey, locale);
  const execute = vi.fn(async () => {});
  const { container } = render(<I18nProvider><ProgressPage assets={[]} findings={[]} runs={[auditRun()]} report={auditReport()} selectedRunId="audit-run"
    onStart={execute} onRetryLocalhostQuickScan={execute} onFixSetup={vi.fn()} onPause={execute} onResume={execute} onCancel={execute}
  /></I18nProvider>);
  const controls = [...container.querySelectorAll('button')].map((button) => button.textContent).join(' ');
  expect(controls).not.toMatch(/start|restart|pause|cancel|retry|recover|resume|開始|重新|暫停|取消|重試|繼續/iu);
  expect(execute).not.toHaveBeenCalled();
});

for (const [locale, heading, badge] of [
  ["en", "Source audit", "Preview"], ["zh-TW", "原始碼稽核", "預覽"], ["ja", "ソースコード監査", "プレビュー"],
] as const) test(`${locale}: the source audit heading carries a Preview badge`, () => {
  localStorage.setItem(localeStorageKey, locale);
  const { container } = render(<I18nProvider><SourceAuditResults audits={[sourceAudit()]} /></I18nProvider>);
  const title = container.querySelector(".source-audit > h2")!;
  expect(title.firstChild?.textContent).toBe(heading);
  const pill = title.querySelector(".status-pill.status-pill--info")!;
  expect(pill.textContent).toBe(badge);
  expect(pill.querySelector(".status-pill__dot")).toBeNull();
  expect(container.querySelector(".source-audit-candidate .status-pill")).toBeNull();
});

// Every Results surface fed by an admitted source audit carries the same Preview badge;
// a scanner finding, check or gap beside it carries none.
const previewWords = { en: "Preview", "zh-TW": "預覽", ja: "プレビュー" } as const;
const auditTermWords = { en: "Source audit", "zh-TW": "原始碼稽核", ja: "ソースコード監査" } as const;
const auditCheckWords = { en: "Cloudflare source audit", "zh-TW": "Cloudflare 原始碼稽核", ja: "Cloudflare source audit" } as const;
const scannerReason = "Synthetic scanner gap reason.";
const badgeIn = (node: Element | null | undefined) => node?.querySelector(":scope > .status-pill.status-pill--info")?.textContent;
const ownText = (node: Element) => [...node.childNodes]
  .filter((child) => !(child instanceof Element && child.classList.contains("status-pill")))
  .map((child) => child.textContent).join("").trim();
const mixedReport = () => {
  const report = auditReport();
  const audit = auditFinding();
  const { sourceAudit: _omit, ...base } = auditFinding();
  const scanner: BeginnerReportFinding = {
    ...base, findingId: "scanner-one", fingerprint: "scanner-fp", title: "Scanner title", severity: "medium", priority: 40,
    evidenceReferences: [{ evidenceId: "evidence-scanner", engineId: "gitleaks", engineRunId: "scanner-task", detailsFrozen: true,
      artifactSha256: "scanner-digest", observedAt: "2026-11-12T00:01:00Z", summary: "Scanner evidence" }],
  };
  report.findings = [audit, scanner];
  report.nextSteps = [
    { priority: 1, code: "review_finding", findingId: "confirmed-one", family: "source_code", action: audit.nextStep, reason: "Confirmed native title" },
    { priority: 2, code: "review_finding", findingId: "scanner-one", family: "source_code", action: "Rotate the scanner secret.", reason: "Scanner title" },
    ...report.nextSteps,
  ];
  report.actual.checks.push({ taskId: "scanner-task", checkId: "gitleaks", resultKind: "security_check", targetAssetIds: ["asset-status"], status: "tested_complete", testedDimensions: [] });
  report.coverageGaps.push({ kind: "not_tested", class: "coverage_loss", taskId: "scanner-task", targetAssetIds: ["asset-status"],
    dimension: "Secret scanning", reason: scannerReason, nextActionCode: "retry_check", nextAction: scannerReason });
  for (const taskId of ["audit-task", "scanner-task"]) report.coverageGaps.push({ kind: "not_tested", class: "record_note", taskId,
    targetAssetIds: ["asset-status"], dimension: `Note ${taskId}`, reason: `Synthetic note ${taskId}.`, nextActionCode: "preserve_visible_limitation", nextAction: "Keep the note." });
  report.technicalDetails.tasks.push({ ...report.technicalDetails.tasks[0]!, taskId: "scanner-task", status: "completed",
    execution: { kind: "catalog_engine", engineId: "gitleaks", engineVersion: "8.30.0", adapterVersion: "synthetic" } });
  return report;
};
const mixedRun = () => {
  const run = auditRun();
  run.engineRuns.push({ ...run.engineRuns[0]!, id: "scanner-task", engineId: "gitleaks", engineName: "Gitleaks", status: "completed", taskKind: { kind: "catalog_engine" } });
  return run;
};
const showMixed = (report: BeginnerMasterReport, focusedFindingId: string) => render(<I18nProvider><FindingsPage
  report={report} selectedRunId={report.runId} findings={[]} findingGroups={[]} findingGroupEvents={[]} runs={[mixedRun()]}
  focusedFindingId={focusedFindingId} workflowEvents={[]} busy={false}
  onUpdateWorkflow={async () => true} onGroupFindings={async () => true} onUngroupFindings={async () => {}}
  onOpenCoverage={vi.fn()} onOpenProgress={vi.fn()} onOpenExport={vi.fn()}
/></I18nProvider>);

for (const locale of ["en", "zh-TW", "ja"] as const) {
  const preview = previewWords[locale];
  test(`${locale}: audit-derived Results surfaces carry the Preview badge and scanner ones do not`, () => {
    localStorage.setItem(localeStorageKey, locale);
    const { container } = showMixed(mixedReport(), "confirmed-one");
    const byText = (selector: string, value: string) => [...container.querySelectorAll(selector)].find((node) => node.textContent?.includes(value));

    expect(badgeIn(container.querySelector(".source-audit > h2"))).toBe(preview);
    expect(badgeIn(byText(".priority-card", "Confirmed native title")?.querySelector(".priority-card__status"))).toBe(preview);
    expect(byText(".priority-card", "Scanner title")?.querySelector(".status-pill--info")).toBeNull();
    expect(badgeIn(byText(".finding-row", "Confirmed native title")?.querySelector(".finding-row__top"))).toBe(preview);
    expect(byText(".finding-row", "Scanner title")?.querySelector(".status-pill--info")).toBeNull();
    expect(badgeIn(container.querySelector(".finding-detail__header .tag-row"))).toBe(preview);

    const steps = [...container.querySelectorAll("ol.detail-list > li")];
    expect(badgeIn(steps.find((li) => li.textContent?.includes("Confirmed native title"))?.querySelector("strong"))).toBe(preview);
    expect(steps.find((li) => li.textContent?.includes("Scanner title"))?.querySelector(".status-pill--info")).toBeNull();
    expect(steps.filter((li) => badgeIn(li.querySelector(":scope > strong")) === preview)).toHaveLength(2);

    const labels = [...container.querySelectorAll(".coverage-card li > strong")];
    expect(badgeIn(labels.find((strong) => ownText(strong) === auditCheckWords[locale]))).toBe(preview);
    expect(labels.find((strong) => ownText(strong) === "Gitleaks")?.querySelector(".status-pill--info")).toBeNull();
    const gaps = [...container.querySelectorAll(".coverage-card li")].filter((li) => !li.textContent?.includes(auditCheckWords[locale]) && !li.textContent?.includes("Gitleaks"));
    expect(gaps.find((li) => li.textContent?.includes(scannerReason))?.querySelector(".status-pill--info")).toBeNull();
    expect(gaps.find((li) => li.textContent?.includes("Note scanner-task"))?.querySelector(".status-pill--info")).toBeNull();
    expect(badgeIn(gaps.find((li) => li.textContent?.includes("Note audit-task"))?.querySelector(":scope > strong"))).toBe(preview);
    expect(gaps.filter((li) => badgeIn(li.querySelector(":scope > strong")) === preview)).toHaveLength(2);

    const technical = [...container.querySelectorAll(".report-end-matter .evidence-item")];
    const auditTerm = technical.flatMap((item) => [...item.querySelectorAll("dt")]).find((dt) => ownText(dt) === auditTermWords[locale]);
    expect(badgeIn(auditTerm)).toBe(preview);
    expect(technical.find((item) => item.textContent?.includes("8.30.0"))?.querySelector(".status-pill--info")).toBeNull();
  });

  test(`${locale}: a scanner finding detail has no Preview badge`, () => {
    localStorage.setItem(localeStorageKey, locale);
    const { container } = showMixed(mixedReport(), "scanner-one");
    expect(container.querySelector(".finding-detail__header h2")?.textContent).toBe("Scanner title");
    expect(container.querySelector(".finding-detail__header .status-pill--info")).toBeNull();
  });

  test(`${locale}: grouped audit findings mark each member as Preview`, () => {
    localStorage.setItem(localeStorageKey, locale);
    const report = auditReport();
    const second = { ...auditFinding(), findingId: "confirmed-two", fingerprint: "native-two", title: "Second native title" };
    report.findings = [auditFinding(), second];
    report.problemGroups = [{ groupId: "audit-group", ruleVersion: "code-location-1", kind: "code_weakness", title: "Confirmed native title",
      targetAssetId: "asset-status", representativeFindingId: "confirmed-one", findingIds: ["confirmed-one", "confirmed-two"] }];
    const { container } = show(report);
    const members = [...container.querySelectorAll(".problem-group-members li")];
    expect(members).toHaveLength(2);
    for (const member of members) expect(badgeIn(member.querySelector(".tag-row"))).toBe(preview);
  });

  test(`${locale}: a problem group led by a scanner finding with an audit member carries the Preview badge`, () => {
    localStorage.setItem(localeStorageKey, locale);
    const report = mixedReport();
    report.problemGroups = [{ groupId: "mixed-group", ruleVersion: "code-location-1", kind: "code_weakness", title: "Scanner title",
      targetAssetId: "asset-status", representativeFindingId: "scanner-one", findingIds: ["scanner-one", "confirmed-one"] }];
    const { container } = showMixed(report, "scanner-one");
    const cards = [...container.querySelectorAll(".priority-card")].filter((card) => card.querySelector(".priority-card__count"));
    expect(cards).toHaveLength(1);
    expect(badgeIn(cards[0]!.querySelector(".priority-card__status"))).toBe(preview);
    const rows = [...container.querySelectorAll(".finding-row")].filter((row) => row.querySelector(".finding-row__count"));
    expect(rows).toHaveLength(1);
    expect(badgeIn(rows[0]!.querySelector(".finding-row__top"))).toBe(preview);
  });

  test(`${locale}: the asset board, affected assets and case groups mark audit content as Preview`, () => {
    localStorage.setItem(localeStorageKey, locale);
    const report = mixedReport();
    const { container } = render(<I18nProvider><FindingsPage
      report={report} selectedRunId={report.runId} findings={[]} findingGroupEvents={[]} runs={[mixedRun()]}
      findingGroups={[{ id: "case-group", caseId: report.caseId, title: "Case group", findingIds: ["confirmed-one", "scanner-one"],
        rationale: "Same owner", groupedBy: "Owner", createdAt: "2026-11-12T00:02:00Z" }]}
      focusedFindingId="confirmed-one" workflowEvents={[]} busy={false}
      onUpdateWorkflow={async () => true} onGroupFindings={async () => true} onUngroupFindings={async () => {}}
      onOpenCoverage={vi.fn()} onOpenProgress={vi.fn()} onOpenExport={vi.fn()}
    /></I18nProvider>);
    // The audit is incomplete for this asset, so its row adds the audit continuation.
    expect(badgeIn(container.querySelector(".asset-result-row__outcome > span"))).toBe(preview);
    // Report order puts the audit finding first, so it is the asset's top issue.
    expect(badgeIn(container.querySelector(".affected-asset-row__identity small"))).toBe(preview);
    const lists = [
      container.querySelector("section[aria-labelledby='finding-groups-title']"),
      container.querySelector("#finding-group-management-title")?.closest("details"),
    ];
    for (const list of lists) {
      const items = [...list?.querySelectorAll(".detail-list > li") ?? []];
      expect(items).toHaveLength(2);
      expect(badgeIn(items.find((li) => li.textContent?.includes("Confirmed native title")))).toBe(preview);
      expect(items.find((li) => li.textContent?.includes("Scanner title"))?.querySelector(".status-pill--info")).toBeNull();
    }
  });

  test(`${locale}: the asset board shows no Preview badge when the audit left nothing to continue`, () => {
    localStorage.setItem(localeStorageKey, locale);
    const report = mixedReport();
    report.actual.checks = report.actual.checks.map((check) => check.taskId === "audit-task" ? { ...check, status: "tested_complete" as const } : check);
    report.coverageGaps = report.coverageGaps.filter((gap) => gap.taskId !== "audit-task");
    const { container } = showMixed(report, "confirmed-one");
    expect(container.querySelector(".asset-result-row__outcome > span")?.textContent).toBeTruthy();
    expect(container.querySelector(".asset-result-row__outcome .status-pill--info")).toBeNull();
  });
}

// Run-level places: Progress run rows and task rows, and the Results run selector.
const scannerRun = () => {
  const audit = auditRun();
  return { ...audit, id: "scanner-run", label: "Scan 2", sequence: 2, status: "completed" as const, engineRuns: [{
    ...audit.engineRuns[0]!, id: "scanner-task", engineId: "gitleaks", engineName: "Gitleaks", status: "completed" as const, taskKind: { kind: "catalog_engine" } }] };
};
const runName = (locale: "en" | "zh-TW" | "ja", sequence: number) => locale === "zh-TW" ? `第 ${sequence} 次掃描` : `Scan ${sequence}`;
const previewBadges = (node: Element | null | undefined) => [...node?.querySelectorAll(".preview-badge") ?? []].map((pill) => pill.textContent);
const showProgress = (selectedRunId: string) => render(<I18nProvider><ProgressPage assets={[]} findings={[]}
  runs={[scannerRun(), auditRun()]} selectedRunId={selectedRunId}
  onStart={async () => {}} onRetryLocalhostQuickScan={async () => {}} onFixSetup={vi.fn()} onPause={async () => {}} onResume={async () => {}} onCancel={async () => {}}
/></I18nProvider>);

for (const locale of ["en", "zh-TW", "ja"] as const) {
  const preview = previewWords[locale];
  test(`${locale}: Progress marks the admitted audit run and its task as Preview`, () => {
    localStorage.setItem(localeStorageKey, locale);
    const { container } = showProgress("audit-run");
    const pickerRow = (sequence: number) => [...container.querySelectorAll(".run-picker__item strong")]
      .find((strong) => strong.firstChild?.textContent === runName(locale, sequence));
    expect(previewBadges(pickerRow(1))).toEqual([preview]);
    expect(previewBadges(pickerRow(2))).toEqual([]);
    const historyRow = (sequence: number) => [...container.querySelectorAll(".history-row__copy strong")]
      .find((strong) => strong.firstChild?.textContent === runName(locale, sequence));
    expect(previewBadges(historyRow(1))).toEqual([preview]);
    expect(previewBadges(historyRow(2))).toEqual([]);
    expect(previewBadges(container.querySelector(".run-overview__meta"))).toEqual([preview]);
    const taskRows = container.querySelectorAll(".engine-row:not(.engine-row--aggregate) .engine-row__identity strong");
    expect(taskRows).toHaveLength(1);
    expect(previewBadges(taskRows[0])).toEqual([preview]);
    expect(taskRows[0]!.querySelector(":scope > .status-pill.status-pill--info .status-pill__dot")).toBeNull();
  });

  test(`${locale}: Progress shows no Preview badge for an ordinary scanner run`, () => {
    localStorage.setItem(localeStorageKey, locale);
    const { container } = showProgress("scanner-run");
    expect(container.querySelector(".run-overview__meta")?.textContent).toContain(runName(locale, 2));
    expect(previewBadges(container.querySelector(".run-overview__meta"))).toEqual([]);
    const taskRows = container.querySelectorAll(".engine-row .engine-row__identity strong");
    expect(taskRows.length).toBeGreaterThan(0);
    for (const row of taskRows) expect(previewBadges(row)).toEqual([]);
  });

  test(`${locale}: the Results run selector appends Preview to the audit run only`, () => {
    localStorage.setItem(localeStorageKey, locale);
    const report = auditReport();
    const { container } = render(<I18nProvider><FindingsPage
      report={report} selectedRunId={report.runId} findings={[]} findingGroups={[]} findingGroupEvents={[]} runs={[scannerRun(), auditRun()]}
      workflowEvents={[]} busy={false} onSelectRun={vi.fn()}
      onUpdateWorkflow={async () => true} onGroupFindings={async () => true} onUngroupFindings={async () => {}}
      onOpenCoverage={vi.fn()} onOpenProgress={vi.fn()} onOpenExport={vi.fn()}
    /></I18nProvider>);
    const options = [...container.querySelectorAll<HTMLOptionElement>(".select-filter select option")]
      .filter((option) => option.value === "audit-run" || option.value === "scanner-run");
    expect(options.map((option) => [option.value, option.textContent])).toEqual([
      ["scanner-run", runName(locale, 2)],
      ["audit-run", `${runName(locale, 1)} · ${preview}`],
    ]);
  });
}

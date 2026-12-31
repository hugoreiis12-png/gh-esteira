/** @typedef {import("../types.js").AuditFinding} AuditFinding */
/** @typedef {import("../types.js").AuditRecord} AuditRecord */
/** @typedef {import("../types.js").AuditSeverity} AuditSeverity */
import { readJson, writeFile } from "../lib/fs-tools.mjs";
import { auditAdvisory } from "../hermes/advisory.mjs";
import { sbomSummary } from "./manifests.mjs";
import { render } from "./report.mjs";
import { SEVERITY_ORDER, readAuditConfig, scanDependencies } from "./scan.mjs";

export { SEVERITY_ORDER, readAuditConfig };

/**
 * `gh esteira audit` (M4): CWE/CVE advisories for the project's dependency
 * set — local manifests == the repository content (the GitHub-repo scan rides
 * on CI running this command against the checkout). Concise findings, each
 * with a concrete fix ("upgrade X to >= Y"), plus persisted record.
 * `llm: false` skips the Hermes triage; any LLM failure degrades silently.
 */
/** @param {{ root: string, json?: boolean, fetchImpl?: import("../types.js").FetchImpl, timeoutMs?: number, llm?: boolean, quiet?: boolean, vltRun?: import("./vlt.mjs").VltRunner }} input */
export async function runAudit({ root, json = false, fetchImpl, timeoutMs, llm = true, quiet = false, vltRun }) {
  const manifest = readJson(root, ".esteira/project.json");
  const config = readAuditConfig(root);
  const scan = await scanDependencies({ root, config, fetchImpl, timeoutMs, vltRun });
  const { findings } = scan;
  const summary = sbomSummary(scan.sbom);

  /** @type {Partial<Record<AuditSeverity, number>>} */
  const counts = {};
  for (const severity of /** @type {AuditSeverity[]} */ (["critical", "high", "medium", "low", "unknown"])) {
    counts[severity] = findings.filter((f) => f.severity === severity).length;
  }
  const blockers = findings
    .filter((f) => (SEVERITY_ORDER[f.severity] ?? 0) >= (SEVERITY_ORDER[config.failOn] ?? 3));
  const verdict = blockers.length > 0 || scan.blocked ? "reproved" : "clean";

  // Hermes triage (advisory only): rank fixes, flag false positives, suggest
  // upgrade commands. Never blocks the pipeline; any failure degrades here.
  /** @type {import("../types.js").AuditRecord["advisory"]} */
  let advisory = null;
  if (llm && findings.length > 0) {
    try {
      const preliminary = /** @type {import("../types.js").AuditRecord} */ ({
        schemaVersion: 1, tool: "@esteira/cli", kind: "cve-audit", generatedAt: new Date().toISOString(),
        root, sources: config.sources,
        verdict, counts, sbom: summary, advisoryCount: findings.length,
        blockers: blockers.length, failOn: config.failOn, findings,
        advisory: null, note: null,
      });
      advisory = await auditAdvisory({ manifest, record: preliminary, fetchImpl });
    } catch {
      advisory = null;
    }
  }
  if (advisory?.error && !quiet) {
    process.stdout.write(`[hermes] triage indisponível (${advisory.error}) — audit seguiu sem o LLM.\n`);
  }

  /** @type {AuditRecord} */
  const record = {
    schemaVersion: 1,
    tool: "@esteira/cli",
    kind: "cve-audit",
    generatedAt: new Date().toISOString(),
    root,
    sources: config.sources,
    failOn: config.failOn,
    verdict,
    counts,
    sbom: summary,
    advisoryCount: findings.length,
    blockers: blockers.length,
    findings,
    advisory,
    note: [...scan.notes, scan.offline].filter(Boolean).join("; ") || null,
  };

  try {
    writeFile(root, ".esteira/audits/latest.json", `${JSON.stringify(record, null, 2)}\n`);
    record.path = ".esteira/audits/latest.json";
  } catch {
    record.path = null;
  }

  const exitCode = verdict === "reproved" ? 1 : 0;
  if (json) {
    process.stdout.write(`${JSON.stringify(record, null, 2)}\n`);
  } else {
    process.stdout.write(`${render(record)}\n`);
  }
  return { ...record, exitCode };
}

/** @typedef {import("../types.js").AuditFinding} AuditFinding */
/** @typedef {import("../types.js").Finding} Finding */
/** @typedef {import("../types.js").Manifest} Manifest */
/** @typedef {import("../types.js").Severity} Severity */
/** @typedef {import("../types.js").StagedFile} StagedFile */
/** @typedef {{ fetchImpl?: import("../types.js").FetchImpl, vltRun?: import("../audit/vlt.mjs").VltRunner }} ScanSources */
import fs from "node:fs";
import { extractCommit, makeTempPlayground, stageCommit } from "../playground/workspace.mjs";
import { isDependencyFile } from "../audit/manifests.mjs";
import { SEVERITY_ORDER, readAuditConfig, scanDependencies } from "../audit/scan.mjs";

// The gate compares candidate and baseline, so no advisory may lack its severity.
const MAX_DETAILS = 500;
// Lockfiles neither vlt nor the OSV pass reads: their pins go unverified.
const UNREAD_LOCKS = /(?:^|\/)(?:yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|poetry\.lock|uv\.lock|Pipfile\.lock)$/;

const isMalware = (/** @type {AuditFinding} */ f) => f.kind === "malware" || f.id.startsWith("MAL-");
const keyOf = (/** @type {AuditFinding} */ f) => `${f.id} ${f.package}@${f.version}`;

/** @param {Severity} severity @param {string} rule @param {string} file @param {string} message @returns {Finding} */
const finding = (severity, rule, file, message) => ({ check: "dependencies", severity, rule, file, line: null, message });

/** Scans the manifests of one commit, never the working tree. */
async function scanCommit(/** @type {string} */ root, /** @type {string} */ commit, /** @type {ReturnType<typeof readAuditConfig>} */ config, /** @type {ScanSources} */ sources) {
  const dir = makeTempPlayground("esteira-deps-");
  try {
    extractCommit(root, commit, dir);
    return await scanDependencies({ root: dir, config, ...sources });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** @param {AuditFinding} f @returns {Finding} */
function blocked(f) {
  const fix = f.fixed.length ? `; corrija para ${f.fixed[f.fixed.length - 1]} ou superior` : "";
  return finding("high", isMalware(f) ? "malicious-dependency" : "vulnerable-dependency", f.source,
    `${f.package}@${f.version}: ${f.id} (${f.severity}) ${f.summary}${fix}`);
}

/** Why the analysis cannot be trusted. @param {Awaited<ReturnType<typeof scanDependencies>>} scan @returns {Finding[]} */
function coverage(scan) {
  const notes = scan.notes.join("; ");
  if (scan.offline || scan.blocked || scan.vltIncomplete) {
    return [finding("high", "dependency-audit-unavailable", "*", `A auditoria de dependências não terminou — nada é liberado sem ela: ${scan.offline ?? notes}`)];
  }
  if (!scan.vltAvailable && scan.sbom.some((item) => item.ecosystem === "npm")) {
    return [finding("low", "dependency-audit-partial", "*", "Sem vlt: só as dependências diretas do npm foram auditadas.")];
  }
  return [];
}

/**
 * When the change set touches a manifest or lockfile, audits the resulting
 * dependencies. Malware always blocks; vulnerabilities at `audit.failOn` block
 * only when the baseline did not already have them.
 * @param {{ root: string, files: StagedFile[], manifest: Manifest | null, revision?: string, baselineRef: string | null } & ScanSources} input
 * @returns {Promise<Finding[]>}
 */
export async function checkDependencies({ root, files, manifest, revision, baselineRef, fetchImpl, vltRun }) {
  const touched = files.filter((f) => isDependencyFile(f.path));
  if (touched.length === 0) return [];
  const config = { ...readAuditConfig(root, manifest), maxDetails: MAX_DETAILS };
  const sources = { fetchImpl, vltRun };
  const scan = await scanCommit(root, revision ?? stageCommit(root), config, sources);
  const severe = scan.findings.filter((f) => isMalware(f) || SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[config.failOn]);
  const before = severe.length && baselineRef ? await scanCommit(root, baselineRef, config, sources) : null;
  const known = new Set(before?.findings.map(keyOf));
  const introduced = severe.filter((f) => isMalware(f) || !known.has(keyOf(f)));
  const old = severe.length - introduced.length;
  return [
    ...introduced.map(blocked),
    ...(old ? [finding("low", "preexisting-vulnerable-dependencies", "*", `${old} advisory(s) que já existiam antes desta mudança — rode gh esteira audit.`)] : []),
    ...coverage(scan),
    ...touched.filter((f) => UNREAD_LOCKS.test(f.path)).map((f) => finding("low", "lockfile-not-audited", f.path, "Este lockfile não é lido pela auditoria: as versões fixadas nele não foram verificadas.")),
  ];
}

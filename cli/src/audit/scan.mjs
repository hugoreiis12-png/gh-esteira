/** @typedef {import("../types.js").AuditFinding} AuditFinding */
/** @typedef {import("../types.js").AuditSeverity} AuditSeverity */
/** @typedef {import("../types.js").Manifest} Manifest */
/** @typedef {import("../types.js").SbomItem} SbomItem */
import { readJson, errorLine } from "../lib/fs-tools.mjs";
import { collectDependencies, manifestFolders } from "./manifests.mjs";
import { collectCves } from "./osv.mjs";
import { runVltAudit } from "./vlt.mjs";

/** @type {Record<AuditSeverity, number>} */
export const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };

/**
 * Audit policy from .esteira/project.json (written by `gh esteira init`).
 * The gate passes the manifest it trusts; the CLI reads the working tree's.
 * @param {string} root @param {Manifest | null} [manifest]
 * @returns {{ failOn: AuditSeverity, maxDetails: number, sources: string[], engine: "auto" | "vlt" | "osv" }}
 */
export function readAuditConfig(root, manifest = readJson(root, ".esteira/project.json")) {
  const audit = /** @type {any} */ (manifest)?.audit ?? {};
  return {
    // severity at/above which audit blocks; unknown values fall back to "high"
    failOn: Object.hasOwn(SEVERITY_ORDER, audit.failOn) ? audit.failOn : "high",
    maxDetails: audit.maxDetails ?? 40,  // advisory detail fetch cap
    sources: audit.sources ?? ["local", "github"],
    // "vlt" requires vlt and fails closed; "auto" uses it when installed.
    engine: audit.engine === "vlt" || audit.engine === "osv" ? audit.engine : "auto",
  };
}

/** Drops the advisories both sources reported for the same package version. @param {AuditFinding[]} findings */
const unique = (findings) => [...new Map(findings.map((f) => [`${f.id}\u0000${f.package}@${f.version}`, f])).values()];

/**
 * Advisories of every dependency under `root`: vlt for the npm projects it can
 * analyse (transitive included), OSV.dev for the rest.
 * @param {{ root: string, config: ReturnType<typeof readAuditConfig>, fetchImpl?: import("../types.js").FetchImpl, timeoutMs?: number, vltRun?: import("./vlt.mjs").VltRunner }} input
 */
export async function scanDependencies({ root, config, fetchImpl, timeoutMs, vltRun }) {
  const sbom = collectDependencies(root);
  const vlt = config.engine === "osv" ? null : await runVltAudit({ root, folders: manifestFolders(root), run: vltRun });
  const rest = sbom.filter((item) => !(item.ecosystem === "npm" && vlt?.covered.has(item.source)));
  /** @type {AuditFinding[]} */
  let osv = [];
  let offline = null;
  try {
    if (rest.length > 0) osv = await collectCves(rest, { fetchImpl, timeoutMs, maxDetails: config.maxDetails });
  } catch (error) {
    offline = `Fonte de advisories inacessível — a auditoria rodou offline: ${errorLine(error)}`;
  }
  const findings = unique([...(vlt?.findings ?? []), ...osv])
    .sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || a.package.localeCompare(b.package));
  const missing = config.engine === "vlt" && !vlt ? ["vlt não encontrado: instale com `npm install -g vlt` (Node ≥ 22.22)"] : [];
  return {
    sbom, findings, offline,
    notes: [...(vlt?.notes ?? []), ...missing],
    vltAvailable: Boolean(vlt),
    vltIncomplete: vlt?.incomplete ?? false,
    blocked: config.engine === "vlt" && (!vlt || vlt.incomplete),
  };
}

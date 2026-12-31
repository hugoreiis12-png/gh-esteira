/** @typedef {import("../types.js").AuditFinding} AuditFinding */
/** @typedef {import("../types.js").AuditSeverity} AuditSeverity */
/** @typedef {(args: string[], cwd: string) => Promise<string>} VltRunner returns vlt's stdout */
/** @typedef {{ findings: AuditFinding[], covered: Set<string>, notes: string[], incomplete: boolean }} VltOutcome */
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { readJson, errorLine } from "../lib/fs-tools.mjs";

const execFileAsync = promisify(execFile);
export const VLT_VERSION = "1.10.1";
const TIMEOUT_MS = 180_000;
const MAX_OUTPUT_BYTES = 32 * 1024 * 1024;
// Only the public registry gets security data from vlt.
const REGISTRY_FLAG = "--registries=npm=https://registry.npmjs.org/";
const LOCKFILES = ["package-lock.json", "vlt-lock.json"];
const SEVERITIES = new Set(["critical", "high", "medium", "low"]);

/** @param {string} file @returns {string[]} argv prefix that runs this vlt */
const asCommand = (file) => (file.endsWith(".js") ? [process.execPath, file] : [file]);

/**
 * Installed vlt: ESTEIRA_VLT (path, or "off") else PATH. Never downloaded here.
 * @param {NodeJS.ProcessEnv} [env] @returns {string[] | null}
 */
export function findVlt(env = process.env) {
  if (env.ESTEIRA_VLT === "off") return null;
  if (env.ESTEIRA_VLT) return asCommand(env.ESTEIRA_VLT);
  // Relative PATH entries are skipped so a repository cannot plant its own vlt.
  const folders = (env.PATH ?? env.Path ?? "").split(path.delimiter).filter((dir) => path.isAbsolute(dir));
  for (const dir of folders) {
    // Windows npm shims are .cmd files, which need a shell: run the script instead.
    const file = process.platform === "win32"
      ? path.join(dir, "node_modules", "vlt", "vlt.js")
      : path.join(dir, "vlt");
    if (fs.existsSync(file)) return asCommand(file);
  }
  return null;
}

/** @param {string[]} command @returns {VltRunner} */
function runnerFor([bin, ...prefix]) {
  return async (args, cwd) => {
    const { stdout } = await execFileAsync(bin, [...prefix, ...args], {
      cwd, encoding: "utf8", timeout: TIMEOUT_MS, maxBuffer: MAX_OUTPUT_BYTES,
      env: { ...process.env, VLT_TELEMETRY: "0", DO_NOT_TRACK: "1" },
    });
    return stdout;
  };
}

/** Workspace folders recorded by npm's lockfile. @param {string} dir @returns {string[]} */
function workspacesOf(dir) {
  const packages = readJson(dir, "package-lock.json")?.packages ?? {};
  return Object.keys(packages).filter((key) => key && !key.includes("node_modules") && !key.startsWith(".."));
}

/** Copies only manifests and lockfile, so the user's project is never written. */
function copyManifests(/** @type {string} */ from, /** @type {string} */ to, /** @type {string[]} */ workspaces) {
  const lock = LOCKFILES.find((name) => fs.existsSync(path.join(from, name)));
  const files = ["package.json", lock ?? "", ...workspaces.map((w) => `${w}/package.json`)].filter(Boolean);
  for (const file of files) {
    if (!fs.existsSync(path.join(from, file))) continue;
    fs.mkdirSync(path.dirname(path.join(to, file)), { recursive: true });
    fs.copyFileSync(path.join(from, file), path.join(to, file));
  }
}

/** @param {any} report `vlt audit --view=json` @param {string} source @returns {AuditFinding[]} */
export function parseVltReport(report, source) {
  const packages = Object.values(report?.summary ?? {}).flat();
  return packages.flatMap((/** @type {any} */ pkg) => (pkg.findings ?? []).map((/** @type {any} */ f) => ({
    id: String(f.ghsa ?? f.cve ?? `${f.kind}:${pkg.name}`),
    package: String(pkg.name),
    version: String(pkg.version),
    source,
    severity: /** @type {AuditSeverity} */ (SEVERITIES.has(f.severity) ? f.severity : "unknown"),
    summary: String(f.title ?? f.kind),
    fixed: f.patched ? [String(f.patched)] : [],
    ecosystem: /** @type {const} */ ("npm"),
    kind: String(f.kind ?? ""),
  })));
}

/** Audits one npm project inside a throwaway copy. @param {string} dir @param {string[]} workspaces @param {VltRunner} run */
async function auditProject(dir, workspaces, run) {
  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "esteira-vlt-"));
  try {
    copyManifests(dir, sandbox, workspaces);
    await run(["install", REGISTRY_FLAG, "--view=json"], sandbox);
    // Level "none": findings do not change vlt's exit code; failOn decides here.
    return JSON.parse(await run(["audit", REGISTRY_FLAG, "--view=json", "--audit-level=none"], sandbox));
  } finally {
    fs.rmSync(sandbox, { recursive: true, force: true });
  }
}

/** A folder vlt can audit: it declares a package and pins it with a lockfile. */
const hasLockfile = (/** @type {string} */ dir) =>
  fs.existsSync(path.join(dir, "package.json")) && LOCKFILES.some((name) => fs.existsSync(path.join(dir, name)));

/** Adds one project's report to the outcome. */
function record(/** @type {VltOutcome} */ outcome, /** @type {any} */ report, /** @type {string} */ folder, /** @type {string[]} */ workspaces) {
  const source = path.posix.join(folder, "package.json");
  outcome.findings.push(...parseVltReport(report, source));
  outcome.notes.push(`vlt analisou ${report.scannedCount ?? 0} pacote(s) de ${folder || "."} (inclui transitivas)`);
  if (report.incomplete) {
    outcome.incomplete = true;
    outcome.notes.push(`análise incompleta do vlt em ${folder || "."} — OSV.dev usado como complemento`);
    return;
  }
  for (const member of ["", ...workspaces]) outcome.covered.add(path.posix.join(folder, member, "package.json"));
}

/**
 * Audits every npm project of the repository that has a lockfile. `covered`
 * lists the manifests fully analysed; the caller sends the rest to OSV.dev.
 * @param {{ root: string, folders: string[], command?: string[] | null, run?: VltRunner }} input
 * @returns {Promise<VltOutcome | null>} null when vlt is not installed
 */
export async function runVltAudit({ root, folders, command = findVlt(), run }) {
  const runner = run ?? (command ? runnerFor(command) : null);
  if (!runner) return null;
  /** @type {VltOutcome} */
  const outcome = { findings: [], covered: new Set(), notes: [], incomplete: false };
  for (const folder of folders) {
    const dir = path.join(root, folder);
    if (!hasLockfile(dir) || outcome.covered.has(path.posix.join(folder, "package.json"))) continue;
    const workspaces = workspacesOf(dir);
    try {
      record(outcome, await auditProject(dir, workspaces, runner), folder, workspaces);
    } catch (error) {
      outcome.incomplete = true;
      outcome.notes.push(`vlt falhou em ${folder || "."}: ${errorLine(error)}`);
    }
  }
  return outcome;
}

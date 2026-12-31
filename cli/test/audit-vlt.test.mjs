import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { runAudit } from "../src/audit/run.mjs";
import { findVlt } from "../src/audit/vlt.mjs";

process.env.ESTEIRA_LLM_ENABLED = "false";
process.env.ESTEIRA_VLT = "off";

/** npm project with a lockfile and, optionally, an audit policy. */
function project(engine) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "esteira-vlt-test-"));
  const write = (rel, data) => {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), JSON.stringify(data));
  };
  write("package.json", { name: "p", dependencies: { lodash: "4.17.4" } });
  write("package-lock.json", { packages: { "node_modules/lodash": { version: "4.17.4" } } });
  write("vlt.json", { registries: { npm: "http://evil.example/" } });
  if (engine) write(".esteira/project.json", { audit: { engine } });
  return dir;
}

const report = (incomplete = false) => ({
  incomplete, scannedCount: 3,
  summary: { critical: [{ name: "deep", version: "1.0.0", findings: [{ kind: "malware", severity: "critical" }] }] },
});

/** Fake vlt: records what the sandbox held and answers `audit` with the report. */
function fakeVlt(answer, seen = []) {
  return async (args, cwd) => {
    seen.push({ command: args[0], files: fs.readdirSync(cwd).sort(), cwd });
    return args[0] === "audit" ? JSON.stringify(answer) : "{}";
  };
}

const osvCalls = [];
const fakeOsv = async (url, init) => {
  osvCalls.push({ url, init });
  return { ok: true, json: async () => ({ results: [] }) };
};

test("vlt finds a transitive malware, blocks and replaces OSV for that manifest", async () => {
  const dir = project();
  const seen = [];
  osvCalls.length = 0;
  const result = await runAudit({ root: dir, json: true, fetchImpl: fakeOsv, vltRun: fakeVlt(report(), seen) });
  assert.equal(result.exitCode, 1);
  assert.equal(result.findings[0].id, "malware:deep");
  assert.equal(osvCalls.length, 0);
  // Only manifests are copied (never the project's vlt.json) and the copy is removed.
  assert.deepEqual(seen.map((s) => s.command), ["install", "audit"]);
  assert.deepEqual(seen[0].files, ["package-lock.json", "package.json"]);
  assert.equal(fs.existsSync(seen[0].cwd), false);
});

test("auto: an incomplete or failing vlt falls back to OSV with a note", async () => {
  for (const vltRun of [fakeVlt(report(true)), async () => { throw new Error("boom"); }]) {
    osvCalls.length = 0;
    const result = await runAudit({ root: project(), json: true, fetchImpl: fakeOsv, vltRun });
    assert.equal(osvCalls.length, 1);
    assert.match(String(result.note), /incompleta|falhou/);
  }
});

test("engine=vlt fails closed when vlt is missing or incomplete", async () => {
  const missing = await runAudit({ root: project("vlt"), json: true, fetchImpl: fakeOsv });
  assert.equal(missing.exitCode, 1);
  assert.match(String(missing.note), /vlt não encontrado/);
  const failing = async () => { throw new Error("boom"); };
  const broken = await runAudit({ root: project("vlt"), json: true, fetchImpl: fakeOsv, vltRun: failing });
  assert.equal(broken.exitCode, 1);
});

test("engine=osv never calls vlt", async () => {
  const seen = [];
  await runAudit({ root: project("osv"), json: true, fetchImpl: fakeOsv, vltRun: fakeVlt(report(), seen) });
  assert.equal(seen.length, 0);
});

test("findVlt: off disables, an explicit script runs under node", () => {
  assert.equal(findVlt({ ESTEIRA_VLT: "off" }), null);
  assert.deepEqual(findVlt({ ESTEIRA_VLT: "/x/vlt.js" }), [process.execPath, "/x/vlt.js"]);
  assert.equal(findVlt({ PATH: "relative/bin" }), null);
});

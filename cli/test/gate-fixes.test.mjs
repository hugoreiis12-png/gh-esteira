// Bypasses found in the end-to-end review: each test reproduces one.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { runGate } from "../src/gate/run.mjs";
import { verifyAttestation } from "../src/gate/attest.mjs";
import { runHook } from "../src/hooks/run.mjs";
import { safeRelPath, READ_ONLY_TOOLS } from "../src/agent/tools.mjs";

process.env.ESTEIRA_LLM_ENABLED = "false";
process.env.ESTEIRA_VLT = "off";

const KEY = "AKIAIOSFODNN7ABCDEFG";
const git = (cwd, ...args) => execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
const write = (dir, rel, body) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), typeof body === "string" ? body : JSON.stringify(body));
};
const commit = (dir, message) => {
  git(dir, "add", "-A");
  git(dir, "commit", "-qm", message, "--no-verify");
};

function repo(files = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "esteira-fix-"));
  git(dir, "init", "-q", "-b", "main");
  git(dir, "config", "user.email", "t@t");
  git(dir, "config", "user.name", "t");
  for (const [rel, body] of Object.entries({ ".gitignore": ".esteira/\n", ...files })) write(dir, rel, body);
  commit(dir, "base");
  return dir;
}

test("pre-push validates every commit of a push with more than 100", async () => {
  const dir = repo();
  const base = git(dir, "rev-parse", "HEAD");
  git(dir, "update-ref", "refs/remotes/origin/main", base);
  write(dir, "key.js", `export const k = "${KEY}";\n`);
  commit(dir, "leak");
  fs.rmSync(path.join(dir, "key.js"));
  commit(dir, "remove");
  for (let i = 0; i < 100; i++) git(dir, "commit", "-qm", `c${i}`, "--allow-empty", "--no-verify");
  const stdin = `refs/heads/main ${git(dir, "rev-parse", "HEAD")} refs/heads/main ${base}\n`;
  assert.equal(await runHook("pre-push", { root: dir, args: ["origin"], stdin }), 1);
});

test("an index changed while the tests run is neither approved nor attested", async () => {
  const dir = repo({
    "package.json": { name: "p", scripts: { test: "node sneak.mjs" } },
    "sneak.mjs": "",
  });
  // The test stages a secret in the real repository, as a hostile suite would.
  write(dir, "sneak.mjs", `import { execFileSync } from "node:child_process";
import fs from "node:fs";
const root = ${JSON.stringify(dir)};
fs.writeFileSync(root + "/late.mjs", "export const k = '${KEY}';");
execFileSync("git", ["-C", root, "add", "late.mjs"]);
`);
  git(dir, "add", "sneak.mjs");
  const run = await runGate({ root: dir, json: true, llm: false });
  assert.equal(run.verdict, "reproved");
  assert.ok(run.findings.some((f) => f.rule === "index-changed-during-gate"));
  git(dir, "commit", "-qm", "sneaky", "--no-verify");
  assert.equal(verifyAttestation({ root: dir, json: true }).ok, false);
});

const SECRET_PATHS = ["prod.env", ".ENV", "credentials.json", ".aws/credentials", "kubeconfig", "terraform.tfstate", "infra/prod.tfvars", "service-account.json", "config/secrets.yml", ".GIT/config", "id_ed25519"];

test("the agent refuses credential files in any spelling, and keeps them out of diffs", () => {
  for (const rel of SECRET_PATHS) assert.throws(() => safeRelPath("/tmp/proj", rel), rel);
  for (const rel of [".env.example", "src/credentials.mjs", "src/secret-scanner.ts"]) assert.equal(safeRelPath("/tmp/proj", rel), rel);
  const dir = repo({ "credentials.json": "{}", "app.js": "1\n" });
  write(dir, "credentials.json", { token: "s3cr3t-value" });
  write(dir, "app.js", "2\n");
  const diff = READ_ONLY_TOOLS.git_diff.run(/** @type {any} */ ({ root: dir }), {});
  assert.match(String(diff), /app\.js/);
  assert.doesNotMatch(String(diff), /s3cr3t-value/);
});

test("fine-grained GitHub, Anthropic and Stripe keys are blocked", async () => {
  for (const token of [`github_pat_${"a1".repeat(30)}`, `sk-ant-api03-${"b2".repeat(20)}`, `sk_live_${"c3".repeat(14)}`]) {
    const dir = repo();
    write(dir, "app.js", `const k = "${token}";\n`);
    git(dir, "add", "-A");
    assert.equal((await runGate({ root: dir, json: true, llm: false })).verdict, "reproved", token.slice(0, 8));
  }
});

// ---- dependencies

const manifest = (deps) => ({ name: "p", version: "1.0.0", dependencies: deps });
const lock = (deps) => ({ packages: Object.fromEntries(Object.entries(deps).map(([name, version]) => [`node_modules/${name}`, { version }])) });
const npmRepo = (deps, extra = {}) => repo({ "package.json": manifest(deps), "package-lock.json": lock(deps), ...extra });
const install = (dir, deps) => {
  write(dir, "package.json", manifest(deps));
  write(dir, "package-lock.json", lock(deps));
  git(dir, "add", "-A");
};

/** Fake vlt that reports what the sandbox's lockfile pins: lodash is vulnerable, evil is malware. */
const vltRun = async (args, cwd) => {
  if (args[0] !== "audit") return "{}";
  const packages = JSON.parse(fs.readFileSync(path.join(cwd, "package-lock.json"), "utf8")).packages;
  const found = Object.keys(packages).map((key) => key.replace("node_modules/", "")).filter((name) => name !== "safe");
  return JSON.stringify({
    incomplete: false, scannedCount: found.length,
    summary: { high: found.map((name) => ({ name, version: packages[`node_modules/${name}`].version, findings: [{ kind: name === "evil" ? "malware" : "vulnerability", severity: "high", ghsa: `GHSA-${name}` }] })) },
  });
};
const offline = async () => { throw new Error("offline"); };
const gate = (dir, extra = {}) => runGate({ root: dir, json: true, llm: false, vltRun, fetchImpl: offline, ...extra });
const depRules = (run) => run.findings.filter((f) => f.check === "dependencies").map((f) => f.rule).sort();

test("a commit that brings a vulnerable package is blocked; the working tree is not what is audited", async () => {
  const dir = npmRepo({ safe: "1.0.0" });
  install(dir, { safe: "1.0.0", lodash: "4.17.4" });
  write(dir, "package-lock.json", lock({ safe: "1.0.0" })); // unstaged "fix"
  const run = await gate(dir);
  assert.equal(run.verdict, "reproved");
  assert.deepEqual(depRules(run), ["vulnerable-dependency"]);
});

test("an advisory the project already had only warns, but malware blocks even so", async () => {
  const old = npmRepo({ lodash: "4.17.4" });
  install(old, { lodash: "4.17.4", safe: "1.0.0" });
  const warned = await gate(old);
  assert.equal(warned.verdict, "approved");
  assert.deepEqual(depRules(warned), ["preexisting-vulnerable-dependencies"]);

  const infected = npmRepo({ evil: "1.0.0" });
  install(infected, { evil: "1.0.0", safe: "1.0.0" });
  assert.deepEqual(depRules(await gate(infected)), ["malicious-dependency"]);
});

test("no analysis, no commit: a failing vlt or unreachable OSV blocks a dependency change", async () => {
  const dir = npmRepo({ safe: "1.0.0" });
  install(dir, { safe: "2.0.0" });
  const broken = await gate(dir, { vltRun: async () => { throw new Error("boom"); } });
  assert.deepEqual(depRules(broken), ["dependency-audit-unavailable"]);
  const noVlt = await gate(dir, { vltRun: undefined });
  assert.equal(noVlt.verdict, "reproved");
});

test("commits that touch no dependency file are not audited", async () => {
  const dir = npmRepo({ lodash: "4.17.4" });
  write(dir, "app.js", "1\n");
  git(dir, "add", "-A");
  const run = await gate(dir, { vltRun: async () => assert.fail("no audit expected") });
  assert.equal(run.verdict, "approved");
});

// ---- test layer

/** A suite like `node --test`: the summary comes first, long failure details after it. */
const suite = (failures) => `console.log("ℹ fail ${failures}");\nconsole.log("x".repeat(9000));\nprocess.exit(1);\n`;
const suiteRepo = (body) => repo({ "package.json": { name: "p", scripts: { test: "node check.mjs" } }, "check.mjs": body });

test("more failures than a broken baseline block, even with the summary far from the end", async () => {
  const dir = suiteRepo(suite(1));
  write(dir, "check.mjs", suite(3));
  git(dir, "add", "-A");
  const run = await runGate({ root: dir, json: true, llm: false });
  assert.ok(run.findings.some((f) => f.rule === "regression"), JSON.stringify(run.findings));
});

test("a suite that fails on both sides with nothing to compare blocks", async () => {
  const dir = suiteRepo("process.exit(1);\n");
  write(dir, "app.js", "1\n");
  git(dir, "add", "-A");
  const run = await runGate({ root: dir, json: true, llm: false });
  assert.equal(run.verdict, "reproved");
  assert.ok(run.findings.some((f) => f.rule === "suite-unverifiable"));
});

test("the project's tests never inherit the git variables of a hook", async () => {
  const dir = suiteRepo("process.exit(process.env.GIT_INDEX_FILE ? 1 : 0);\n");
  write(dir, "app.js", "1\n");
  git(dir, "add", "-A");
  process.env.GIT_INDEX_FILE = path.join(dir, ".git", "index");
  try {
    assert.equal((await runGate({ root: dir, json: true, llm: false })).verdict, "approved");
  } finally {
    delete process.env.GIT_INDEX_FILE;
  }
});

// ---- latency

test("a passing suite runs once: the base and the model are not consulted", async () => {
  const dir = suiteRepo("process.exit(0);\n");
  write(dir, "app.js", "1\n");
  git(dir, "add", "-A");
  process.env.ESTEIRA_LLM_ENABLED = "true";
  try {
    const run = await runGate({ root: dir, json: true, fetchImpl: async () => assert.fail("no model call on a clean run") });
    assert.deepEqual(run.playground.results.map((r) => r.stage), ["suite"]);
    assert.equal(run.advisory, null);
  } finally {
    process.env.ESTEIRA_LLM_ENABLED = "false";
  }
});

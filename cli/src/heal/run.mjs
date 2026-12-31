/** @typedef {import("./proposal.mjs").FileFix} FileFix */
/** @typedef {import("./verify.mjs").VerifyResult} VerifyResult */
import { generate } from "../hermes/adapter.mjs";
import { resolveLlmSettings } from "../hermes/config.mjs";
import { errorLine, readJson, writeFile } from "../lib/fs-tools.mjs";
import { buildProfile } from "../lib/profile.mjs";
import { realProjectPath } from "../agent/tools.mjs";
import { collectEvidence, classify } from "./evidence.mjs";
import { buildHealPrompt, parseProposal } from "./proposal.mjs";
import { savePending, loadPending, clearPending } from "./pending.mjs";
import { verifyProposal } from "./verify.mjs";

export const HEALS_DIR = ".esteira/heals";

/**
 * @typedef {{
 *   status: "nothing" | "no-llm" | "unverifiable" | "llm-error" | "invalid-proposal" | "rejected" | "proposed" | "no-proposal" | "applied",
 *   kind: string,
 *   summary: string,
 *   diagnosis: string,
 *   files: string[],
 *   previews: string[],
 *   results: VerifyResult[],
 *   error: string | null,
 * }} HealResult
 */

/** @param {Partial<HealResult>} fields @returns {HealResult} */
const result = (fields) => ({
  status: "nothing", kind: "none", summary: "", diagnosis: "", files: [], previews: [], results: [], error: null, ...fields,
});

/** Verification commands the project declares: a fix is only applied when these pass. @param {string} root */
function verificationCommands(root) {
  const { commands } = buildProfile(root);
  return [["typecheck", commands.typecheck], ["test", commands.test]]
    .filter(([, cmd]) => Boolean(cmd))
    .map(([key, cmd]) => ({ key: String(key), cmd: String(cmd) }));
}

/**
 * Records what was applied, for the user and for `gh esteira agent` to read later.
 * @param {string} root @param {HealResult} outcome
 */
function recordHeal(root, outcome) {
  const id = new Date().toISOString().replace(/[:.]/g, "-");
  writeFile(root, `${HEALS_DIR}/${id}.json`, `${JSON.stringify({ id, ...outcome }, null, 2)}\n`);
  return id;
}

/**
 * `gh esteira heal`: diagnoses the current failure (gate, merge conflict or the
 * latest CI run) and asks Hermes for a fix, which is only SAVED for review.
 * Model output is untrusted: nothing of it runs until `apply`, the user's word
 * that they read it. Nothing is ever staged or committed.
 *
 * @param {{ root: string, ci?: boolean, apply?: boolean, fetchImpl?: unknown }} input
 * @returns {Promise<HealResult>}
 */
export async function runHeal({ root, ci = false, apply = false, fetchImpl }) {
  return apply ? applyPending(root) : propose({ root, ci, fetchImpl });
}

/** @param {{ root: string, ci: boolean, fetchImpl?: unknown }} input @returns {Promise<HealResult>} */
async function propose({ root, ci, fetchImpl }) {
  const evidence = collectEvidence(root, { ci });
  const problem = classify(evidence);
  if (problem.kind === "none") return result({ summary: problem.summary });

  const base = { kind: problem.kind, summary: problem.summary };
  const settings = resolveLlmSettings(readJson(root, ".esteira/project.json"));
  if (!settings.endpoint) return result({ ...base, status: "no-llm" });
  if (verificationCommands(root).length === 0) return result({ ...base, status: "unverifiable" });

  const llm = await generate({ settings, prompt: buildHealPrompt({ root, evidence, ...base }), fetchImpl });
  if (llm.status !== "ok") return result({ ...base, status: "llm-error", error: llm.error });

  const proposal = parseProposal(llm.text, root);
  if (!proposal) return result({ ...base, status: "invalid-proposal" });
  const outside = unsafeTarget(root, proposal.files);
  const files = proposal.files.map((f) => f.path);
  if (outside) return result({ ...base, status: "rejected", files, error: outside });
  return result({ ...base, status: "proposed", diagnosis: proposal.diagnosis, files, previews: savePending(root, proposal) });
}

/** A symlink in the repo must not turn a proposed file into a write outside it. @param {string} root @param {FileFix[]} fixes */
function unsafeTarget(root, fixes) {
  try {
    for (const fix of fixes) realProjectPath(root, fix.path);
    return null;
  } catch (error) {
    return errorLine(error);
  }
}

/** Verifies the reviewed proposal with the project's checks and writes it. @param {string} root @returns {HealResult} */
function applyPending(root) {
  const base = { kind: "proposal", summary: "proposta revisada" };
  const proposal = loadPending(root);
  if (!proposal) return result({ ...base, status: "no-proposal" });
  const files = proposal.files.map((f) => f.path);
  const commands = verificationCommands(root);
  if (commands.length === 0) return result({ ...base, status: "unverifiable" });
  const outside = unsafeTarget(root, proposal.files);
  if (outside) return result({ ...base, status: "rejected", files, error: outside });

  const check = verifyProposal({ root, files: proposal.files, commands });
  const outcome = { ...base, diagnosis: proposal.diagnosis, files, results: check.results, previews: [] };
  if (!check.ok) return result({ ...outcome, status: "rejected", error: check.error });
  const applied = applyFixes(root, outcome, proposal.files);
  clearPending(root);
  return applied;
}

/**
 * @param {string} root @param {Omit<HealResult, "status" | "error">} outcome @param {FileFix[]} fixes
 * @returns {HealResult}
 */
function applyFixes(root, outcome, fixes) {
  for (const fix of fixes) writeFile(root, fix.path, fix.content);
  const applied = result({ ...outcome, status: "applied" });
  recordHeal(root, applied);
  return applied;
}

/** @param {HealResult} outcome */
const verdictLine = (outcome) => {
  const map = {
    nothing: `Nada a corrigir: ${outcome.summary}.`,
    "no-llm": "Hermes desligado (llm.enabled=false): não há como propor a correção.",
    unverifiable: "Sem comandos de typecheck/test configurados: não aplico correção sem verificação. Rode `gh esteira update` ou defina profile.commands.",
    "llm-error": `Hermes indisponível (${outcome.error}): nenhuma correção proposta.`,
    "invalid-proposal": "A resposta do Hermes não é uma proposta válida (JSON com até 5 arquivos seguros): nada foi alterado.",
    rejected: `Correção REJEITADA: a verificação do projeto falhou com a correção aplicada. Nada foi alterado.${outcome.error ? ` (${outcome.error})` : ""}`,
    proposed: "Correção PROPOSTA, não aplicada: nada do que o modelo escreveu foi executado.",
    "no-proposal": "Nenhuma proposta válida pendente: rode `gh esteira heal` primeiro.",
    applied: "Correção aplicada no working tree e verificada. Nada foi commitado.",
  };
  return map[outcome.status];
};

/** @param {HealResult} outcome @returns {string} */
export function renderHeal(outcome) {
  const lines = [`Esteira heal — ${outcome.kind} (${outcome.summary})`, verdictLine(outcome)];
  if (outcome.diagnosis) lines.push(`Diagnóstico: ${outcome.diagnosis}`);
  if (outcome.files.length) lines.push(`Arquivos: ${outcome.files.join(", ")}`);
  for (const r of outcome.results) lines.push(`  [${r.key}] ${r.cmd} → código ${r.code}`);
  if (outcome.status === "proposed") {
    lines.push("Leia cada arquivo proposto antes de aplicar:", ...outcome.files.map((file, i) => `  git diff --no-index -- "${file}" "${outcome.previews[i]}"`));
    lines.push("Só depois rode `gh esteira heal --apply` — ele EXECUTA os testes do projeto com esse código na sua máquina.");
  }
  if (outcome.status === "applied") {
    lines.push("Próximo passo: revise com `git diff`, rode `git add` nos arquivos e faça o commit de novo (o gate roda outra vez).");
  }
  return `${lines.join("\n")}\n`;
}

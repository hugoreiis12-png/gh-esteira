/** @typedef {import("./proposal.mjs").FileFix} FileFix */
/** @typedef {import("./proposal.mjs").Proposal} Proposal */
import fs from "node:fs";
import { join, readFile, readJson, writeFile } from "../lib/fs-tools.mjs";
import { parseProposal } from "./proposal.mjs";

export const PENDING_DIR = ".esteira/heals/pending";
const INDEX = `${PENDING_DIR}/proposal.json`;
// The suffix keeps test runners and bundlers from ever picking a proposal up.
const previewOf = (/** @type {string} */ rel) => `${PENDING_DIR}/files/${rel}.proposed`;

/** @param {string} root */
export const clearPending = (root) => fs.rmSync(join(root, PENDING_DIR), { recursive: true, force: true });

/** Saves a proposal for review, replacing any earlier one. @param {string} root @param {Proposal} proposal @returns {string[]} */
export function savePending(root, proposal) {
  clearPending(root);
  for (const fix of proposal.files) writeFile(root, previewOf(fix.path), fix.content);
  const files = proposal.files.map((f) => f.path);
  writeFile(root, INDEX, `${JSON.stringify({ diagnosis: proposal.diagnosis, files }, null, 2)}\n`);
  return files.map(previewOf);
}

/**
 * The saved proposal, read from the very files the user was asked to review and
 * validated again. Null when there is none or it is no longer valid.
 * @param {string} root @returns {Proposal | null}
 */
export function loadPending(root) {
  const index = readJson(join(root, PENDING_DIR), "proposal.json");
  if (!Array.isArray(index?.files)) return null;
  const files = index.files.map((/** @type {unknown} */ rel) => ({ path: rel, content: typeof rel === "string" ? readFile(root, previewOf(rel)) : null }));
  return parseProposal(JSON.stringify({ diagnosis: index.diagnosis, files }), root);
}

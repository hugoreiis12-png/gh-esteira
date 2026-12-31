// Credentials never reach the model, even when the user asks to read them.
// Case-insensitive: Windows and macOS open `.ENV` and `.GIT` as `.env` and `.git`.
const SECRET_FILE = new RegExp(
  "(?:^|/)(?:" + [
    "\\.env(?:\\.(?!example$)[^/]*)?", "[^/]*\\.env", "config\\.env",
    "\\.npmrc", "\\.netrc", "\\.pypirc", "\\.git-credentials",
    "[^/]*\\.(?:pem|key|p12|pfx|jks|keystore|ppk)", "id_(?:rsa|dsa|ecdsa|ed25519)[^/]*",
    "[^/]*\\.tfstate(?:\\.[^/]*)?", "[^/]*\\.tfvars", "[^/]*kubeconfig[^/]*",
    "[^/]*(?:credentials?|secrets?|service[-_.]?account)[^/]*\\.(?:json|ya?ml|toml|ini|env|txt|xml|properties)",
    "credentials",
  ].join("|") + ")$|(?:^|/)(?:\\.aws|\\.ssh|\\.kube|\\.docker|\\.gnupg)/",
  "i",
);

// `.git`, its 8.3 alias, and the trailing dots or spaces Windows ignores.
const GIT_SEGMENT = /^(?:\.git|git~\d+)[. ]*$/i;

/** @param {string} posix path relative to the project */
export const isSecretPath = (posix) => SECRET_FILE.test(posix);

/** @param {string} posix path relative to the project */
export const isGitPath = (posix) => posix.split("/").some((segment) => GIT_SEGMENT.test(segment));

// Loaded by `npm test` into every test process (and their children): the suite
// never reaches a real server. Tests that need HTTP inject their own fetch.
const LOCAL = /^(?:localhost|127\.0\.0\.1|\[::1\])$/;
const real = globalThis.fetch;

globalThis.fetch = async (input, init) => {
  const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
  if (!LOCAL.test(url.hostname)) throw new Error(`rede bloqueada nos testes: ${url.host}`);
  return real(input, init);
};

const flag = `--import=${import.meta.url}`;
if (!process.env.NODE_OPTIONS?.includes(flag)) {
  process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, flag].filter(Boolean).join(" ");
}

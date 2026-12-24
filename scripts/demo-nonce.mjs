/**
 * Judges the nonce of a public demo bundle. Anyone can submit it on Testnet, so a spent demo is a
 * WARN while an unspent stand-in exists (the web app switches to it), and a FAIL otherwise.
 */
export async function judgeDemoNonce({ demo, spares, readNonce }) {
  const nonce = await readNonce(demo.bundle);
  if (nonce === demo.bundle.nonce) return { status: "PASS", detail: `nonce == ${nonce} (UNSPENT)` };
  for (const spare of spares) {
    if ((await readNonce(spare.bundle)) === spare.bundle.nonce) {
      return {
        status: "WARN",
        detail: `expected ${demo.bundle.nonce} (UNSPENT), got ${nonce}: already submitted by someone; ${spare.file} is unspent and the web app uses it`,
      };
    }
  }
  return {
    status: "FAIL",
    detail: `expected ${demo.bundle.nonce} (UNSPENT), got ${nonce}, and no unspent stand-in is left`,
  };
}

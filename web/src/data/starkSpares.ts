/**
 * Unspent stand-ins for demo/stark-demo-bundle.json. Every bundle in this public repository can be
 * submitted by anyone, so Section 04b falls back to the first spare whose nonce is still 0. They are
 * loaded only when needed (about 184 KB each).
 */
export const STARK_SPARES: readonly {
  label: string;
  load: () => Promise<{ default: unknown }>;
}[] = [
  { label: "demo/stark-spares/stark-spare-1.json", load: () => import("@demo/stark-spares/stark-spare-1.json") },
  { label: "demo/stark-spares/stark-spare-2.json", load: () => import("@demo/stark-spares/stark-spare-2.json") },
  { label: "demo/stark-spares/stark-spare-3.json", load: () => import("@demo/stark-spares/stark-spare-3.json") },
];

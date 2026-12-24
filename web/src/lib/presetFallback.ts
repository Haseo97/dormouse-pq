export interface PresetState<T> {
  id: string;
  label: string;
  bundle: T;
  /** null while loading or when the RPC could not be read. */
  onChainNonce: number | null;
}

export function isUnspent(p: { bundle: { nonce: number }; onChainNonce: number | null }): boolean {
  return p.onChainNonce !== null && p.onChainNonce === p.bundle.nonce;
}

export function isSpent(p: { bundle: { nonce: number }; onChainNonce: number | null }): boolean {
  return p.onChainNonce !== null && p.onChainNonce > p.bundle.nonce;
}

/**
 * Attack checks need a bundle whose nonce still matches the chain: the contract checks the nonce
 * before the ML-DSA signature and the ZK proof. Returns the active bundle unless it is known to be
 * spent, then the first unspent preset, and the active bundle again if every preset is spent.
 */
export function pickAttackBase<T extends { nonce: number }>(
  active: { bundle: T; onChainNonce: number | null },
  presets: readonly PresetState<T>[]
): { bundle: T; fallbackLabel: string | null } {
  if (!isSpent(active)) return { bundle: active.bundle, fallbackLabel: null };
  const spare = presets.find(isUnspent);
  return spare
    ? { bundle: spare.bundle, fallbackLabel: spare.label }
    : { bundle: active.bundle, fallbackLabel: null };
}

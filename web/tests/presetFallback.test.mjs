import test from "node:test";
import assert from "node:assert/strict";
import { isSpent, isUnspent, pickAttackBase } from "../src/lib/presetFallback.ts";

const bundle = (name, nonce = 0) => ({ name, nonce });
const preset = (label, onChainNonce) => ({ id: label, label, bundle: bundle(label), onChainNonce });

test("an unknown nonce is neither spent nor unspent", () => {
  const unknown = { bundle: bundle("a"), onChainNonce: null };
  assert.equal(isSpent(unknown), false);
  assert.equal(isUnspent(unknown), false);
});

test("attack checks keep the active bundle unless it is known to be spent", () => {
  const presets = [preset("official", 0)];
  for (const onChainNonce of [0, null]) {
    const base = pickAttackBase({ bundle: bundle("active"), onChainNonce }, presets);
    assert.equal(base.bundle.name, "active");
    assert.equal(base.fallbackLabel, null);
  }
});

test("a spent active bundle falls back to the first unspent preset", () => {
  const active = { bundle: bundle("active"), onChainNonce: 1 };
  const base = pickAttackBase(active, [preset("official", 1), preset("judge-1", null), preset("judge-2", 0)]);
  assert.equal(base.bundle.name, "judge-2");
  assert.equal(base.fallbackLabel, "judge-2");
  assert.equal(pickAttackBase(active, [preset("official", 1)]).bundle.name, "active");
});

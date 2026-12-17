import test from "node:test";
import assert from "node:assert/strict";
import { deriveSep5Keypair } from "./sep5.mjs";
import {
  assertNotMainnetAccount,
  assertSafeNetworkPassphrase,
  MAINNET_PASSPHRASE,
  TESTNET_PASSPHRASE,
} from "./prove-recovery.mjs";

test("SEP-0005 official Test Vector 1 (m/44'/148'/0') matches byte-for-byte", () => {
  // Public SEP-0005 Test Vector 1 (m/44'/148'/0'), not a real key.
  // Source: https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0005.md
  const mnemonic = "illness spike retreat truth genius clock brain pass fit cave bargain toe";
  const kp = deriveSep5Keypair(mnemonic, 0);
  assert.equal(
    kp.publicKey(),
    "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6"
  );
  assert.equal(
    kp.secret(),
    "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN"
  );
});

test("assertSafeNetworkPassphrase rejects Mainnet and allows Testnet", () => {
  assert.doesNotThrow(() => assertSafeNetworkPassphrase(TESTNET_PASSPHRASE));
  assert.throws(() => assertSafeNetworkPassphrase(MAINNET_PASSPHRASE), /REFUSED.*Mainnet/i);
});

test("assertNotMainnetAccount refuses funded Mainnet account (HTTP 200)", async () => {
  const fakeFetch200 = async () => ({
    status: 200,
    json: async () => ({ balances: [{ asset_type: "native", balance: "123.4500000" }] }),
  });
  await assert.rejects(
    () =>
      assertNotMainnetAccount("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN7", {
        fetchImpl: fakeFetch200,
      }),
    /REFUSED.*EXISTS ON STELLAR MAINNET.*123\.4500000/i
  );
});

test("assertNotMainnetAccount allows nonexistent Mainnet account (HTTP 404)", async () => {
  const fakeFetch404 = async () => ({ status: 404 });
  const res = await assertNotMainnetAccount(
    "GBPCPCZSPHY45S4KLLRRHBWM7HX62DWSQ4A54GZNIKHYBJV7Q4GV67AS",
    { fetchImpl: fakeFetch404 }
  );
  assert.deepEqual(res, { checked: true, existsOnMainnet: false });
});

test("assertNotMainnetAccount refuses offline unless --allow-offline-check is passed", async () => {
  const fakeOffline = async () => {
    throw new Error("ECONNREFUSED");
  };
  await assert.rejects(
    () =>
      assertNotMainnetAccount("GBPCPCZSPHY45S4KLLRRHBWM7HX62DWSQ4A54GZNIKHYBJV7Q4GV67AS", {
        fetchImpl: fakeOffline,
      }),
    /REFUSED.*Could not reach Mainnet Horizon/i
  );
  const res = await assertNotMainnetAccount(
    "GBPCPCZSPHY45S4KLLRRHBWM7HX62DWSQ4A54GZNIKHYBJV7Q4GV67AS",
    { fetchImpl: fakeOffline, allowOffline: true }
  );
  assert.deepEqual(res, { checked: false, existsOnMainnet: false });
});

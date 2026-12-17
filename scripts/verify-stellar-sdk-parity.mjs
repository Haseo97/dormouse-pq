import { execFileSync } from "node:child_process";
import { Keypair } from "@stellar/stellar-sdk";

const RUNS = 5;
console.log(`Testing ${RUNS} freshly generated random Stellar keypairs against pq-recovery-core...`);

for (let i = 1; i <= RUNS; i++) {
  const kp = Keypair.random();
  const secret = kp.secret();
  const publicKey = kp.publicKey();

  const out = execFileSync(
    "cargo",
    [
      "test",
      "--offline",
      "-p",
      "pq-recovery-core",
      "test_cli_random_seed_env_parity",
      "--",
      "--nocapture",
    ],
    {
      env: {
        ...process.env,
        STELLAR_TEST_SECRET: secret,
        STELLAR_TEST_PUBLIC: publicKey,
      },
      encoding: "utf8",
    }
  );

  const match = out.match(/PARITY_OK G=([A-Z2-7]{56}) JOURNAL_DIGEST=([0-9a-f]{64})/);
  if (!match || match[1] !== publicKey) {
    throw new Error(`Parity mismatch on run ${i}: expected ${publicKey}, output:\n${out}`);
  }
  console.log(`[${i}/${RUNS}] MATCH: stellar-sdk=${publicKey} == guest-core=${match[1]} (journal_digest=${match[2].slice(0, 16)}...)`);
}

console.log(`ALL ${RUNS}/${RUNS} RANDOM KEYPAIRS MATCHED BYTE-FOR-BYTE.`);

#![no_std]

//! Minimal Checkpoint 1d spike verifying a FIPS 204 ML-DSA-44 signature
//! natively on-chain via Soroban Protocol 30 / CAP-87 host function
//! `env.crypto().ml_dsa_44_verify`.

use soroban_sdk::{contract, contractimpl, Bytes, BytesN, Env};

#[contract]
pub struct MlDsaSpikeContract;

#[contractimpl]
impl MlDsaSpikeContract {
    /// Verifies a FIPS 204 ML-DSA-44 signature over `message` with domain
    /// separation `context` (0..=255 bytes) against a 1312-byte public key.
    ///
    /// Traps/panics inside the Soroban host if verification fails.
    pub fn verify_ml_dsa_44(
        env: Env,
        public_key: BytesN<1312>,
        message: Bytes,
        signature: BytesN<2420>,
        context: Bytes,
    ) -> bool {
        env.crypto()
            .ml_dsa_44_verify(&public_key, &message, &signature, &context);
        true
    }
}

#[cfg(test)]
mod test {
    extern crate std;

    use super::*;
    use fips204::ml_dsa_44;
    use fips204::traits::{KeyGen, SerDes, Signer};
    use std::println;

    fn deterministic_vector() -> ([u8; 1312], [u8; 2420], &'static [u8], &'static [u8]) {
        // Deterministic seed for reproducible spike test vector (NOT for production!)
        let seed = [0x42u8; 32];
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed);
        let message = b"stellar-pq-recovery:bind:GCZHXL5HXQX5ABDM26LHYRCQZ5OJFHLOPLZX47WEBP3V2PF5AVFK2A5D:nonce=1";
        let context = b"stellar-pq-recovery-v1";
        // Deterministic signing with fixed rnd for reproducibility in spike
        let sig = sk
            .try_sign_with_seed(&[0x07u8; 32], message, context)
            .expect("sign");
        (pk.into_bytes(), sig, message, context)
    }

    #[test]
    fn test_ml_dsa_44_verify_valid_and_budget() {
        let env = Env::default();
        let contract_id = env.register(MlDsaSpikeContract, ());
        let client = MlDsaSpikeContractClient::new(&env, &contract_id);

        let (pk_bytes, sig_bytes, msg, ctx) = deterministic_vector();
        let pk = BytesN::from_array(&env, &pk_bytes);
        let sig = BytesN::from_array(&env, &sig_bytes);
        let message = Bytes::from_slice(&env, msg);
        let context = Bytes::from_slice(&env, ctx);

        env.cost_estimate().budget().reset_default();
        let ok = client.verify_ml_dsa_44(&pk, &message, &sig, &context);
        assert!(ok);

        let budget = env.cost_estimate().budget();
        println!(
            "ML_DSA_44_LOCAL_BUDGET cpu_insns={} mem_bytes={}",
            budget.cpu_instruction_cost(),
            budget.memory_bytes_cost()
        );
        println!("ML_DSA_44_PK_HEX={}", hex::encode(pk_bytes));
        println!("ML_DSA_44_MSG_HEX={}", hex::encode(msg));
        println!("ML_DSA_44_SIG_HEX={}", hex::encode(sig_bytes));
        println!("ML_DSA_44_CTX_HEX={}", hex::encode(ctx));
    }

    #[test]
    #[should_panic]
    fn test_ml_dsa_44_rejects_tampered_message() {
        let env = Env::default();
        let contract_id = env.register(MlDsaSpikeContract, ());
        let client = MlDsaSpikeContractClient::new(&env, &contract_id);

        let (pk_bytes, sig_bytes, msg, ctx) = deterministic_vector();
        let mut bad_msg = msg.to_vec();
        bad_msg[0] ^= 0xFF;

        client.verify_ml_dsa_44(
            &BytesN::from_array(&env, &pk_bytes),
            &Bytes::from_slice(&env, &bad_msg),
            &BytesN::from_array(&env, &sig_bytes),
            &Bytes::from_slice(&env, ctx),
        );
    }

    #[test]
    #[should_panic]
    fn test_ml_dsa_44_rejects_wrong_context() {
        let env = Env::default();
        let contract_id = env.register(MlDsaSpikeContract, ());
        let client = MlDsaSpikeContractClient::new(&env, &contract_id);

        let (pk_bytes, sig_bytes, msg, _ctx) = deterministic_vector();

        client.verify_ml_dsa_44(
            &BytesN::from_array(&env, &pk_bytes),
            &Bytes::from_slice(&env, msg),
            &BytesN::from_array(&env, &sig_bytes),
            &Bytes::from_slice(&env, b"wrong-context"),
        );
    }

    #[test]
    #[should_panic]
    fn test_ml_dsa_44_rejects_tampered_signature() {
        let env = Env::default();
        let contract_id = env.register(MlDsaSpikeContract, ());
        let client = MlDsaSpikeContractClient::new(&env, &contract_id);

        let (pk_bytes, mut sig_bytes, msg, ctx) = deterministic_vector();
        sig_bytes[10] ^= 0x01;

        client.verify_ml_dsa_44(
            &BytesN::from_array(&env, &pk_bytes),
            &Bytes::from_slice(&env, msg),
            &BytesN::from_array(&env, &sig_bytes),
            &Bytes::from_slice(&env, ctx),
        );
    }
}

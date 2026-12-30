export const TESTNET_RPC_URL = "https://soroban-testnet.stellar.org";
export const TESTNET_FRIENDBOT_URL = "https://friendbot.stellar.org";
export const EXPLORER_TX_BASE = "https://stellar.expert/explorer/testnet/tx/";
export const EXPLORER_CONTRACT_BASE = "https://stellar.expert/explorer/testnet/contract/";

export const REGISTRY_V2_CONTRACT =
  "CCN7EQRNENGX5DDA4YJ46BJYYEZ3CGNU6E363SHMFH4USIPMAVAY2O4V";
export const RECOVERY_PIN_CONTRACT =
  "CCXK2NKJ3KAQSEBZKIZNKKTW2DKFRF2WCOG3RBZCTTD2SJ4DOO5TWFZD";
export const VERIFIER_V32_CONTRACT =
  "CAE74CV54FAAL5HQE3IN3WL4CSJ74KTJLDXZMQAOMBWMZB3PQSK3CFRM";
export const PINNED_IMAGE_ID =
  "2dc0126959500583087d378508d7d4f7d2340b3ddb1b2c3422f2874052b186d8";

export const STARK_TABLE_CONTRACT =
  "CAYYLAL6NEO2FBYJSOD3G5KJS74MNBHHHE4N4GSQLSONZYFJ6U3ZNIQN";
export const STARK_VERIFIER_CONTRACT =
  "CC7ZV4OAZNH623VN3OVXZBKSX4YILSYUTHOQIQEDOTRAGOUTON7ZP2BV";
export const STARK_RECOVERY_CONTRACT =
  "CDXCOYVIDJQ3NG32XINMOGKZHR2ORFYCGBATFBXLCHVDJRYTV34TPNFP";
/** RecoveryPinContract instance (same WASM as RECOVERY_PIN_CONTRACT) reading STARK_RECOVERY_CONTRACT. */
export const STARK_RECOVERY_PIN_CONTRACT =
  "CABNVYSURDGENYXGCTCW5VUPYI67LHHJNXF3FNCEBXMC3ZVIZC5QJO26";
export const STARK_PROOF_SYSTEM = "s2-stark-hidden-b8_q21_p20_f3_l4-v2";
/** Earlier scalar-revealing STARK transaction for the same comparison account (GB6AWADH...ODNQ). */
export const STARK_EARLIER_COMPARISON_TX =
  "974c0c790843abc41edba5bc6065b12bbe43ad9a0210edca3226500c0ee79ddf";

export const STARK_RECORDED_TX = {
  label: "register_recovery (S-two STARK)",
  badge: "RECORDED · SUCCESS",
  account: "GB6AWADHOGNVWOI3JFDDVASFUUKMUT4TI5OAKP7MCZZG7GJBYCOUODNQ",
  ed25519PubkeyHex: "7c0b0067719b5b391b49463a8245a514ca4f93475c053fec16726f9921c09d47",
  txHash: "f3047125c979fc6060406184ba06e19064a89b8756e6d62d59443d7b943712ec",
  ledger: 6519110,
  cpuInsns: "289,143,776 (72.3% of 400M)",
  txSizeBytes: "111,300 B (84.3% of 132,096 B)",
  feeCharged: "689,004 stroops (0.0689004 XLM)",
  proofSizeBytes: "106,549 B",
  provingTime: "5.895 s (~1.28 GiB peak RAM)",
  note: "Verified on-chain by StarkHiddenVerifierContract + StarkHiddenTableContract (S-two circle FRI over M31 with Keccak-256 Merkle & Fiat-Shamir, no BN254 pairing, no scalar argument) + CAP-87 ML-DSA-44 challenge; nonce 0 -> 1.",
};

/** Live re-bind demo on one disposable account: owner key pinned at nonce 0, then replaced at nonce 1. */
export const STARK_REBIND_DEMO = {
  account: "GAORTQWA4DCBFAGCKEPFHHQDHST5SX43FEOFYI4PHM67DCXFP4VJ24J5",
  ed25519PubkeyHex: "1d19c2c0e0c41280c2511e539e033ca7d95f9b291c5c238f3b3df18ae57f2a9d",
  rebindTxHash: "620be75dbb73ad5b1cbc24eb2dba88bab6040219b95e7e01720116ae6de836b0",
  note: "Re-bind demo (one disposable account, both sides played by us): a second proof from the same seed replaced the key in the registry, and the pin refuses the new key.",
};

export interface RecordedTxItem {
  id: string;
  label: string;
  badge: string;
  accountOrContract: string;
  txHash: string;
  ledger: number;
  cpuInsns: string;
  feeStroops: string;
  note: string;
}

export const RECORDED_TESTNET_TXS: RecordedTxItem[] = [
  {
    id: "v2-register",
    label: "register_recovery (Registry v2)",
    badge: "RECORDED · SUCCESS",
    accountOrContract: "GDAYWOPTPQWBRBDPBPK5TO6I2XMJXJTMTNTUR5CB6SCVCPKOK3ZOIXAW",
    txHash: "2b7fc90cd8ac53dea8a98a2c37c32e3af18590ee779407bb030ac6df4f317675",
    ledger: 6293375,
    cpuInsns: "37,154,252",
    feeStroops: "963,404 (0.09634 XLM)",
    note: "Full pre-checks + CAP-87 ML-DSA-44 challenge + RISC Zero v3.2.0 Groth16 verify + persistent write & rent at network default TTL (~120,960 ledgers; contract extend_ttl(100_000, 500_000) tops up only below 100k); nonce 0 -> 1.",
  },
  {
    id: "v2-verify-sig",
    label: "verify_bound_signature (Post-Recovery ML-DSA-44)",
    badge: "RECORDED · TRUE",
    accountOrContract: "GDAYWOPTPQWBRBDPBPK5TO6I2XMJXJTMTNTUR5CB6SCVCPKOK3ZOIXAW",
    txHash: "94860b8515042d8bf8b1330de6e2457859c840d3c751e912be5e4bbf1f80a52b",
    ledger: 6293377,
    cpuInsns: "2,344,885",
    feeStroops: "8,107 (0.00081 XLM)",
    note: "Verified a FIPS 204 ML-DSA-44 post-recovery action signature on-chain against the bound key.",
  },
  {
    id: "v2-deploy",
    label: "Deploy RecoveryRegistryContract v2",
    badge: "DEPLOYED · P30",
    accountOrContract: REGISTRY_V2_CONTRACT,
    txHash: "851e753175b1ed205d77c4a54d12d77452b835215aacd476c72690e9beaf8389",
    ledger: 6293049,
    cpuInsns: "959,686",
    feeStroops: "213,997 (0.02140 XLM)",
    note: "15,217 B optimized WASM pinned to IMAGE_ID 2dc0...86d8 and verifier CAE7...CFRM.",
  },
  {
    id: "verifier-deploy",
    label: "Deploy Nethermind RiscZeroGroth16Verifier v3.2.0",
    badge: "DEPLOYED · 2f34b762",
    accountOrContract: VERIFIER_V32_CONTRACT,
    txHash: "fffc76613ffdaedd39271a232b8bb040d04ba46834267ef571a7071df410e3de",
    ledger: 6292442,
    cpuInsns: "843,489",
    feeStroops: "55,284 (0.00553 XLM)",
    note: "Patched non-yanked RISC Zero v3.2.0 Groth16 BN254 verifier (selector 2f34b762).",
  },
];

/**
 * Public post-recovery ML-DSA-44 verification vector from our live recorded v2 binding
 * (GDAYWOPT...K3ZOIXAW, TX 2b7fc90c...). Contains ZERO private keys.
 */
export const RECORDED_POST_RECOVERY_VECTOR = {
  stellar_g_address: "GDAYWOPTPQWBRBDPBPK5TO6I2XMJXJTMTNTUR5CB6SCVCPKOK3ZOIXAW",
  ed25519_pubkey_hex: "c18b39f37c2c18846f0bd5d9bbc8d5d89ba66c9b6748f441f485513d4e56f2e4",
  ml_dsa_pubkey_hash_hex: "eda0bfa2d37e949eccbd106903fe76d3750f688a466173e1ec57bdb0afe7fe01",
  post_action_msg_ascii:
    "stellar-pq-recovery:verify-bound-control:GDAYWOPTPQWBRBDPBPK5TO6I2XMJXJTMTNTUR5CB6SCVCPKOK3ZOIXAW:nonce=0",
  post_action_msg_hex:
    "7374656c6c61722d70712d7265636f766572793a7665726966792d626f756e642d636f6e74726f6c3a47444159574f5054505157425242445042504b35544f364932584d4a584a544d544e5455523543423653435643504b4f4b335a4f495841573a6e6f6e63653d30",
  post_action_ctx_ascii: "stellar-pq-action-v1",
  post_action_ctx_hex: "7374656c6c61722d70712d616374696f6e2d7631",
  post_action_sig_hex:
    "af5b6865842df625de78623d1eb7762bbedc589633cf4cf1ec20066f3da2516815706f2272b3673433c1b69ddcda49936dfc8135eec86c1313019cc5598c2943c49efeee3325db610d17b40a95189e98967d6785b109ca13dba5ffe8e2da418decc3f700ed16ced0faf25a7d54712de6294c90d763c91eb6cf6aadda0bb762c73a4f0663f9ee0d447debb879fd3e40ce2fe58f4b58e39a0a77af9f07e85f91dbb105bebf28341c3c2f113d33cbcf4243a9ee448565a2aa818f301e8265b14d26e9074698d058f121c2caa2026194312d6a2ed614d2030a72f290d7a6021f11ceb18f8a7fff71ae5167fff3dacde930ddd161f02409164caff38219daead47242b60d0416388603f6ea240ee683a323b0a465e8a7c27d8e2a048c784b8ccbde0d3c020b8658e47cca7cf3206fee50fbb729b1ab2c81cb21ca78c41fa417cd44247119f51c986ba8f8cb912313d53a72cb89b1cefb4e002f5906a2152269b796166d6663af7a6f6b080faffcb74dd3a749bb758fbf80768531a7389b5a0c3c8c8146ff2180d21b3867d336e09937d94dd955a790fce1238eb682dc647356e7dbb845f802c38395c289370467d23ebc525756d2717b6c014c382e8406e3107277a5990f77064258236c3b5bf79473303ed481e0bde6e8ded9120e39efd89f2bca3941c3db413f5d8681abd68ae09cf4307adc3236ff754ae3e7841c33084ce2f38fb54a67907d911419dae3be0a68ddbf000ead3fceec0941afb6a7b6026732f9cfaf0bd9b461f0af92a01fe3ae7ddb387bc7e271a51d8f7833b06e446d82ad8f7f4e5397501f4dfe34e21a2089d4e77299b367c443784bad99f72541d6660985fe972b28750efc8f7ef67965fa799bfab5f3d2168c3af8209128cc83a9bb203d52696e21c01350ac78041d217b329416937a213d2c7f083fa3a00c8d0a4e553c5bb342fcb4ff94e4400ba34aca399e86afdd2669c9ffdc3c8b985c30c260647bf17dc5c86aecbc75e315af380c779b62b77243265093e1fd5f5be32ab8bc588c7a9bf9a1f7d634b07800c189db6540c930b6849d9b426c3cb01a9d3c200a03f944160afee34e91302d3d306266606dbcfc63568dfc4df2997f372f8f7fd04eef4ec276c4bf5ecc686246aeae3584385bd06fce3d924e415a6d2398613ef35232c18304af8da4d4d2721ec2da7d1b7d9f1a92d261e7038e25eb20b89fde8fc7e5581fe15818970578271a4428f6dba9e994e410b5c6b7559cf756ee412de69926aa46b780741cbadaea529f1bd1afcbc05ca5dcd784c58690c84455c3dfb136e7d34c44c33d50cc2af7f466d0d1dd1da77e53b2c8f0c498a6b334a516e5c8c47e85921587e0df59469d17c3912bf75ce4e3de4c5d1999083eddeaf30242ce417e17e6098e32cedbc8c6e160bcb0941616a8347bf01fdb2ac403ada2ed33954cc5eb65eced061e3ee452e647989d2f240ae26e50c2037a1bf73196bfe5a2c3cd0ff23857f87d73dd7e66a913cbcf753172b520d1da65ab724f90251602eb6fe62a515b921c990ab60169a21bfa9c7e7661c9d503f0935df62fa778814adbbdba835ce15ef20a61f9195320d0a6528dd33a183f78de4311c1c64db537c7d6c4542d6aed7e86dadcb5ae8cc9ad5e2e5874da22e65ddc48138b6dfdc572d4827efc9d5aa4a7d6a00f9ad86a05c8d89e6c5dbb43943f3ca5a8c433bb0e5684d43803909ec03b485d87768a1d564f60175c1ed9485f038376de62e83134c6f8eb3edb4557ee23c2e0c72208369d5cf1d7043b166af9332d47973e3af3f345e3af1839fcde04740895bbe2b1cd9021b7978e788365c123a6b66eabcbbb03bbe8718787e77226fc4c9d9f8df791ac3b3a606e05de0a1713b3e0771ea5a67beb6116d77ee8e52c10865c0629dac90d6f1db9631aec0161b6e071e851089789e39c5791de9a3f3faacfb82d0e65fdb6cde1474ada4d7469198e92925c61c56a25431eb0f80df178fb2808ad128df45e9c8e4a7707134cecc57d396c2bdc3aae8cfc999b2321ed4d29412ba3e2be26c7470f7496ae2afd7c9e8fa2fd1ca31e776c4234afe4b50e226f21f55dd2518c17d5d7a1949f1c3fea577f751fd9f81813f5cbf87d183329151a0ee72dabfabff9afabf4caf4da9fc800fea6b1ec13c70e510d3a497717a6bbb77bd750d1d6c8005c78c9b116b9818e0c3b2de8bf4d39c436f6d3a04d23e06a3eed7fdbfd2283597725416837c8f7d76e83d135e69b27af75c6911130d351a55dc1fc374230d166c263e0f1ff2a63364f2232fece010e09933a00e902cbb3d8c91523557cd9978fd0d3a62e817179d53810bbb71124bdaf86b589c9ae940ed10e451990a5f9093fc037ac9e78b4de466137444414d6a29c6f61935c0c486ce692cce3470031402839d8c42bd0ffc23b5a02ce533d39968f5ae5c95e92949a988e9d8adf5aabf0faca7daf36e5f9e14a0cc87d29fefd7fb35d731a26e1b93db121b00ed1eee93cc65c9f1f06355c232900233d7e04785e4bd9b6c2038a2eb35600251ba3cd302532e96cd8d2610864eb8dc8a6f1c9650f36fef9582dbf1c44410f256b46950615177c9023d89cf111f5a767575f57817e03cc27cd7380cd132b11d7e8487853a118f0d63f0c5a7be945027e56bda6d4c8ee88b1365426cc29bb95471706782a132f996a23688728ec1b6127244b692226620032c15ba1441f563a2c4b0a99d63fc6b9fef3a76c2481c7ce345c3419263cf817da2a373d5a8f4c23d6a78671847409e853e42d0bb0b72f96c95efb95a92ea86ad0691673484190c226b6c54aae127cf31457ee8616b3e7924376640b71a05daf61e350001cc441b9cd886769cb227a8dac2533e0a01dbd22d2512fa5f3f2b2b779968d6269167e0327257def538e6a4f041fa3734a0b5685281ef772bad4b5e3e84580db77bf818d5590b4db9324abe5e6e3ce43e1afbf5cab1f94f329fe0d3f66d46add6d74d3807e099394678121dc09bd362dc75f1140088c212e4d3bf2d8570b37b5cb943440c98c06b83ad5e03276a069732c21047880e8185fef531366764d6358ad4e7412c33467dfa9a7bcf117a0768aa5fcd7be2449778318a24b6a0fa605883b3a1ad1be0926779dcac3a0c7653caa15cf1de153dd1d623581999a2902bfee8ec87bcd41e4625da052f405febc78f974a6f0152c603b3a100b77b6d3d7018a81ed60001e9041ddb2b8a7b67c2a4da82e6b6aff7e01b8ab75b2a97c3d78ec5f73d9ad3df7e57d43d3e184895027069c38bcbe4863f47ee97caea62106859af32f7e011019273f4a5d69868b8fa7aab6c5cadbe201020a0b2146737694a6a7adb0e2e3eefcfd0d113337484f535559636f7a868ab6bbbdcfd1d3f5fc19253646535c99a7a9b9bbc8d3d9ff0000000000000012243a49",
};

use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, VerifyingKey};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner, Verifier as FipsVerifier};
use prost::Message;
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Primary-source verified protocol and Jito constants (Dec 22, 2026)
// ---------------------------------------------------------------------------

/// Legacy / v0 packet size limit (solana-packet 4.5.0, referenced in
/// jito-solana@4e860363 core/src/banking_stage/transaction_scheduler/bam_receive_and_buffer.rs:48,674).
pub const PACKET_DATA_SIZE: usize = 1_232;

/// SIMD-0385 Transaction v1 size limit (solana-message 6.0.0, referenced in
/// jito-solana@4e860363 core/src/lib.rs:71 and bam_receive_and_buffer.rs:672).
pub const TX_V1_MAX_SIZE: usize = 4_096;

/// 8 KiB scenario based on the SIMD-0742 proposal.
pub const TX_V1_SIMD0742_MAX_SIZE: usize = 8_192;

/// Hypothetical 12 KiB scenario. Keep the original result field name.
pub const TX_V2_FEB2027_MAX_SIZE: usize = 12_288;

/// SIMD-0385 VersionByte for v1 transactions (129 = 0x81).
pub const V1_PREFIX: u8 = 129;

/// SIMD-0759 VersionByte for v2 typed-signer transactions (130 = 0x82).
pub const V2_PREFIX: u8 = 130;

/// SIMD-0759 signature scheme identifiers.
pub const SCHEME_ED25519: u8 = 0x00;
pub const SCHEME_ML_DSA_44: u8 = 0x01;

/// SIMD-0759 exact typed signature sizes:
/// - Ed25519 (0x00): 1 B scheme + 0 B bump + 0 B pk + 64 B sig = 65 B
/// - ML-DSA-44 (0x01): 1 B scheme + 1 B bump + 1,312 B pk + 2,420 B sig = 3,734 B
pub const ED25519_SIG_BYTES: usize = 64;
pub const ED25519_TYPED_SIG_BYTES: usize = 65;
pub const ML_DSA_44_PK_BYTES: usize = 1_312;
pub const ML_DSA_44_SIG_BYTES: usize = 2_420;
pub const ML_DSA_44_TYPED_SIG_BYTES: usize = 1 + 1 + ML_DSA_44_PK_BYTES + ML_DSA_44_SIG_BYTES;

/// SIMD-0385 / SIMD-0759 fixed transaction header bytes before Addresses:
/// VersionByte (1) + LegacyHeader (3) + TransactionConfigMask (4) +
/// LifetimeSpecifier (32) + NumInstructions (1) + NumAddresses (1) = 42 bytes.
pub const V1_V2_FIXED_HEADER_BYTES: usize = 42;

/// jito-solana@4e860363 core/src/bundle_stage/bundle_storage.rs:60
/// and core/src/banking_stage/transaction_scheduler/bam_scheduler.rs:65.
pub const MAX_PACKETS_PER_BUNDLE: usize = 5;

/// SIMD-0525 200 ms slot regime in jito-solana@4e860363 runtime/src/slot_params.rs:172-182.
pub const SLOT_DURATION_MS: u64 = 200;
pub const MAX_ENTRY_BYTES_PER_SLOT_200MS: usize = 10_485_760; // 10 MiB

/// jito-solana@4e860363 core/src/bundle_stage.rs:55.
pub const MAX_BUNDLE_RETRY_DURATION_MS: u64 = 40;

/// tonic 0.14.x default max_decoding_message_size (4 MiB).
pub const TONIC_DEFAULT_MAX_DECODING_BYTES: usize = 4 * 1024 * 1024;

/// System Program ID (all zeros, 32 bytes).
pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];

// ---------------------------------------------------------------------------
// Exact jito-labs/mev-protos@46ead86a protobuf wire schemas
// ---------------------------------------------------------------------------
pub mod proto {
    use prost::Message;

    #[derive(Clone, PartialEq, Message)]
    pub struct Timestamp {
        #[prost(int64, tag = "1")]
        pub seconds: i64,
        #[prost(int32, tag = "2")]
        pub nanos: i32,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Header {
        #[prost(message, optional, tag = "1")]
        pub ts: Option<Timestamp>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct PacketFlags {
        #[prost(bool, tag = "1")]
        pub discard: bool,
        #[prost(bool, tag = "2")]
        pub forwarded: bool,
        #[prost(bool, tag = "3")]
        pub repair: bool,
        #[prost(bool, tag = "4")]
        pub simple_vote_tx: bool,
        #[prost(bool, tag = "5")]
        pub tracer_packet: bool,
        #[prost(bool, tag = "6")]
        pub from_staked_node: bool,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Meta {
        #[prost(uint64, tag = "1")]
        pub size: u64,
        #[prost(string, tag = "2")]
        pub addr: String,
        #[prost(uint32, tag = "3")]
        pub port: u32,
        #[prost(message, optional, tag = "4")]
        pub flags: Option<PacketFlags>,
        #[prost(uint64, tag = "5")]
        pub sender_stake: u64,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Packet {
        #[prost(bytes = "vec", tag = "1")]
        pub data: Vec<u8>,
        #[prost(message, optional, tag = "2")]
        pub meta: Option<Meta>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Bundle {
        #[prost(message, optional, tag = "2")]
        pub header: Option<Header>,
        #[prost(message, repeated, tag = "3")]
        pub packets: Vec<Packet>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct BundleUuid {
        #[prost(message, optional, tag = "1")]
        pub bundle: Option<Bundle>,
        #[prost(string, tag = "2")]
        pub uuid: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct SendBundleRequest {
        #[prost(message, optional, tag = "1")]
        pub bundle: Option<Bundle>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct SubscribeBundlesResponse {
        #[prost(message, repeated, tag = "1")]
        pub bundles: Vec<BundleUuid>,
    }
}

// ---------------------------------------------------------------------------
// SIMD-0759 typed signer address derivation and off-curve check
// ---------------------------------------------------------------------------

pub fn is_off_curve(address: &[u8; 32]) -> bool {
    CompressedEdwardsY(*address).decompress().is_none()
}

/// Exact SIMD-0759 typed signer address derivation:
/// sha256("solana-typed-signer" || scheme || sha256(public_key) || bump || SYSTEM_PROGRAM_ID || "ProgramDerivedAddress")
pub fn derive_typed_signer_address(scheme: u8, public_key: &[u8], bump: u8) -> [u8; 32] {
    let pk_hash = Sha256::digest(public_key);
    let mut hasher = Sha256::new();
    hasher.update(b"solana-typed-signer");
    hasher.update([scheme]);
    hasher.update(pk_hash);
    hasher.update([bump]);
    hasher.update(SYSTEM_PROGRAM_ID);
    hasher.update(b"ProgramDerivedAddress");
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Finds canonical bump (largest bump in [0, 255] yielding an off-curve address).
pub fn find_canonical_typed_signer_address(scheme: u8, public_key: &[u8]) -> ([u8; 32], u8) {
    for bump in (0u8..=255).rev() {
        let addr = derive_typed_signer_address(scheme, public_key, bump);
        if is_off_curve(&addr) {
            return (addr, bump);
        }
    }
    panic!("no off-curve bump found in 0..=255");
}

// ---------------------------------------------------------------------------
// Signer material and transaction construction (SIMD-0385 v1 and SIMD-0759 v2)
// ---------------------------------------------------------------------------

pub struct Ed25519Keypair {
    pub signing: SigningKey,
    pub verifying: VerifyingKey,
}

impl Ed25519Keypair {
    pub fn generate(seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let verifying = signing.verifying_key();
        Self { signing, verifying }
    }

    pub fn address(&self) -> [u8; 32] {
        self.verifying.to_bytes()
    }
}

pub struct MlDsa44Keypair {
    pub pk: ml_dsa_44::PublicKey,
    pub sk: ml_dsa_44::PrivateKey,
    pub pk_bytes: [u8; ML_DSA_44_PK_BYTES],
    pub address: [u8; 32],
    pub bump: u8,
}

impl MlDsa44Keypair {
    pub fn generate_from_seed(seed: &[u8; 32]) -> Self {
        // SIMD-0759 deterministic key derivation:
        // xi = sha256("solana-ml-dsa-44-key-derive-v1" || seed)
        let mut h = Sha256::new();
        h.update(b"solana-ml-dsa-44-key-derive-v1");
        h.update(seed);
        let xi_digest = h.finalize();
        let mut xi = [0u8; 32];
        xi.copy_from_slice(&xi_digest);

        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&xi);
        let pk_bytes = pk.clone().into_bytes();
        let (address, bump) = find_canonical_typed_signer_address(SCHEME_ML_DSA_44, &pk_bytes);
        Self {
            pk,
            sk,
            pk_bytes,
            address,
            bump,
        }
    }
}

#[derive(Clone, Debug)]
pub struct InstructionSpec {
    pub program_account_index: u8,
    pub account_indices: Vec<u8>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct TxPayloadSpec {
    pub num_accounts: usize,
    pub config_mask: u32,
    pub config_values: Vec<[u8; 4]>,
    pub instructions: Vec<InstructionSpec>,
}

impl TxPayloadSpec {
    /// Realistic mainnet multi-hop DEX arbitrage swap transaction:
    /// 24 accounts (e.g. Raydium + Orca/Whirlpool + Token-2022 + payer/ATAs),
    /// 2 config values (CU limit + CU price), 3 instructions (~160 B total data).
    pub fn realistic_multihop_arb_swap() -> Self {
        Self {
            num_accounts: 24,
            config_mask: 0b11,
            config_values: vec![250_000u32.to_le_bytes(), 50_000u32.to_le_bytes()],
            instructions: vec![
                InstructionSpec {
                    program_account_index: 21,
                    account_indices: (0..10).collect(),
                    data: vec![0xAA; 64],
                },
                InstructionSpec {
                    program_account_index: 22,
                    account_indices: (8..18).collect(),
                    data: vec![0xBB; 64],
                },
                InstructionSpec {
                    program_account_index: 23,
                    account_indices: vec![0, 1, 2, 18, 19, 20],
                    data: vec![0xCC; 32],
                },
            ],
        }
    }

    /// Simpler single-hop swap transaction (16 accounts, 2 instructions).
    pub fn simple_single_hop_swap() -> Self {
        Self {
            num_accounts: 16,
            config_mask: 0b11,
            config_values: vec![150_000u32.to_le_bytes(), 25_000u32.to_le_bytes()],
            instructions: vec![
                InstructionSpec {
                    program_account_index: 14,
                    account_indices: (0..8).collect(),
                    data: vec![0x11; 48],
                },
                InstructionSpec {
                    program_account_index: 15,
                    account_indices: vec![0, 1, 8, 9, 10],
                    data: vec![0x22; 24],
                },
            ],
        }
    }

    /// Standard Jito tip transfer transaction (4 accounts, 1 SystemProgram transfer ix = 12 B).
    pub fn jito_tip_transfer() -> Self {
        Self {
            num_accounts: 4,
            config_mask: 0b01,
            config_values: vec![5_000u32.to_le_bytes()],
            instructions: vec![InstructionSpec {
                program_account_index: 3,
                account_indices: vec![0, 1],
                data: vec![0x02, 0, 0, 0, 0x40, 0x42, 0x0F, 0, 0, 0, 0, 0],
            }],
        }
    }

    /// Exact message size (everything prior to Signatures / TypedSignatures).
    pub fn message_byte_len(&self) -> usize {
        let addr_bytes = self.num_accounts * 32;
        let cfg_bytes = self.config_values.len() * 4;
        let ix_hdr_bytes = self.instructions.len() * 4;
        let ix_payload_bytes: usize = self
            .instructions
            .iter()
            .map(|ix| ix.account_indices.len() + ix.data.len())
            .sum();
        V1_V2_FIXED_HEADER_BYTES + addr_bytes + cfg_bytes + ix_hdr_bytes + ix_payload_bytes
    }
}

pub enum TypedSignerRef<'a> {
    Ed25519(&'a Ed25519Keypair),
    MlDsa44(&'a MlDsa44Keypair),
}

impl<'a> TypedSignerRef<'a> {
    pub fn address(&self) -> [u8; 32] {
        match self {
            TypedSignerRef::Ed25519(kp) => kp.address(),
            TypedSignerRef::MlDsa44(kp) => kp.address,
        }
    }
}

fn serialize_message_prefix(
    version_byte: u8,
    signer_addresses: &[[u8; 32]],
    spec: &TxPayloadSpec,
    blockhash: [u8; 32],
) -> Vec<u8> {
    assert!(spec.num_accounts >= signer_addresses.len());
    assert_eq!(spec.config_mask.count_ones() as usize, spec.config_values.len());

    let mut buf = Vec::with_capacity(spec.message_byte_len());
    buf.push(version_byte);
    buf.push(signer_addresses.len() as u8);
    buf.push(0u8);
    buf.push(1u8);
    buf.extend_from_slice(&spec.config_mask.to_le_bytes());
    buf.extend_from_slice(&blockhash);
    buf.push(spec.instructions.len() as u8);
    buf.push(spec.num_accounts as u8);
    for addr in signer_addresses {
        buf.extend_from_slice(addr);
    }
    for i in signer_addresses.len()..spec.num_accounts {
        let mut fake = [0u8; 32];
        fake[0] = (i as u8).wrapping_add(1);
        fake[31] = 0xEE;
        buf.extend_from_slice(&fake);
    }
    for v in &spec.config_values {
        buf.extend_from_slice(v);
    }
    for ix in &spec.instructions {
        buf.push(ix.program_account_index);
        buf.push(ix.account_indices.len() as u8);
        buf.extend_from_slice(&(ix.data.len() as u16).to_le_bytes());
    }
    for ix in &spec.instructions {
        buf.extend_from_slice(&ix.account_indices);
        buf.extend_from_slice(&ix.data);
    }
    debug_assert_eq!(buf.len(), spec.message_byte_len());
    buf
}

/// Build a real signed SIMD-0385 v1 transaction (Ed25519 signers).
pub fn build_v1_ed25519_tx(
    signers: &[&Ed25519Keypair],
    spec: &TxPayloadSpec,
    blockhash: [u8; 32],
) -> Vec<u8> {
    let addrs: Vec<[u8; 32]> = signers.iter().map(|s| s.address()).collect();
    let mut tx = serialize_message_prefix(V1_PREFIX, &addrs, spec, blockhash);
    let msg_len = tx.len();
    for s in signers {
        let sig = s.signing.sign(&tx[..msg_len]);
        tx.extend_from_slice(&sig.to_bytes());
    }
    tx
}

/// Build a real signed SIMD-0759 v2 transaction (Ed25519 and/or ML-DSA-44 typed signers).
pub fn build_v2_typed_tx(
    signers: &[TypedSignerRef<'_>],
    spec: &TxPayloadSpec,
    blockhash: [u8; 32],
) -> Vec<u8> {
    let addrs: Vec<[u8; 32]> = signers.iter().map(|s| s.address()).collect();
    let mut tx = serialize_message_prefix(V2_PREFIX, &addrs, spec, blockhash);
    let msg_len = tx.len();
    for s in signers {
        match s {
            TypedSignerRef::Ed25519(kp) => {
                tx.push(SCHEME_ED25519);
                let sig = kp.signing.sign(&tx[..msg_len]);
                tx.extend_from_slice(&sig.to_bytes());
            }
            TypedSignerRef::MlDsa44(kp) => {
                tx.push(SCHEME_ML_DSA_44);
                tx.push(kp.bump);
                tx.extend_from_slice(&kp.pk_bytes);
                let sig = kp
                    .sk
                    .try_sign(&tx[..msg_len], &kp.address)
                    .expect("ML-DSA-44 signing must succeed");
                tx.extend_from_slice(&sig);
            }
        }
    }
    tx
}

// ---------------------------------------------------------------------------
// Exact SIMD-0385 v1 and SIMD-0759 v2 parser + signature verifier
// ---------------------------------------------------------------------------

pub fn parse_v1_or_v2_offsets(tx: &[u8]) -> Option<(u8, usize, usize, usize)> {
    if tx.len() < V1_V2_FIXED_HEADER_BYTES {
        return None;
    }
    let version = tx[0];
    if version != V1_PREFIX && version != V2_PREFIX {
        return None;
    }
    let num_sigs = tx[1] as usize;
    if num_sigs == 0 {
        return None;
    }
    let config_mask = u32::from_le_bytes(tx[4..8].try_into().ok()?);
    let num_instructions = tx[40] as usize;
    let num_addresses = tx[41] as usize;
    if num_addresses < num_sigs {
        return None;
    }

    let addrs_start = V1_V2_FIXED_HEADER_BYTES;
    let addrs_end = addrs_start.checked_add(num_addresses.checked_mul(32)?)?;
    let cfg_bytes = (config_mask.count_ones() as usize).checked_mul(4)?;
    let ix_hdr_start = addrs_end.checked_add(cfg_bytes)?;
    let ix_hdr_end = ix_hdr_start.checked_add(num_instructions.checked_mul(4)?)?;
    if ix_hdr_end > tx.len() {
        return None;
    }

    let mut payload_bytes = 0usize;
    for i in 0..num_instructions {
        let off = ix_hdr_start + i * 4;
        let num_accts = tx[off + 1] as usize;
        let data_len = u16::from_le_bytes([tx[off + 2], tx[off + 3]]) as usize;
        payload_bytes = payload_bytes.checked_add(num_accts)?.checked_add(data_len)?;
    }

    let sigs_offset = ix_hdr_end.checked_add(payload_bytes)?;
    if sigs_offset > tx.len() {
        return None;
    }
    Some((version, num_sigs, addrs_start, sigs_offset))
}

pub fn verify_tx_full(tx: &[u8]) -> bool {
    let Some((version, num_sigs, addrs_start, sigs_offset)) = parse_v1_or_v2_offsets(tx) else {
        return false;
    };
    let msg = &tx[..sigs_offset];
    let mut cursor = sigs_offset;

    for i in 0..num_sigs {
        let addr_off = addrs_start + i * 32;
        let mut addr = [0u8; 32];
        addr.copy_from_slice(&tx[addr_off..addr_off + 32]);

        if version == V1_PREFIX {
            if cursor + ED25519_SIG_BYTES > tx.len() {
                return false;
            }
            let Ok(vk) = VerifyingKey::from_bytes(&addr) else {
                return false;
            };
            let sig_bytes: [u8; 64] = tx[cursor..cursor + 64].try_into().unwrap();
            let sig = Ed25519Signature::from_bytes(&sig_bytes);
            if vk.verify_strict(msg, &sig).is_err() {
                return false;
            }
            cursor += ED25519_SIG_BYTES;
        } else {
            if cursor >= tx.len() {
                return false;
            }
            let scheme = tx[cursor];
            cursor += 1;
            match scheme {
                SCHEME_ED25519 => {
                    if cursor + ED25519_SIG_BYTES > tx.len() {
                        return false;
                    }
                    let Ok(vk) = VerifyingKey::from_bytes(&addr) else {
                        return false;
                    };
                    let sig_bytes: [u8; 64] = tx[cursor..cursor + 64].try_into().unwrap();
                    let sig = Ed25519Signature::from_bytes(&sig_bytes);
                    if vk.verify_strict(msg, &sig).is_err() {
                        return false;
                    }
                    cursor += ED25519_SIG_BYTES;
                }
                SCHEME_ML_DSA_44 => {
                    if cursor + 1 + ML_DSA_44_PK_BYTES + ML_DSA_44_SIG_BYTES > tx.len() {
                        return false;
                    }
                    let bump = tx[cursor];
                    cursor += 1;
                    let pk_slice = &tx[cursor..cursor + ML_DSA_44_PK_BYTES];
                    cursor += ML_DSA_44_PK_BYTES;
                    let sig_slice = &tx[cursor..cursor + ML_DSA_44_SIG_BYTES];
                    cursor += ML_DSA_44_SIG_BYTES;

                    let derived = derive_typed_signer_address(SCHEME_ML_DSA_44, pk_slice, bump);
                    if derived != addr || !is_off_curve(&derived) {
                        return false;
                    }
                    let pk_arr: [u8; ML_DSA_44_PK_BYTES] = pk_slice.try_into().unwrap();
                    let sig_arr: [u8; ML_DSA_44_SIG_BYTES] = sig_slice.try_into().unwrap();
                    let Ok(pk) = ml_dsa_44::PublicKey::try_from_bytes(pk_arr) else {
                        return false;
                    };
                    if !pk.verify(msg, &sig_arr, &addr) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    cursor == tx.len()
}

// ---------------------------------------------------------------------------
// Exact Jito ingest gate reproductions (jito-solana@4e860363)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum IngestOutcome {
    Accepted,
    RejectedOversizedBamV1OnlyCheck,
    RejectedOversizedBlockEngineLimit,
    RejectedUnsupportedV2Sigverify,
}

/// Size and v2 support model for jito-solana@4e860363
/// core/src/banking_stage/transaction_scheduler/bam_receive_and_buffer.rs:669-683.
pub fn jito_current_bam_ingest(tx: &[u8]) -> IngestOutcome {
    let is_v1 = tx.first() == Some(&V1_PREFIX);
    let packet_data_size_limit = if is_v1 {
        TX_V1_MAX_SIZE
    } else {
        PACKET_DATA_SIZE
    };
    if tx.len() > packet_data_size_limit {
        return IngestOutcome::RejectedOversizedBamV1OnlyCheck;
    }
    if tx.first() == Some(&V2_PREFIX) {
        return IngestOutcome::RejectedUnsupportedV2Sigverify;
    }
    IngestOutcome::Accepted
}

/// Size and v2 support model for jito-solana@4e860363 core/src/lib.rs:70-79
/// (proto_packet_to_packet) + bundle_sigverify_stage.rs:58 (ed25519_verify).
pub fn jito_current_block_engine_ingest(tx: &[u8]) -> IngestOutcome {
    if tx.len() > TX_V1_MAX_SIZE {
        return IngestOutcome::RejectedOversizedBlockEngineLimit;
    }
    if tx.first() == Some(&V2_PREFIX) {
        return IngestOutcome::RejectedUnsupportedV2Sigverify;
    }
    IngestOutcome::Accepted
}

/// Model a size-only change for v1 and proposed v2 transactions.
/// A size pass says nothing about deserialization or signature support.
pub fn jito_patched_size_check(tx: &[u8], max_tx_size: usize) -> bool {
    match tx.first().copied() {
        Some(V1_PREFIX | V2_PREFIX) => tx.len() <= max_tx_size,
        Some(_) => tx.len() <= PACKET_DATA_SIZE,
        None => false,
    }
}

/// Wraps raw transactions in exact jito-labs/mev-protos SendBundleRequest protobuf bytes.
pub fn encode_mev_protos_send_bundle_request(txs: &[Vec<u8>]) -> Vec<u8> {
    let packets: Vec<proto::Packet> = txs
        .iter()
        .map(|tx| proto::Packet {
            data: tx.clone(),
            meta: Some(proto::Meta {
                size: tx.len() as u64,
                addr: "127.0.0.1".to_string(),
                port: 8000,
                flags: Some(proto::PacketFlags {
                    discard: false,
                    forwarded: false,
                    repair: false,
                    simple_vote_tx: false,
                    tracer_packet: false,
                    from_staked_node: true,
                }),
                sender_stake: 1_000_000_000,
            }),
        })
        .collect();

    let req = proto::SendBundleRequest {
        bundle: Some(proto::Bundle {
            header: Some(proto::Header {
                ts: Some(proto::Timestamp {
                    seconds: 1_766_361_600,
                    nanos: 0,
                }),
            }),
            packets,
        }),
    };
    req.encode_to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_scenarios_only_expand_versioned_packets() {
        for limit in [
            TX_V1_MAX_SIZE,
            TX_V1_SIMD0742_MAX_SIZE,
            TX_V2_FEB2027_MAX_SIZE,
        ] {
            for prefix in [1, 0x80, V1_PREFIX, V2_PREFIX, 0x83] {
                let cap = match prefix {
                    V1_PREFIX | V2_PREFIX => limit,
                    _ => PACKET_DATA_SIZE,
                };
                for len in [cap - 1, cap, cap + 1] {
                    let mut data = vec![0; len];
                    data[0] = prefix;
                    assert_eq!(
                        jito_patched_size_check(&data, limit),
                        len <= cap,
                        "prefix={prefix:#x}, limit={limit}, len={len}"
                    );
                }
            }
        }
        assert!(!jito_patched_size_check(&[], TX_V1_MAX_SIZE));
    }

    #[test]
    fn short_ed25519_v2_passes_the_size_gate_but_lacks_version_support() {
        let signer = Ed25519Keypair::generate([7; 32]);
        let tx = build_v2_typed_tx(
            &[TypedSignerRef::Ed25519(&signer)],
            &TxPayloadSpec::jito_tip_transfer(),
            [42; 32],
        );
        assert!(verify_tx_full(&tx));
        assert!(tx.len() <= PACKET_DATA_SIZE);
        assert_eq!(
            jito_current_bam_ingest(&tx),
            IngestOutcome::RejectedUnsupportedV2Sigverify
        );
    }

    #[test]
    fn test_simd0759_wire_constants() {
        assert_eq!(ML_DSA_44_TYPED_SIG_BYTES, 3_734);
        assert_eq!(ED25519_TYPED_SIG_BYTES, 65);
        assert_eq!(V1_V2_FIXED_HEADER_BYTES, 42);
    }

    #[test]
    fn test_v1_ed25519_and_v2_mldsa44_roundtrip_verify() {
        let ed = Ed25519Keypair::generate([7u8; 32]);
        let pq = MlDsa44Keypair::generate_from_seed(&[9u8; 32]);
        assert!(is_off_curve(&pq.address));

        let swap = TxPayloadSpec::realistic_multihop_arb_swap();
        let tip = TxPayloadSpec::jito_tip_transfer();
        let bh = [42u8; 32];

        let tx_v1 = build_v1_ed25519_tx(&[&ed], &swap, bh);
        assert!(verify_tx_full(&tx_v1));
        assert_eq!(jito_current_bam_ingest(&tx_v1), IngestOutcome::Accepted);
        assert_eq!(
            jito_current_block_engine_ingest(&tx_v1),
            IngestOutcome::Accepted
        );

        let tx_v2_swap = build_v2_typed_tx(&[TypedSignerRef::MlDsa44(&pq)], &swap, bh);
        assert!(verify_tx_full(&tx_v2_swap));
        assert_eq!(
            jito_current_bam_ingest(&tx_v2_swap),
            IngestOutcome::RejectedOversizedBamV1OnlyCheck
        );
        assert!(tx_v2_swap.len() > TX_V1_MAX_SIZE);
        assert_eq!(
            jito_current_block_engine_ingest(&tx_v2_swap),
            IngestOutcome::RejectedOversizedBlockEngineLimit
        );

        let tx_v2_tip = build_v2_typed_tx(&[TypedSignerRef::MlDsa44(&pq)], &tip, bh);
        assert!(verify_tx_full(&tx_v2_tip));
        assert!(tx_v2_tip.len() <= TX_V1_MAX_SIZE);
        assert_eq!(
            jito_current_bam_ingest(&tx_v2_tip),
            IngestOutcome::RejectedOversizedBamV1OnlyCheck
        );
        assert_eq!(
            jito_current_block_engine_ingest(&tx_v2_tip),
            IngestOutcome::RejectedUnsupportedV2Sigverify
        );
    }

    #[test]
    fn test_mev_protos_protobuf_roundtrip() {
        let pq = MlDsa44Keypair::generate_from_seed(&[3u8; 32]);
        let swap = TxPayloadSpec::realistic_multihop_arb_swap();
        let tip = TxPayloadSpec::jito_tip_transfer();
        let bh = [1u8; 32];
        let mut txs = Vec::new();
        for _ in 0..4 {
            txs.push(build_v2_typed_tx(&[TypedSignerRef::MlDsa44(&pq)], &swap, bh));
        }
        txs.push(build_v2_typed_tx(&[TypedSignerRef::MlDsa44(&pq)], &tip, bh));

        let wire = encode_mev_protos_send_bundle_request(&txs);
        let decoded = proto::SendBundleRequest::decode(wire.as_slice()).unwrap();
        let bundle = decoded.bundle.unwrap();
        assert_eq!(bundle.packets.len(), 5);
        assert_eq!(bundle.packets[0].data.len(), txs[0].len());
        assert_eq!(bundle.packets[4].data.len(), txs[4].len());
    }

    #[test]
    fn test_corrupted_mldsa44_sig_fails_verify() {
        let pq = MlDsa44Keypair::generate_from_seed(&[5u8; 32]);
        let tip = TxPayloadSpec::jito_tip_transfer();
        let mut tx = build_v2_typed_tx(&[TypedSignerRef::MlDsa44(&pq)], &tip, [0u8; 32]);
        let last = tx.len() - 1;
        tx[last] ^= 0x01;
        assert!(!verify_tx_full(&tx));
    }
}

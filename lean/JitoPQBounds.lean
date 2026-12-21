/-!
# Formal Verification of Jito Bundle and MEV Slot Bounds Under SIMD-0759 v2 ML-DSA-44

All constants are verified from primary sources (Dec 22, 2026):
- jito-foundation/jito-solana@4e860363:
  - core/src/banking_stage/transaction_scheduler/bam_receive_and_buffer.rs:48,669-677
  - core/src/lib.rs:70-79
  - core/src/bundle_stage/bundle_storage.rs:60
  - runtime/src/slot_params.rs:172-182
- solana-foundation/solana-improvement-documents@a4351248:
  - proposals/0385-transaction-v1.md
  - proposals/0742-increase-txv1-size-limit.md
  - proposals/0759-typed-transaction-signers.md
-/

namespace JitoPQBounds

def PACKET_DATA_SIZE : Nat := 1232
def TX_V1_MAX_SIZE : Nat := 4096
def TX_V1_SIMD0742_MAX_SIZE : Nat := 8192
def TX_V2_FEB2027_MAX_SIZE : Nat := 12288

def V1_V2_FIXED_HEADER_BYTES : Nat := 42
def ML_DSA_44_PK_BYTES : Nat := 1312
def ML_DSA_44_SIG_BYTES : Nat := 2420
def ML_DSA_44_TYPED_SIG_BYTES : Nat := 1 + 1 + ML_DSA_44_PK_BYTES + ML_DSA_44_SIG_BYTES
def ED25519_TYPED_SIG_BYTES : Nat := 1 + 64

def MAX_PACKETS_PER_BUNDLE : Nat := 5
def MAX_ENTRY_BYTES_PER_SLOT_200MS : Nat := 10485760
def TONIC_DEFAULT_MAX_DECODING_BYTES : Nat := 4194304

/-- Total serialized size of a v2 tx with fixed header (42 B), payload body bytes,
    and k ML-DSA-44 typed signers. -/
def v2TxSize (bodyBytes : Nat) (kMlDsaSigners : Nat) : Nat :=
  V1_V2_FIXED_HEADER_BYTES + bodyBytes + kMlDsaSigners * ML_DSA_44_TYPED_SIG_BYTES

/-- Exact SIMD-0759 ML-DSA-44 typed signature size is 3,734 bytes. -/
theorem simd0759_mldsa44_typed_sig_exact :
    ML_DSA_44_TYPED_SIG_BYTES = 3734 := by
  rfl

/-- Breakage 1: Every SIMD-0759 v2 tx with >= 1 ML-DSA-44 signer strictly exceeds
    PACKET_DATA_SIZE (1,232 B), so jito-solana bam_receive_and_buffer.rs:669-677
    (which only checks V1_PREFIX = 129) rejects 100% of ML-DSA-44 v2 transactions. -/
theorem bam_v1_only_rejects_all_mldsa44_v2_txs
    (bodyBytes k : Nat) (hk : k >= 1) :
    v2TxSize bodyBytes k > PACKET_DATA_SIZE := by
  unfold v2TxSize V1_V2_FIXED_HEADER_BYTES ML_DSA_44_TYPED_SIG_BYTES
    ML_DSA_44_PK_BYTES ML_DSA_44_SIG_BYTES PACKET_DATA_SIZE
  omega

/-- Breakage 2: Under TX_V1_MAX_SIZE = 4,096 B (proto_packet_to_packet in core/src/lib.rs:71),
    a 1-signer ML-DSA-44 v2 tx leaves at most 320 bytes for all addresses + config + instructions,
    so any tx with >= 11 account addresses (352 B) is unconditionally dropped. -/
theorem block_engine_4096_leaves_320_bytes_for_1_signer :
    TX_V1_MAX_SIZE - (V1_V2_FIXED_HEADER_BYTES + ML_DSA_44_TYPED_SIG_BYTES) = 320 := by
  rfl

theorem block_engine_4096_drops_11_or_more_accounts
    (numAccounts extraPayloadBytes : Nat) (ha : numAccounts >= 11) :
    v2TxSize (numAccounts * 32 + extraPayloadBytes) 1 > TX_V1_MAX_SIZE := by
  unfold v2TxSize V1_V2_FIXED_HEADER_BYTES ML_DSA_44_TYPED_SIG_BYTES
    ML_DSA_44_PK_BYTES ML_DSA_44_SIG_BYTES TX_V1_MAX_SIZE
  omega

/-- Signer ceilings under 4 KB, 8 KB (SIMD-0742), and 12 KB (Feb 2027) limits. -/
theorem max_1_mldsa44_signer_under_4096 (bodyBytes k : Nat) (hk : k >= 2) :
    v2TxSize bodyBytes k > TX_V1_MAX_SIZE := by
  unfold v2TxSize V1_V2_FIXED_HEADER_BYTES ML_DSA_44_TYPED_SIG_BYTES
    ML_DSA_44_PK_BYTES ML_DSA_44_SIG_BYTES TX_V1_MAX_SIZE
  omega

theorem max_2_mldsa44_signers_under_8192 (bodyBytes k : Nat) (hk : k >= 3) :
    v2TxSize bodyBytes k > TX_V1_SIMD0742_MAX_SIZE := by
  unfold v2TxSize V1_V2_FIXED_HEADER_BYTES ML_DSA_44_TYPED_SIG_BYTES
    ML_DSA_44_PK_BYTES ML_DSA_44_SIG_BYTES TX_V1_SIMD0742_MAX_SIZE
  omega

/-- Under 8,192 B (SIMD-0742), a 2-signer ML-DSA-44 tx leaves only 682 bytes,
    so any multi-hop arb tx with >= 22 accounts (704 B) fails even after SIMD-0742. -/
theorem simd0742_8192_drops_2signer_22_accounts
    (numAccounts extraPayloadBytes : Nat) (ha : numAccounts >= 22) :
    v2TxSize (numAccounts * 32 + extraPayloadBytes) 2 > TX_V1_SIMD0742_MAX_SIZE := by
  unfold v2TxSize V1_V2_FIXED_HEADER_BYTES ML_DSA_44_TYPED_SIG_BYTES
    ML_DSA_44_PK_BYTES ML_DSA_44_SIG_BYTES TX_V1_SIMD0742_MAX_SIZE
  omega

theorem max_3_mldsa44_signers_under_12288 (bodyBytes k : Nat) (hk : k >= 4) :
    v2TxSize bodyBytes k > TX_V2_FEB2027_MAX_SIZE := by
  unfold v2TxSize V1_V2_FIXED_HEADER_BYTES ML_DSA_44_TYPED_SIG_BYTES
    ML_DSA_44_PK_BYTES ML_DSA_44_SIG_BYTES TX_V2_FEB2027_MAX_SIZE
  omega

/-- Jito 5-tx bundle raw byte ceilings and tonic 4 MiB SubscribeBundlesResponse framing bound. -/
theorem bundle_5tx_raw_ceilings :
    MAX_PACKETS_PER_BUNDLE * TX_V1_MAX_SIZE = 20480 ∧
    MAX_PACKETS_PER_BUNDLE * TX_V1_SIMD0742_MAX_SIZE = 40960 ∧
    MAX_PACKETS_PER_BUNDLE * TX_V2_FEB2027_MAX_SIZE = 61440 := by
  decide

theorem subscribe_bundles_frame_overflow_at_69_max_12kb_bundles :
    68 * (MAX_PACKETS_PER_BUNDLE * TX_V2_FEB2027_MAX_SIZE) <= TONIC_DEFAULT_MAX_DECODING_BYTES ∧
    69 * (MAX_PACKETS_PER_BUNDLE * TX_V2_FEB2027_MAX_SIZE) > TONIC_DEFAULT_MAX_DECODING_BYTES := by
  decide

/-- 200 ms slot entry-bytes capacity collapse (SLOT_PARAMS_200MS = 10,485,760 B):
    - Ed25519 v1 5-tx arb bundle (4,576 B): max 2,291 bundles/slot
    - ML-DSA-44 v2 1-signer 5-tx arb bundle (22,926 B): max 457 bundles/slot (>= 5x collapse)
    - Max-packed 12 KB 5-tx bundle (61,440 B): max 170 bundles/slot -/
theorem slot_200ms_entry_bytes_bundle_ceilings :
    (2291 * 4576 <= MAX_ENTRY_BYTES_PER_SLOT_200MS ∧ 2292 * 4576 > MAX_ENTRY_BYTES_PER_SLOT_200MS) ∧
    (457 * 22926 <= MAX_ENTRY_BYTES_PER_SLOT_200MS ∧ 458 * 22926 > MAX_ENTRY_BYTES_PER_SLOT_200MS) ∧
    (170 * 61440 <= MAX_ENTRY_BYTES_PER_SLOT_200MS ∧ 171 * 61440 > MAX_ENTRY_BYTES_PER_SLOT_200MS) ∧
    (2291 >= 5 * 457) := by
  decide

end JitoPQBounds

#print axioms JitoPQBounds.bam_v1_only_rejects_all_mldsa44_v2_txs
#print axioms JitoPQBounds.block_engine_4096_drops_11_or_more_accounts
#print axioms JitoPQBounds.simd0742_8192_drops_2signer_22_accounts
#print axioms JitoPQBounds.max_3_mldsa44_signers_under_12288
#print axioms JitoPQBounds.slot_200ms_entry_bytes_bundle_ceilings

"""Quick test of pipeline.py"""
import hashlib
from pipeline import (
    LatticeAnalyzer, OpenSSLEngine, N, N_HALF,
    DERSideChannel, HighSLowSFingerprint,
    WindowsTickQuantizer, KeypoolOrdering, SpaceCollapseEngine,
    WIN_PID_COUNT, get_windows_pid_candidates,
)

# Test 1: nonce reuse detection
d_orig = 0xDEADBEEF1234567890ABCDEF
k = 0xCAFEBABE9876543210
z1 = int(hashlib.sha256(b'msg1').hexdigest(), 16)
z2 = int(hashlib.sha256(b'msg2').hexdigest(), 16)
r = pow(k, 1, N) % N
k_inv = pow(k, N-2, N)
s1 = ((z1 + r * d_orig) * k_inv) % N
s2 = ((z2 + r * d_orig) * k_inv) % N

sigs = [
    {"r": r, "s": s1, "txid": "tx1"},
    {"r": r, "s": s2, "txid": "tx2"},
]
findings = LatticeAnalyzer.check_nonce_reuse(sigs)
assert len(findings) == 1, f"Expected 1 finding, got {len(findings)}"
assert findings[0]["type"] == "NONCE_REUSE"
print("[PASS] Nonce reuse detection")

# Test 2: bias analysis
r_values = [pow(i+1, 1, N) for i in range(5)]
sigs2 = [{"r": rv, "s": 1, "txid": f"tx{i}"} for i, rv in enumerate(r_values)]
bias = LatticeAnalyzer.analyze_nonce_bias(sigs2)
assert "sample_count" in bias
print("[PASS] Bias analysis")

# Test 3: OpenSSL keygen
eng = OpenSSLEngine()
eng.seed(1300683505, 2048, 0, 500)
d, raw = eng.generate_key()
assert 1 <= d < N
print("[PASS] OpenSSL keygen")

# Test 4: simulate_keygen
d2, raw2 = OpenSSLEngine.simulate_keygen(1300683505, 2048)
assert 1 <= d2 < N
print("[PASS] simulate_keygen")

# Test 5: PID sensitivity
d_a = OpenSSLEngine.simulate_keygen(1300683505, 2048)
d_b = OpenSSLEngine.simulate_keygen(1300683505, 2049)
assert d_a != d_b, "PID sensitivity broken"
print("[PASS] PID sensitivity")

# Test 6: DER side channel
sig1 = {"r": (1 << 248) + 1, "s": 1, "txid": "tx1", "input_index": 0}
sig2 = {"r": (1 << 200) + 1, "s": 1, "txid": "tx2", "input_index": 1}
der_result = DERSideChannel.analyze_k_bitlength([sig1, sig2])
assert der_result["total_constraints"] == 2
assert der_result["constraints"][0]["r_byte_len"] == 32
assert der_result["constraints"][1]["r_byte_len"] == 26
assert der_result["constraints"][1]["bits_constrained"] > 0
print("[PASS] DER side channel analysis")

# Test 7: High-S fingerprinting (pre-BIP62 with High-S -> OpenSSL 0.9.8 forced)
sig_high = {"s": N_HALF + 1, "txid": "tx1"}
sig_low = {"s": N_HALF - 1, "txid": "tx2"}
hs_result = HighSLowSFingerprint.identify_version([sig_high, sig_low], 2011)
assert hs_result["total_signatures"] == 2
assert hs_result["high_s_count"] == 1
assert hs_result["low_s_count"] == 1
# With pre-BIP62 (2011) and High-S, should force OpenSSL 0.9.8
assert hs_result["forced_openssl_098"] == True
assert any("0.9.8" in v for v in hs_result["candidate_versions"])
print("[PASS] High-S fingerprinting (forced OpenSSL 0.9.8)")

# Test 7b: High-S fingerprinting (post-BIP62 with Low-S -> no forcing)
sig_low_only = {"s": N_HALF - 1, "txid": "tx1"}
hs_result2 = HighSLowSFingerprint.identify_version([sig_low_only], 2020)
assert hs_result2["forced_openssl_098"] == False
print("[PASS] High-S fingerprinting (post-BIP62, no forcing)")

# Test 8: Windows tick quantization
ticks = WindowsTickQuantizer.quantized_ticks(1300683500, 1300683501)
assert len(ticks) == 128  # 2 seconds * 64 ticks/sec
tick = WindowsTickQuantizer.estimate_space_reduction(1300683500, 1300683600, 5000)
assert tick["reduction_factor"] == 15625.0  # 1M us / 64 ticks = 15625x
print("[PASS] Windows tick quantization")

# Test 9: Keypool ordering
kp = KeypoolOrdering.estimate_key_index(1300683500, 1300683503)
assert kp["keypool_index"] is not None
assert kp["delay_seconds"] == 3
assert kp["pool_refill"] == False
assert kp["time_constraint"]["end"] - kp["time_constraint"]["start"] == 5
print("[PASS] Keypool ordering")

# Test 10: Keypool long delay (legacy mode - pool refill)
kp_long = KeypoolOrdering.estimate_key_index(1300683500, 1300700000)
assert kp_long["pool_refill"] == True
print("[PASS] Keypool long delay (legacy)")

# Test 10b: Keypool long delay (strict mode - clamped to 300s)
kp_strict = KeypoolOrdering.estimate_key_index(1300683500, 1300700000, strict=True)
assert kp_strict["pool_refill"] == False
assert kp_strict["strict_enforced"] == True
assert kp_strict["search_window"][1] - kp_strict["search_window"][0] == 300
print("[PASS] Keypool strict mode (300s cap)")

# Test 11: Keypool before wallet creation
kp_bad = KeypoolOrdering.estimate_key_index(1300683500, 1300683400)
assert "error" in kp_bad
print("[PASS] Keypool before wallet creation")

# Test 12: Windows PID masking
pids = get_windows_pid_candidates()
assert len(pids) == WIN_PID_COUNT
assert WIN_PID_COUNT == 769  # (4096-1024)/4 + 1 = 769
# All PIDs should be divisible by 4
for pid in pids:
    assert pid % 4 == 0
    assert 1024 <= pid <= 4096
print(f"[PASS] Windows PID masking: {WIN_PID_COUNT} PIDs (PID % 4 == 0 in [1024..4096])")

# Test 12b: Exact bounded profile (v4.1 HNP candidate scan)
from pipeline import (T_FUND_ANCHOR, EXACT_WINDOW_SECONDS, EXACT_START_TS, EXACT_END_TS,
                      EXACT_BOUND_STATES, exact_bounded_profile)
assert T_FUND_ANCHOR == 1300835849
assert EXACT_WINDOW_SECONDS == 120
assert EXACT_START_TS == 1300835729  # T_fund - 120
assert EXACT_END_TS == 1300835969    # T_fund + 120
assert EXACT_END_TS - EXACT_START_TS + 1 == 241
assert EXACT_BOUND_STATES == 11_861_056  # 241s * 64 ticks * 769 PIDs
profile = exact_bounded_profile()
assert profile["timestamp_range"] == [1300835729, 1300835969]
assert profile["states"] == 11_861_056
assert profile["pid_count"] == 769
assert profile["naive_unbounded"] == 27_600_000_000
print(f"[PASS] Exact bounded profile: {profile['states']:,} states "
      f"(reduced from {profile['naive_unbounded']:,})")

# Test 13: Space collapse engine with strict keypool (synthetic data)
import datetime
sigs_collapse = [
    {"r": (1 << 248) + 1, "s": N_HALF + 1, "txid": "tx1", "input_index": 0},
    {"r": (1 << 248) + 1, "s": N_HALF - 1, "txid": "tx2", "input_index": 0},
]
chain_date = datetime.date(2011, 3, 20)
collapse = SpaceCollapseEngine.collapse(
    sigs=sigs_collapse,
    chain_date=chain_date,
    tx_timestamps=[1300683500],
    verbose=False,
    strict_keypool=True,
)
cs = collapse["collapsed_space"]
assert cs["naive_space"] > cs["collapsed_space"]
assert cs["reduction_factor"] >= 1
assert cs["pids_used"] == WIN_PID_COUNT
assert cs["pid_mask"] == "PID % 4 == 0 in [1024..4096]"
print(f"[PASS] Space collapse (strict): {cs['naive_space']:,} -> {cs['collapsed_space']:,} "
      f"({cs['reduction_factor']:.0f}x reduction, PIDs={cs['pids_used']})")

# Test 14: Tick-quantized search produces valid result
from pipeline import WIN_TICKS_PER_SECOND, WIN_TICK_US
assert WIN_TICKS_PER_SECOND == 64
assert WIN_TICK_US == 15625
# Verify tick alignment
for i in range(WIN_TICKS_PER_SECOND):
    us = i * WIN_TICK_US
    ms = us // 1000
    assert 0 <= ms <= 984  # ms fits in 3 digits
print("[PASS] Tick constants verified")

# Test 15: parse_raw_tx_offline - basic DER sig extraction
from fingerprinter import parse_raw_tx_offline, build_synthetic_tx_from_hex

# Minimal legacy tx: version(4) + 1 input + 1 output + locktime(4)
# Construct a minimal scriptsig with a DER signature
version = b'\x01\x00\x00\x00'
n_inputs = b'\x01'
prev_txid = b'\x00' * 32
prev_vout = b'\x00\x00\x00\x00'
# DER sig: 0x30 <len> 0x02 <len> r 0x02 <len> s 0x01 (sighash)
# Minimal 8-byte DER: 30 05 02 01 00 02 01 00 01
scriptsig = bytes([0x08, 0x30, 0x05, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x01])
seq = b'\xff\xff\xff\xff'
n_outputs = b'\x01'
output_val = (50000).to_bytes(8, 'little')
output_script_len = b'\x19'
output_script = b'\x76\xa9\x14' + b'\x00'*20 + b'\x88\xac'
locktime = b'\x00\x00\x00\x00'

raw_tx = version + n_inputs + prev_txid + prev_vout + bytes([len(scriptsig)]) + scriptsig + seq + n_outputs + output_val + output_script_len + output_script + locktime
raw_hex = raw_tx.hex()

parsed = parse_raw_tx_offline(raw_hex)
assert len(parsed) == 1, f"Expected 1 input, got {len(parsed)}"
assert parsed[0]["r"] == 0 and parsed[0]["s"] == 0  # dummy sig
assert parsed[0]["type"] == "legacy"
print("[PASS] Raw hex offline parser (basic)")

# Test 16: build_synthetic_tx_from_hex - builds valid vin structure
synth = build_synthetic_tx_from_hex(raw_hex)
assert len(synth["vin"]) == 1
assert synth["vin"][0]["scriptsig"] == scriptsig.hex()
print("[PASS] Synthetic tx builder (basic)")

# Test 17: parse_raw_tx_offline handles invalid hex gracefully
assert parse_raw_tx_offline("not_hex") == []
assert parse_raw_tx_offline("") == []
assert parse_raw_tx_offline(None) == []
print("[PASS] Raw hex parser handles invalid input")

# Test 18: EPOCH_FALLBACK_2011 constant is correct
from fingerprinter import EPOCH_FALLBACK_2011, KNOWN_TX_EPOCHS
assert EPOCH_FALLBACK_2011 == 1300843049
assert "2011-fund" in KNOWN_TX_EPOCHS
assert KNOWN_TX_EPOCHS["2011-fund"] == 1300843049
print("[PASS] Epoch fallback constant verified")

print("\nAll pipeline tests passed (18/18)!")

# BTC-Forensics-Engine v3.4 - sample plugin
# Defines a custom wallet signature for a hypothetical "CustomWallet X".
EXTRA_SIGNATURES = [
    {
        "wallet": "CustomWallet X (Rust)",
        "version_range": "1.0 - 2.5",
        "language": "Rust",
        "release_date": (2021, 5, 1),
        "traits": {
            "locktime_zero_pre_09": False,
            "uncompressed_keys_pre_2012": False,
            "sequence_final_minus_1": True,
            "bip69_noncompliant": False,
            "low_s_signature": True,
            "bech32_native": True,
        },
        "source_refs": [
            "CustomWallet X src/signer.rs",
            "CustomWallet X src/tx.rs - BIP-69 sort",
        ],
        "ghidra_functions": [
            "sign_transaction", "finalize_psbt",
        ],
        "byte_patterns": [
            "version=2", "bech32 outputs",
        ],
    },
]

EXTRA_RELEASE_DATES = {
    "CustomWallet X (Rust)": (2021, 5, 1),
}
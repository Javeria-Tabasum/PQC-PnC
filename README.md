# QuantumCharge-PQC-PnC

A **Post-Quantum Cryptographic Plug-and-Charge (PQC-PnC) authentication scheme** for the ISO 15118 vehicle-to-grid communication standard, with a machine-checked Tamarin security proof and a reproducible reference implementation.

It contains the reference implementation, the Tamarin models with their verification results, and the tables and figures of the scheme.

## What is in this repository

```
QuantumCharge-PQC-PnC/
├── figures/                  # figures of the WEVJ article (PNG)
├── performance_evaluation/   # Python reference implementation + measurement pipeline
│   ├── benchmarks.py             # Per-primitive median/p95 timings (5,000 trials each)
│   ├── protocol_simulation.py    # End-to-end six-phase PQC-PnC session (500 trials)
│   ├── metrics_analysis.py       # Post-processes JSON output into M1-M4 metrics
│   ├── build_figures.py          # Renders the per-role, per-phase and comparison figures
│   ├── run_all.py                # Top-level driver: regenerates everything
│   ├── RESULTS.md                # Result and comparison tables reported in the WEVJ article
│   ├── requirements.txt
│   ├── benchmark_results.json    # Pre-baked measurement output (x86 Kali Linux)
│   ├── protocol_results.json     # Pre-baked end-to-end timing output
│   └── tests/                    # Pytest suite
└── security_evaluation/      # Tamarin Prover formal model
    ├── wevj/                        # model of the WEVJ article (62 rules, 73 lemmas), oracles, driver,
    │                                #   verdicts and logs (results/), terminal screenshots (screenshots/)
    └── SECURITY_TABLES.md           # security-analysis tables of the WEVJ article
```

## Quick start

### 1. Run the reference implementation

```bash
cd performance_evaluation
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 run_all.py
```

`run_all.py` orchestrates four steps:

1. **`benchmarks.py`** times each cryptographic primitive in isolation (5,000 trials per primitive, 200 warmup).
2. **`protocol_simulation.py`** executes the complete six-phase PQC-PnC session (500 trials, 50 warmup).
3. **`metrics_analysis.py`** post-processes the two JSON outputs into the M1 (computation), M2 (execution), M3 (communication), and M4 (storage) metrics.
4. **`build_figures.py`** renders the per-role, per-phase, and comparison figures from the timing data into `results/figures/`.

### 2. Reproduce the security proof

You'll need [Tamarin Prover](https://tamarin-prover.com/) installed (the published runs used 1.11.0 with Maude 3.4).
The model of the WEVJ article, with its proof oracles, driver, per-lemma verdicts and logs, and
instructions, is in [`security_evaluation/wevj/`](security_evaluation/wevj/README.md).

## Cryptographic stack

| Layer | Primitive | Library |
|---|---|---|
| Signature | **ML-DSA-44 (CRYSTALS-Dilithium2)** at NIST L1 | [liboqs](https://openquantumsafe.org/liboqs/) 0.15.0 via `oqs-python` 0.14.1 |
| Key encapsulation | **ML-KEM-512 (CRYSTALS-Kyber512)** at NIST L1 | liboqs 0.15.0 |
| Symmetric | AES-256-GCM | Python `cryptography` (OpenSSL backend) |
| Hash / KDF | SHA-256, SHAKE-256, HKDF-SHA256 | Python `cryptography` |

The protocol is parameterised over the cryptographic algorithm identifier (`ai`), so substituting **ML-DSA-65 + ML-KEM-768** for Level 3 or **ML-DSA-87 + ML-KEM-1024** for Level 5 is a configuration change rather than an architectural change.

## Measured performance (NIST Security Level 1)

| Metric | EV | CP | Notes |
|---|---|---|---|
| **M1** -- Computation per session | 48.17 ± 9.98 ms | 35.80 ± 7.19 ms | Weighted sum, x86 testbed |
| **M2** -- End-to-end wall-clock | matches M1 phase-by-phase | matches M1 phase-by-phase | 500-trial median |
| **M3** -- Communication per online session | -- | 18,929 bytes | FIPS reference sizes, no XML/EXI inflation |
| **M4** -- Long-term credential storage | 14,176 bytes | 8,928 bytes | At provisioning |

The result and comparison tables of the WEVJ article, with their notes and references, are in [`performance_evaluation/RESULTS.md`](performance_evaluation/RESULTS.md).

## Threat model

The scheme is analysed under the **Dolev-Yao adversary model**: the network is fully adversarial (intercept, modify, drop, reorder, delay, replay, inject, downgrade, relay), and the only trusted assumptions are (a) the cryptographic hardness of ML-KEM / ML-DSA / SHAKE-256, (b) non-extractability of HSM-resident keys, and (c) the soundness of the OEM, V2G, and eMSP certificate roots.

## Citation

If you use this work, please cite the repository:

```bibtex
@misc{tabassum2026pqcpnc,
  author       = {Tabassum, Javeria and ul Hassan, Mehmood and Muhammad, Zia},
  title        = {{PQC-PnC}: Reference Implementation, {Tamarin} Model, and
                  Evaluation Results},
  howpublished = {\url{https://github.com/Javeria-Tabasum/PQC-PnC}},
  year         = {2026}
}
```

## Licence

MIT. See [LICENSE](LICENSE) for the full text.

## Reproducibility notes

- All M1-M2 figures were measured on x86-64 Kali Linux 6.x with CPython 3.13.4, liboqs 0.15.0, and oqs-python 0.14.1.
- The Tamarin model was discharged with Tamarin Prover 1.11.0 (Maude 3.4) on x86-64 Kali Linux, one `tamarin-prover --prove=<lemma>` invocation per lemma; every verdict is read from Tamarin's own `summary of summaries` line for the target lemma.
- Per-platform results (Cortex-M4, Cortex-A53) used for comparison are external data; this repository contains x86 measurements only.

## Acknowledgements

This implementation builds on:

- [Open Quantum Safe](https://openquantumsafe.org/) / **liboqs** for the lattice primitives.
- The **CRYSTALS-Kyber** and **CRYSTALS-Dilithium** design teams for the underlying schemes.
- The **Tamarin Prover** authors and community for the formal-verification toolchain.
- The **QuantumCharge** authors (Kern et al., 2023) for the closest published predecessor and the reference cost baseline.

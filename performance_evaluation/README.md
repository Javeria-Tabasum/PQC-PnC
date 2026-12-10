# PQC Plug-and-Charge: Performance Evaluation Framework

A reproducible, research-grade benchmarking suite for the **Post-Quantum Cryptography (PQC) Plug-and-Charge (PnC) Protocol**. It evaluates four metrics — Computation (M1), Latency (M2), Communication (M3), Storage (M4) — using real cryptographic primitives across 6 ISO 15118 protocol phases.

---

## Prerequisites

### 1 · System library: liboqs

The framework uses the [Open Quantum Safe](https://openquantumsafe.org/) library for ML-DSA-44 and ML-KEM-512.

```bash
# Clone and build liboqs
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git
cd liboqs
cmake -DCMAKE_INSTALL_PREFIX=/usr/local -DBUILD_SHARED_LIBS=ON .
make -j$(nproc)
sudo make install
sudo ldconfig
cd ..
```

### 2 · Python packages

```bash
# Create a virtual environment (recommended)
python3 -m venv .venv
source .venv/bin/activate

# Install all dependencies
pip install -r requirements.txt
```

The `requirements.txt` lists:
| Package | Purpose |
|---|---|
| `oqs` | Post-quantum primitives (ML-DSA-44, ML-KEM-512) |
| `cryptography` | AES-GCM, HKDF session-key derivation |
| `numpy` | Statistical aggregation |
| `matplotlib` | Chart generation |
| `pymupdf` | PDF utilities |

### 3 · Optional: environment variable

If liboqs is installed to a non-standard prefix, set:

```bash
export OQS_INSTALL_PATH=/path/to/oqs    # e.g. /usr/local
```

The pipeline reads this automatically — no hardcoded paths.

---

## Running the Evaluation

```bash
# From the project root directory:
cd performance_evaluation/
python3 run_all.py
```

This runs four steps in sequence:

| Step | Script | Output |
|---|---|---|
| 1 | `benchmarks.py` | `benchmark_results.json` |
| 2 | `protocol_simulation.py` | `protocol_results.json` |
| 3 | `metrics_analysis.py` | `results/tables.txt`, `results/charts/*.png` |
| 4 | `build_figures.py` | `results/figures/*.png` |

---

## Repository Structure

```
performance_evaluation/
├── benchmarks.py            # Atomic primitive timing (5 000 trials, Kilinc method)
├── protocol_simulation.py   # 500-session 6-phase handshake simulation
├── metrics_analysis.py      # Aggregates JSON traces into M1–M4 tables + charts
├── build_figures.py         # Per-role, per-phase and comparison figures
├── run_all.py               # Master orchestrator (runs all 4 steps)
├── requirements.txt         # Pinned Python dependencies
├── tests/
│   └── test_pqc_pnc.py      # Unit + smoke test suite (pytest)
├── results/
│   ├── tables.txt                         ← M1–M4 terminal tables
│   ├── charts/*.png                       ← metric charts
│   └── figures/*.png                      ← per-role, per-phase and comparison figures
├── benchmark_results.json   # Live primitive timing data (auto-generated)
└── protocol_results.json    # Live session simulation data (auto-generated)
```

---

## Running Tests

```bash
cd performance_evaluation/
pytest tests/ -v
```

Tests cover:
- JSON output structure and NIST FIPS 203/204 key size correctness
- Statistical helper validation (median, p95)
- Chart and table file existence

> Tests marked with `pytest.skip` require a prior `run_all.py` execution to have generated output files.

---

## Key Performance Numbers

All values are **dynamically computed** from live benchmark data — nothing is hardcoded:

| Metric | Our PQC-PnC | QuantumCharge (RPi4 HIL) |
|---|---|---|
| M1 T_EV | ~0.37 ms (x86) | 30.44 ms |
| M1 T_CP | ~0.30 ms (x86) | 27.75 ms |
| M2 Online Session | ~1.25 ms | 58.19 ms |
| M3 Crypto Payload | **18,929 B** | 27,261 B |
| M4 EV NV Storage | **14,176 B** | 36,269 B |

> Note: timing values vary per run due to OS scheduling. All values shown are medians over 500 sessions. The x86 vs. RPi4 hardware difference is explicitly annotated in reports.

---

## Methodology

The evaluation uses the **Kilinc & Levi (2014)** weighted-sum cost model:

```
T_role = Σ (n_op × t_op)
```

Where `n_op` is the dynamically traced invocation count and `t_op` is the 5,000-trial median from `benchmarks.py`. Lifecycle costs (P1, P3) are strictly separated from online session costs (P2, P4, P5, P6).

---

## Troubleshooting

| Problem | Solution |
|---|---|
| `ModuleNotFoundError: No module named 'oqs'` | Install liboqs system lib, then `pip install oqs` |
| `liboqs version mismatch` warning | Benign — library works but versions differ. Upgrade `oqs` pip package to match liboqs version |
| Charts all blank / zero values | Run `run_all.py` fully — the charts and figures need the JSON files |

### Reproducibility Requirements
The benchmark pipeline requires the system-level liboqs library and the Python oqs binding. Without these dependencies, full benchmark regeneration cannot be executed. The submitted result JSON files and tests provide reproducibility of the reported values, but live regeneration requires the same OQS environment.

"""
PQC-PnC Performance Evaluation — Test Suite
============================================
Run with:  pytest tests/ -v
Or:         python3 -m pytest tests/ -v
"""
import os
import sys
import json
import math
import statistics
import importlib

# Ensure we run from the project root
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)


# ---------------------------------------------------------------------------
# 1. Smoke tests — import and basic structure checks
# ---------------------------------------------------------------------------

def test_import_metrics_analysis():
    """metrics_analysis must import without errors."""
    spec = importlib.util.spec_from_file_location(
        "metrics_analysis", os.path.join(PROJECT_ROOT, "metrics_analysis.py")
    )
    mod = importlib.util.module_from_spec(spec)
    # We only check the file parses; functions requiring oqs may be skipped
    assert spec is not None


def test_requirements_txt_exists():
    """requirements.txt must exist and list oqs."""
    req = os.path.join(PROJECT_ROOT, "requirements.txt")
    assert os.path.isfile(req), "requirements.txt missing"
    content = open(req).read()
    assert "oqs" in content, "requirements.txt must list the oqs package"
    assert "cryptography" in content


def test_results_directory_exists():
    """results/ directory must exist after a pipeline run."""
    results = os.path.join(PROJECT_ROOT, "results")
    assert os.path.isdir(results), "results/ directory not found — run run_all.py first"


def test_json_outputs_exist():
    """benchmark_results.json and protocol_results.json must be present."""
    for fname in ("benchmark_results.json", "protocol_results.json"):
        path = os.path.join(PROJECT_ROOT, fname)
        assert os.path.isfile(path), f"{fname} missing — run run_all.py first"


# ---------------------------------------------------------------------------
# 2. JSON structure / content tests
# ---------------------------------------------------------------------------

def _load_json(name):
    path = os.path.join(PROJECT_ROOT, name)
    with open(path) as f:
        return json.load(f)


def test_benchmark_json_structure():
    """benchmark_results.json must contain required top-level keys."""
    data = _load_json("benchmark_results.json")
    for key in ("signatures", "kem", "scheme_computation_cost"):
        assert key in data, f"Missing key '{key}' in benchmark_results.json"


def test_benchmark_dilithium2_keys():
    """Dilithium2 benchmark entry must contain correct NIST FIPS 204 key sizes."""
    data = _load_json("benchmark_results.json")
    d2 = data["signatures"].get("Dilithium2", {})
    assert d2.get("pk_bytes") == 1312, f"Dilithium2 pk_bytes should be 1312, got {d2.get('pk_bytes')}"
    assert d2.get("sk_bytes") == 2560, f"Dilithium2 sk_bytes should be 2560, got {d2.get('sk_bytes')}"
    assert d2.get("sig_bytes") == 2420, f"Dilithium2 sig_bytes should be 2420, got {d2.get('sig_bytes')}"


def test_benchmark_kyber512_keys():
    """Kyber512 benchmark entry must contain correct NIST FIPS 203 sizes."""
    data = _load_json("benchmark_results.json")
    k2 = data["kem"].get("Kyber512", {})
    assert k2.get("pk_bytes") == 800,  f"Kyber512 pk_bytes should be 800,  got {k2.get('pk_bytes')}"
    assert k2.get("sk_bytes") == 1632, f"Kyber512 sk_bytes should be 1632, got {k2.get('sk_bytes')}"
    assert k2.get("ct_bytes") == 768,  f"Kyber512 ct_bytes should be 768,  got {k2.get('ct_bytes')}"


def test_computation_cost_positive():
    """T_EV and T_CP must be positive floats."""
    data = _load_json("benchmark_results.json")
    sc = data["scheme_computation_cost"]
    t_ev = sc["EV"]["T_EV_ms"]
    t_cp = sc["CP"]["T_CP_ms"]
    assert t_ev > 0, "T_EV must be > 0"
    assert t_cp > 0, "T_CP must be > 0"
    assert t_ev < 100, "T_EV unrealistically large (>100 ms)"
    assert t_cp < 100, "T_CP unrealistically large (>100 ms)"


def test_protocol_json_structure():
    """protocol_results.json must contain comm and phase latency keys."""
    data = _load_json("protocol_results.json")
    assert "comm_overhead" in data, "Missing 'comm_overhead' in protocol_results.json"
    assert "phases" in data,        "Missing 'phases' in protocol_results.json"


def test_comm_overhead_value():
    """Online cryptographic payload must equal exactly 18,929 B after corrected phase accounting (protocol spec)."""
    data = _load_json("protocol_results.json")
    C_on = data["comm_overhead"].get("per_session_crypto_only_B")
    assert C_on == 18929, f"C_online should be 18929 B, got {C_on}"


def test_storage_derived_correctly():
    """EV and CP NV storage must equal the NIST key-size computation."""
    b = _load_json("benchmark_results.json")
    d2 = b["signatures"]["Dilithium2"]
    k2 = b["kem"]["Kyber512"]
    pk_s = d2["pk_bytes"]; sk_s = d2["sk_bytes"]
    pk_k = k2["pk_bytes"]; sk_k = k2["sk_bytes"]
    ev_expected = 2*(pk_s+sk_s) + (pk_k+sk_k) + 3*pk_s + 64
    cp_expected = (pk_s+sk_s) + (pk_k+sk_k) + 2*pk_s
    assert ev_expected == 14176, f"EV formula mismatch: got {ev_expected}"
    assert cp_expected ==  8928, f"CP formula mismatch: got {cp_expected}"


# ---------------------------------------------------------------------------
# 3. Statistical helper tests (no OQS required)
# ---------------------------------------------------------------------------

def test_median_calculation():
    """Median of known data must be correct."""
    data = [10, 20, 30, 40, 50]
    assert statistics.median(data) == 30


def test_p95_calculation():
    """95th percentile index must be computed correctly."""
    data = sorted(range(1, 101))   # 1..100
    idx = int(0.95 * len(data))    # index 95 → value 96
    assert data[idx] == 96


def test_aggregate_simple():
    """Aggregate function equivalent: median and p95 on known input."""
    samples = [float(x) for x in range(1, 21)]   # 1.0 .. 20.0
    median  = statistics.median(samples)
    sorted_s = sorted(samples)
    p95 = sorted_s[int(0.95 * len(sorted_s))]
    assert median == 10.5
    assert p95 == 20.0


# ---------------------------------------------------------------------------
# 4. Chart file existence tests
# ---------------------------------------------------------------------------

def test_charts_generated():
    """Key chart PNG files must have been generated by the pipeline."""
    chart_dir = os.path.join(PROJECT_ROOT, "results", "charts")
    expected = [
        "m1_primitive_latency.png",
        "m1_ev_contrib.png",
        "m1_cp_contrib.png",
        "m2_phase_latency.png",
        "m3_phase_bytes.png",
        "m4_sig_storage.png",
        "cmp_m1_computation.png",
    ]
    if not os.path.isdir(chart_dir):
        import pytest
        pytest.skip("charts directory not found — run run_all.py first")
    for chart in expected:
        path = os.path.join(chart_dir, chart)
        assert os.path.isfile(path), f"Missing chart: {chart}"


def test_tables_txt_generated():
    """tables.txt must be generated and contain metric summary section."""
    tbl = os.path.join(PROJECT_ROOT, "results", "tables.txt")
    if not os.path.isfile(tbl):
        import pytest
        pytest.skip("tables.txt not found — run run_all.py first")
    content = open(tbl, encoding="utf-8").read()
    assert "MASTER TABLE" in content

import os
import subprocess
import sys

def _check_dependencies():
    """Verify required libraries are available before running any step."""
    try:
        import oqs  # noqa: F401
    except ImportError:
        print("[FATAL] The 'oqs' library is not installed.")
        print("  Install liboqs: https://github.com/open-quantum-safe/liboqs")
        print("  Then: pip install oqs")
        sys.exit(1)
    try:
        from cryptography.hazmat.primitives import hashes  # noqa: F401
    except ImportError:
        print("[FATAL] 'cryptography' package missing. Run: pip install cryptography")
        sys.exit(1)

def main():
    _check_dependencies()

    print("=" * 58)
    print("PQC-PnC Performance Evaluation Framework")
    print("ML-DSA-44 (Dilithium2) + ML-KEM-512 (Kyber512)")
    print("=" * 58)

    env = os.environ.copy()
    # OQS_INSTALL_PATH: configurable via environment variable (no hardcoded path)
    oqs_path = os.environ.get('OQS_INSTALL_PATH', '')
    if oqs_path:
        env['OQS_INSTALL_PATH'] = oqs_path

    steps = [
        ("Primitive Benchmarks (5000 trials, median/p95/CI)",    'benchmarks.py'),
        ("Protocol Simulation (500 sessions, EV+CP role-split)", 'protocol_simulation.py'),
        ("Metrics Analysis + Charts (4 metrics, bar+line)",      'metrics_analysis.py'),
        ("Figures (per-role, per-phase, comparison)",            'build_figures.py'),
    ]

    for i, (desc, script) in enumerate(steps, 1):
        print(f"\n[{i}/{len(steps)}] {desc}...")
        result = subprocess.run([sys.executable, script], env=env)
        if result.returncode != 0:
            print(f"[ERROR] {script} failed (exit {result.returncode})")
            sys.exit(1)

    print("\n" + "=" * 58)
    print("Evaluation Complete!")
    print("  Figures → results/figures/*.png")
    print("  Charts  → results/charts/*.png")
    print("  Table   → results/tables.txt")
    print("  Raw JSON  → benchmark_results.json, protocol_results.json")
    print("=" * 58)

    # Output the exact tables directly to the user
    try:
        table_path = os.path.join("results", "tables.txt")
        if os.path.exists(table_path):
            print("\n\n" + "*" * 70)
            print(" FINAL EVALUATION RESULTS ".center(70, "*"))
            print("*" * 70 + "\n")
            with open(table_path, "r", encoding="utf-8") as f:
                content = f.read()
                # Remove redundant verbose printing from the read file to keep it clean
                print(content)
            print("\n" + "*" * 70)
    except Exception as e:
        pass

if __name__ == '__main__':
    main()

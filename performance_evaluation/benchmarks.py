"""
benchmarks.py — PQC-PnC Primitive Benchmarking
Following Kilinc et al. (2014) methodology:
  1. Measure each primitive individually (sign, verify, keygen, encap, decap,
     hash-SHA256, nonce/random, timestamp, HKDF, AEAD)
  2. Count how many times each is invoked in each protocol phase per role
  3. Multiply count × per-op time = total overhead contribution per metric

Cryptographic construction note (Issue 1 — KEM-DEM hybrid):
  ML-KEM (Kyber) is a Key Encapsulation Mechanism, not a payload cipher.
  In this implementation it is used in a standard KEM-DEM hybrid construction:
    (ss, ct) = KEM.Encap(pk)        # shared secret + ciphertext
    Ksess    = HKDF(ss)              # derive symmetric key
    payload  = AES-256-GCM.Enc(Ksess, data)  # encrypt payload
  This matches the ISO 15118-20 DIN SPEC Annex C hybrid KEM-DEM pattern and
  is the standard academic treatment (Bernstein-Lange 2017; RFC 9180 HPKE).

Primary: ML-DSA-44 (Dilithium2) + ML-KEM-512 (Kyber512)
Output: benchmark_results.json
"""

import os, json, time, statistics, math, os
import hashlib, secrets
import oqs
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF as _HKDF
from cryptography.hazmat.primitives import hashes as _hashes

os.makedirs('results', exist_ok=True)

WARMUP  = 200
TRIALS  = 5000
MSG     = b'PQC-PnC benchmark payload 2025 - transcript hash simulation'

# ── Per-phase, per-role operation counts (Issue 2 fix) ───────────────────────
# PHASE_OPERATIONS Dictionary completely removed (Audit Issue 1 Fix)
# Operations are now traced dynamically directly from actual cryptographic calls.
import protocol_simulation

# ── Aggregate online-session totals derived from PHASE_OPERATIONS ─────────────
# Flat totals for Kilinc weighted-sum computation (used in compute_scheme_cost)
SCHEME_PRIMITIVE_COUNTS = {
    # Signature operations — ONLINE SESSION ONLY (no KeyGen; keys pre-provisioned)
    'SIG_KeyGen':  ('Signature KeyGen (ML-DSA-44)',        0),   # Pre-provisioned; NOT in session
    'SIG_Sign':    ('Signature Sign (ML-DSA-44)',          2),   # EV: P4+P6 → 2 total
    'SIG_Verify':  ('Signature Verify (ML-DSA-44)',        2),   # EV: P2+P4 → 2 total
    # KEM operations
    'KEM_KeyGen':  ('KEM KeyGen (ML-KEM-512)',             0),   # Pre-provisioned; NOT in session
    'KEM_Encap':   ('KEM Encapsulation (ML-KEM-512)',      2),   # P4: EV→CP + CP→EV
    'KEM_Decap':   ('KEM Decapsulation (ML-KEM-512)',      2),   # P4: CP decaps + EV decaps
    # Symmetric / AEAD / HKDF
    'AEAD_Encrypt':('AES-256-GCM Encrypt (P5 payment)',    1),   # P5: EV encrypts payment request
    'AEAD_Decrypt':('AES-256-GCM Decrypt (P5 payment)',    1),   # P5: CP decrypts payment request
    'HKDF':        ('HKDF-SHA256 Session Key Derivation',  2),   # P4: EV+CP each derive Ksess
    'HASH_SHA256': ('SHA-256 Hash (transcript)',            2),   # P4 transcript binding (EV+CP)
    'NONCE_GEN':   ('Nonce Generation (32-byte random)',   4),   # P4×2 (EV+CP)
    'TIMESTAMP':   ('Timestamp Read (os.time)',             6),   # P2,P4,P6 × EV+CP
}

# ── Statistics helper ─────────────────────────────────────────────────────────

def agg(samples: list) -> dict:
    n = len(samples)
    s = sorted(samples)
    med  = statistics.median(s)
    mean = statistics.mean(s)
    std  = statistics.stdev(s) if n > 1 else 0.0
    p95  = s[int(0.95 * n)]
    ci95 = 1.96 * std / math.sqrt(n) if n > 1 else 0.0
    return {
        'median_ms': round(med,  6),
        'mean_ms':   round(mean, 6),
        'p95_ms':    round(p95,  6),
        'std_ms':    round(std,  6),
        'ci95_ms':   round(ci95, 6),
        'n_trials':  n,
    }

def bench(fn, warmup=WARMUP, trials=TRIALS) -> list:
    for _ in range(warmup): fn()
    out = []
    for _ in range(trials):
        t0 = time.perf_counter_ns()
        fn()
        out.append((time.perf_counter_ns() - t0) / 1e6)
    return out


# ── Hash + nonce + timestamp ────────────────────────────────────────────────--

def bench_symmetric():
    results = {}

    print("  Benchmarking SHA-256 Hash...")
    results['HASH_SHA256'] = agg(bench(
        lambda: hashlib.sha256(MSG).digest(), warmup=500, trials=TRIALS))

    print("  Benchmarking HKDF (HMAC-SHA-256, 32B key material)...")
    ikm = secrets.token_bytes(32)  # IKM = KEM shared secret
    def _hkdf_op():
        _HKDF(algorithm=_hashes.SHA256(), length=32, salt=None,
              info=b'PQC-PnC-v1').derive(ikm)
    results['HKDF'] = agg(bench(_hkdf_op, warmup=500, trials=TRIALS))
    # Backward-compat alias used in older keys
    results['DERIVE_SESSION_KEY'] = results['HKDF']

    print("  Benchmarking AES-256-GCM Encrypt (64-byte payload)...")
    aes_key  = secrets.token_bytes(32)
    aes_nonce = secrets.token_bytes(12)
    pay_pt   = secrets.token_bytes(64)
    aes_gcm  = AESGCM(aes_key)
    aes_ct   = aes_gcm.encrypt(aes_nonce, pay_pt, None)
    results['AEAD_Encrypt'] = agg(bench(
        lambda: aes_gcm.encrypt(aes_nonce, pay_pt, None), warmup=500, trials=TRIALS))

    print("  Benchmarking AES-256-GCM Decrypt (64-byte ciphertext)...")
    results['AEAD_Decrypt'] = agg(bench(
        lambda: aes_gcm.decrypt(aes_nonce, aes_ct, None), warmup=500, trials=TRIALS))

    print("  Benchmarking Nonce Generation (32 bytes)...")
    results['NONCE_GEN'] = agg(bench(
        lambda: secrets.token_bytes(32), warmup=500, trials=TRIALS))

    print("  Benchmarking Timestamp Read...")
    results['TIMESTAMP'] = agg(bench(
        lambda: time.time_ns(), warmup=500, trials=TRIALS))

    print("  Benchmarking Concatenation (32B + 32B)...")
    k1, k2 = b"A"*32, b"B"*32
    results['CONCATENATE'] = agg(bench(
        lambda: k1 + k2, warmup=500, trials=TRIALS))
    # NOTE: XOR MASK/UNMASK removed — not part of the protocol.
    # Payload confidentiality is provided by AES-256-GCM (AEAD_Encrypt/Decrypt above).

    return results


# ── Signature primitives ──────────────────────────────────────────────────────

def bench_signatures():
    results = {}

    # PQC Signatures
    pqc_map = {
        'Dilithium2': 'ML-DSA-44',
    }
    enabled = set(oqs.get_enabled_sig_mechanisms())
    for name, alg in pqc_map.items():
        actual = alg if alg in enabled else (name if name in enabled else None)
        if not actual:
            print(f"  Skipping {name}")
            continue
        print(f"  Benchmarking {name} (via {actual})...")
        with oqs.Signature(actual) as s:
            pk = s.generate_keypair()
            sk_raw = s.export_secret_key()
            ref_sig = s.sign(MSG)

            results[name] = {
                'KeyGen':    agg(bench(lambda: s.generate_keypair(), warmup=50, trials=TRIALS//4)),
                'Sign':      agg(bench(lambda: s.sign(MSG))),
                'Verify':    agg(bench(lambda: s.verify(MSG, ref_sig, pk))),
                'pk_bytes':  s.details['length_public_key'],
                'sk_bytes':  s.details['length_secret_key'],
                'sig_bytes': s.details['length_signature'],
                'type': 'PQC',
            }

    return results


# ── KEM primitives ────────────────────────────────────────────────────────────

def bench_kems():
    results = {}

    # PQC KEMs
    pqc_map = {
        'Kyber512':  'ML-KEM-512',
    }
    enabled = set(oqs.get_enabled_kem_mechanisms())
    for name, alg in pqc_map.items():
        actual = alg if alg in enabled else (name if name in enabled else None)
        if not actual:
            print(f"  Skipping {name}")
            continue
        print(f"  Benchmarking {name} (via {actual})...")
        with oqs.KeyEncapsulation(actual) as k:
            pk = k.generate_keypair()
            ct, ss = k.encap_secret(pk)
            results[name] = {
                'KeyGen':   agg(bench(lambda: k.generate_keypair(), warmup=50, trials=TRIALS//4)),
                'Encap':    agg(bench(lambda: k.encap_secret(pk))),
                'Decap':    agg(bench(lambda: k.decap_secret(ct))),
                'pk_bytes': k.details['length_public_key'],
                'sk_bytes': k.details['length_secret_key'],
                'ct_bytes': k.details['length_ciphertext'],
                'ss_bytes': k.details['length_shared_secret'],
                'type': 'PQC',
            }

    return results


# ── Scheme-weighted cost (T_EV, T_CP) ────────────────────────────────────────

def compute_scheme_cost(sig_res, kem_res, sym_res):
    """
    Per Kilinc method:
      For each primitive, compute: count × median_time = contribution
      Sum over EV role and CP role separately.
    """
    d2  = sig_res.get('Dilithium2', {})
    k2  = kem_res.get('Kyber512',   {})
    h   = sym_res.get('HASH_SHA256',{})
    nonc = sym_res.get('NONCE_GEN', {})
    ts   = sym_res.get('TIMESTAMP', {})

    t_sign    = d2.get('Sign',    {}).get('median_ms', 0)
    t_verify  = d2.get('Verify',  {}).get('median_ms', 0)
    t_encap   = k2.get('Encap',   {}).get('median_ms', 0)
    t_decap   = k2.get('Decap',   {}).get('median_ms', 0)
    t_hash    = h.get('median_ms', 0)
    t_hkdf    = sym_res.get('HKDF', {}).get('median_ms', 0)
    t_aead_e  = sym_res.get('AEAD_Encrypt', {}).get('median_ms', 0)
    t_aead_d  = sym_res.get('AEAD_Decrypt', {}).get('median_ms', 0)
    t_nonce   = nonc.get('median_ms', 0)
    t_ts      = ts.get('median_ms', 0)
    t_concat  = sym_res.get('CONCATENATE', {}).get('median_ms', 0)

    # ── ONLINE SESSION primitive counts (Audit fix: dynamically traced!) ──
    # Instantiate simulation dynamically
    sig_alg, kem_alg = protocol_simulation.get_alg_names()
    ks = protocol_simulation.KeyStore(sig_alg, kem_alg)
    sim = protocol_simulation.Session(ks)
    _, traced_counts = sim.run(verbose=False)
    
    # We aggregate P2, P4, P5, P6 (Online Session only)
    online_phases = ['P2', 'P4', 'P5', 'P6']
    
    ev, cp = {}, {}
    for ph in online_phases:
        for op, count in traced_counts[ph]['ev'].items():
            cost = locals().get(f't_{op.lower().replace("hash_sha256", "hash").replace("aead_encrypt", "aead_e")}', 0)
            if op == 'SIG_Sign': cost = t_sign
            elif op == 'SIG_Verify': cost = t_verify
            elif op == 'KEM_Encap': cost = t_encap
            elif op == 'KEM_Decap': cost = t_decap
            elif op == 'AEAD_Encrypt': cost = t_aead_e
            elif op == 'AEAD_Decrypt': cost = t_aead_d
            elif op == 'HKDF' or op == 'HKDF_SHA256': cost = t_hkdf
            elif op == 'HASH_SHA256': cost = t_hash
            elif op == 'NONCE_GEN': cost = t_nonce
            elif op == 'TIMESTAMP': cost = t_ts
            elif op == 'CONCATENATE': cost = t_concat
            
            if op in ev:
                ev[op] = (ev[op][0] + count, cost)
            else:
                ev[op] = (count, cost)
                
        for op, count in traced_counts[ph]['cp'].items():
            cost = locals().get(f't_{op.lower()}', 0)
            if op == 'SIG_Sign': cost = t_sign
            elif op == 'SIG_Verify': cost = t_verify
            elif op == 'KEM_Encap': cost = t_encap
            elif op == 'KEM_Decap': cost = t_decap
            elif op == 'AEAD_Encrypt': cost = t_aead_e
            elif op == 'AEAD_Decrypt': cost = t_aead_d
            elif op == 'HKDF' or op == 'HKDF_SHA256': cost = t_hkdf
            elif op == 'HASH_SHA256': cost = t_hash
            elif op == 'NONCE_GEN': cost = t_nonce
            elif op == 'TIMESTAMP': cost = t_ts
            elif op == 'CONCATENATE': cost = t_concat
            
            if op in cp:
                cp[op] = (cp[op][0] + count, cost)
            else:
                cp[op] = (count, cost)

    def compute(role_dict):
        rows = []
        total = 0.0
        for op, (count, t_op) in role_dict.items():
            contrib = round(count * t_op, 6)
            total += contrib
            rows.append({
                'operation': op,
                'description': SCHEME_PRIMITIVE_COUNTS.get(op, ('', 0))[0],
                'count': count,
                'per_op_ms': round(t_op, 6),
                'total_contrib_ms': contrib,
            })
        return rows, round(total, 6)

    ev_rows, T_EV = compute(ev)
    cp_rows, T_CP = compute(cp)

    return {
        'EV': {'rows': ev_rows, 'T_EV_ms': T_EV},
        'CP': {'rows': cp_rows, 'T_CP_ms': T_CP},
        'T_total_ms': round(T_EV + T_CP, 6),
        'traced_counts': traced_counts,
    }


if __name__ == '__main__':
    print("=== PQC-PnC Primitive Benchmarks (Kilinc Method) ===")
    print(f"  Warmup={WARMUP}, Trials={TRIALS}")

    print("\n[Symmetric / Hash / Nonce]")
    sym_res = bench_symmetric()

    print("\n[Signatures]")
    sig_res = bench_signatures()

    print("\n[KEMs]")
    kem_res = bench_kems()

    print("\n[Scheme-Weighted Computation Cost]")
    scheme = compute_scheme_cost(sig_res, kem_res, sym_res)
    print(f"  T_EV = {scheme['EV']['T_EV_ms']} ms")
    print(f"  T_CP = {scheme['CP']['T_CP_ms']} ms")
    print(f"  T_total = {scheme['T_total_ms']} ms")

    # One-time setup cost (keygen) — separate from online session T_EV/T_CP
    d2_kg = sig_res.get('Dilithium2', {}).get('KeyGen', {}).get('median_ms', 0)
    k2_kg = kem_res.get('Kyber512',  {}).get('KeyGen', {}).get('median_ms', 0)
    setup_cost = {
        'SIG_KeyGen_ms': d2_kg,
        'KEM_KeyGen_ms': k2_kg,
        'total_setup_ms': round(d2_kg + k2_kg, 6),
        'note': 'One-time per-device provisioning cost; excluded from online T_EV/T_CP',
    }
    print(f"  Setup cost (one-time keygen): {setup_cost['total_setup_ms']:.4f} ms"
          f" (SIG_KeyGen={d2_kg:.4f} ms, KEM_KeyGen={k2_kg:.4f} ms)")

    output = {
        'symmetric': sym_res,
        'signatures': sig_res,
        'kem': kem_res,
        'scheme_computation_cost': scheme,
        'phase_operations': scheme['traced_counts'],
        'setup_cost': setup_cost,
    }
    with open('benchmark_results.json', 'w') as f:
        json.dump(output, f, indent=2)

    print("\nBenchmarks saved to benchmark_results.json")

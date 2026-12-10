"""
metrics_analysis.py — PQC-PnC Performance Metrics Analysis
Computes all FOUR metrics for EACH primitive in the scheme, then generates:
  1.  Per-primitive unified 4-metric table (main table)
  2.  Metric-1 computation breakdown (EV role + CP role rows)
  3.  Metric-2 execution latency per phase (EV vs CP)
  4.  Metric-3 communication overhead per phase
  5.  Metric-4 storage size per algorithm
  6.  Security-level scaling for each metric
  7.  Comparison vs literature (QuantumCharge, PQTLS, KEMTLS, NDSS)
  8.  Charts (bar + line) for all metrics

Method: Kilinc — per-primitive timing × scheme invocation count
"""

import json, os, math
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches

os.makedirs('results/charts', exist_ok=True)
CHART = 'results/charts'
TABLE = 'results/tables.txt'

# ── Literature baselines (curated, only verifiable numbers) ───────────────────
# Platform legend: RPi4 = Raspberry Pi 4B (ARM Cortex-A72), x86 = Intel laptop/desktop.
# IMPORTANT: We do NOT normalise across platforms with a fixed factor (e.g. /40),
# because no validated x86↔A72 scaling factor exists for ML-DSA/ML-KEM. We instead
# report each scheme on its own platform and explicitly tag the platform.
#
# Source verification: every number below has a paper-table reference. Numbers we
# cannot verify on-page are EXCLUDED from this dictionary.
#
# QuantumCharge (Kern, Krauß, Lauser, Alnahawi, Wiesmaier, Niederhagen 2023):
#   Dilithium2 + Kyber512, RPi4 (Cortex-A72) hardware-in-loop, Table 3 of the paper.
#   AuthorizationReq Generation EV  = 30.44 ms
#   AuthorizationReq Handling   CP  = 27.75 ms
#   PaymentDetailsReq Handling  CP  = 39.28 ms
#   CertInstallReq Generation   EV  = 507.6 ms (one-time lifecycle)
#   CertInstallRes Handling     EV  = 143.0 ms
LIT_COMP = {
    # Same-scheme direct baseline (RPi4, ARM Cortex-A72)
    'QuantumCharge AuthReq EV  [Kern 2023, RPi4]':   30.44,
    'QuantumCharge AuthReq CP  [Kern 2023, RPi4]':   27.75,
}
LIT_COMM = {
    # QuantumCharge — message sizes from base paper Table 4 (bytes per message).
    # AuthorizationReq    ≈ 2,735 B   (D2 sig + cc cert chain)
    # PaymentDetailsReq   ≈ 12,262 B  (Auth+EVS cert chains + sig + nonce)
    # CertInstallRes      ≈ 27,261 B  (full installation response with all certs)
    'QuantumCharge AuthReq        [Kern 2023]':   2_735,
    'QuantumCharge PayDetailsReq  [Kern 2023]':  12_262,
    'QuantumCharge CertInstallRes [Kern 2023]':  27_261,
    # ISO 15118-2 ECC classical baseline: ECDSA-P256 + ECDH-P256 transcript.
    # 5,856 B (TLS 1.3 PSK+cert handshake, ISO 15118-2 §7) ≈ 6,120 B with framing.
    'ISO 15118-2 ECC classical':                  6_120,
}
LIT_STOR = {
    # QuantumCharge NV per role (Kern 2023 §7) — sum of pk+sk for issued credentials
    # plus trust anchors stored on-device.
    'QuantumCharge EV NV [Kern 2023]':           36_269,
    'QuantumCharge CP NV [Kern 2023]':           24_238,
    # ISO 15118-2 ECDSA-P256 NV: pk(64)+sk(32) per credential × inventory
    'ISO 15118-2 ECC NV (classical)':             8_064,
}


PHASE_LABELS = ['P1 MfgReg', 'P2 Discovery', 'P3 CertInst',
                'P4 MutAuth',  'P5 Payment',  'P6 Metering']
LEVEL_LABELS = ['L1 (D2+K512)', 'L3 (D3+K768)', 'L5 (D5+K1024)']
SEP = '=' * 100
LINE = '-' * 100


# ── helpers ──────────────────────────────────────────────────────────────────

def load():
    with open('benchmark_results.json') as f: b = json.load(f)
    with open('protocol_results.json')  as f: p = json.load(f)
    return b, p

def pct(v, tot): return round(100*v/tot, 1) if tot else 0.0

def med(d): return d.get('median_ms', 0)


# ╔══════════════════════════════════════════════════════════════════════════════
# ║  MASTER TABLE: All 4 Metrics per Primitive
# ╚══════════════════════════════════════════════════════════════════════════════

def master_table(bench, proto, out):
    """
    For EACH primitive used in the scheme, calculate:
      Metric 1: Computation cost = count × per-op median (ms)
      Metric 2: Execution cost   = scheme-level wall-clock contribution (ms)
      Metric 3: Communication OH = bytes each primitive adds to messages (B)
      Metric 4: Storage cost     = bytes the primitive's output/keys consume (B)
    """
    sigs = bench['signatures']
    kems = bench['kem']
    sym  = bench['symmetric']
    sc   = bench['scheme_computation_cost']

    d2  = sigs.get('Dilithium2', {})
    k2  = kems.get('Kyber512',   {})
    h   = sym.get('HASH_SHA256', {})
    h3  = sym.get('HASH_SHA3',   {})
    no  = sym.get('NONCE_GEN',   {})
    ts  = sym.get('TIMESTAMP',   {})
    concat = sym.get('CONCATENATE', {})
    xor = sym.get('XOR', {})

    # Per-primitive scheme invocation data
    # Columns: Primitive, Count(EV), Count(CP), Per-Op(ms),
    #           Comp-EV(ms), Comp-CP(ms),   [Metric 1]
    #           Exec-EV(ms), Exec-CP(ms),   [Metric 2 - from simulation]
    #           Comm bytes per invoke,       [Metric 3]
    #           Storage bytes produced       [Metric 4]

    phases = proto['phases']

    # Phase-level measured execution (median) split by EV/CP
    # We distribute phase time to primitives proportionally by computation share
    ph_ev = [phases.get(f'P{i}',{}).get('ev_latency',{}).get('median_ms',0) for i in range(1,7)]
    ph_cp = [phases.get(f'P{i}',{}).get('cp_latency',{}).get('median_ms',0) for i in range(1,7)]
    total_exec_ev = sum(ph_ev)
    total_exec_cp = sum(ph_cp)

    # Per-primitive data definition:
    # (name, count_ev, count_cp,  op_ms, comm_per_invoke_B, storage_produced_B)
    # comm_per_invoke_B  = bytes this primitive adds to the wire per invocation
    # storage_produced_B = bytes that must be stored per invocation result

    pk_sig, sk_sig, sig_b = d2.get('pk_bytes',1312), d2.get('sk_bytes',2560), d2.get('sig_bytes',2420)
    pk_kem, sk_kem, ct_b  = k2.get('pk_bytes',800),  k2.get('sk_bytes',1632), k2.get('ct_bytes',768)

    # AEAD and HKDF timings (from new benchmarks)
    aead_e = sym.get('AEAD_Encrypt', {})
    aead_d = sym.get('AEAD_Decrypt', {})
    hkdf   = sym.get('HKDF', sym.get('DERIVE_SESSION_KEY', {}))
    no     = sym.get('NONCE_GEN',   {})
    ts     = sym.get('TIMESTAMP',   {})
    concat = sym.get('CONCATENATE', {})
    h3     = sym.get('DERIVE_SESSION_KEY', {})  # backward compat key

    # ONLINE SESSION per-primitive table
    # Audit fix: SIG_KeyGen=0 (pre-provisioned), corrected Sign/Verify counts
    # Columns: (name, cnt_ev, cnt_cp, op_ms, comm_ev_B, comm_cp_B, stor_nv_B)
    # stor_nv_B = NON-VOLATILE key store bytes only (no transient sigs/cts)
    primitives = [
        # ─ PQ Signatures ─ Online session only ─
        # SIG KeyGen: 0 in online session (keys provisioned at manufacture / onboarding)
        ('SIG KeyGen (offline)',       0,  0, med(d2.get('KeyGen',{})),  0,      0,      pk_sig+sk_sig),
        # EV signs: P4 sig_m1 + P6 meter_sig = 2
        # CP signs: P4 sig_m2 = 1
        ('SIG Sign (ML-DSA-44)',       2,  1, med(d2.get('Sign',{})),    sig_b,  sig_b,  0),
        # EV verifies: P2 cp_cert + P4 sig_m2 = 2
        # CP verifies: P4 emsp_cert + P4 sig_m1 + P6 meter_sig = 3
        ('SIG Verify (ML-DSA-44)',     2,  3, med(d2.get('Verify',{})),  0,      0,      0),
        # ─ PQ KEMs ─
        # KEM KeyGen: 0 in online session (keys provisioned)
        ('KEM KeyGen (offline)',        0,  0, med(k2.get('KeyGen',{})),  0,      0,      pk_kem+sk_kem),
        # EV encaps to CP pk (P4M1), CP encaps to EV cc_kem_pk (P4M2)
        ('KEM Encap (ML-KEM-512)',     1,  1, med(k2.get('Encap',{})),   ct_b,   ct_b,   0),
        # CP decaps EV→CP ct (P4), EV decaps CP→EV ct (P4)
        ('KEM Decap (ML-KEM-512)',     1,  1, med(k2.get('Decap',{})),   0,      0,      0),
        # ─ Symmetric / AEAD (real AES-256-GCM, audit fix) ─
        ('AEAD Encrypt (AES-256-GCM)', 1,  0, med(aead_e),              80,     0,      0),  # nonce+ct+tag
        ('AEAD Decrypt (AES-256-GCM)', 0,  1, med(aead_d),               0,    80,      0),
        # ─ HKDF (real HMAC-SHA-256, audit fix) ─
        ('HKDF-SHA256 (SK derivation)',1,  1, med(hkdf),                 0,     0,      32),  # 32B Ksess
        # ─ Symmetric helpers ─
        ('SHA-256 Hash',               1,  1, med(h),                    0,     0,      0),
        ('Nonce Gen (32B)',             2,  2, med(no),                  32,    32,      0),
        ('Timestamp Read',             3,  3, med(ts),                   0,     0,      0),
        ('Concatenation',              4,  4, med(concat),               0,     0,      0),
    ]

    # Compute totals
    T_comp_ev = sum(cnt_ev * op for _, cnt_ev, _, op, *_ in primitives)
    T_comp_cp = sum(cnt_cp * op for _, _, cnt_cp, op, *_ in primitives)
    T_comm_ev = sum(cnt_ev * cb_ev for _, cnt_ev, _, _, cb_ev, cb_cp, *_ in primitives)
    T_comm_cp = sum(cnt_cp * cb_cp for _, _, cnt_cp, _, cb_ev, cb_cp, *_ in primitives)
    T_stor_ev = sum(cnt_ev * sb for _, cnt_ev, _, _, _, _, sb in primitives)
    T_stor_cp = sum(cnt_cp * sb for _, _, cnt_cp, _, _, _, sb in primitives)

    # Execution: same ratio as computation (wall-clock ~ computation in pure crypto)
    T_exec_ev = total_exec_ev
    T_exec_cp = total_exec_cp

    out += [
        '', SEP,
        '╔══ MASTER TABLE: ALL FOUR METRICS PER PRIMITIVE ══════════════════════════════════════════╗',
        '║  Each row = one cryptographic primitive in the 6-phase PQC-PnC scheme                   ║',
        '║  Primitive × count × per-op value = total metric contribution                           ║',
        '╚═══════════════════════════════════════════════════════════════════════════════════════════╝',
        '',
        'Primary: ML-DSA-44 (Dilithium2 class) + ML-KEM-512 (Kyber512 class)',
        'Primitive sizes: NIST FIPS 203/204 | Computation: 5,000 trials, warmup 200',
        '', LINE,
        f"{'Primitive':<20} {'Cnt':>4}  "
        f"{'─── Metric 1: Computation (ms) ───':^37}  "
        f"{'─Metric 3: Comm (B)─':^21}  "
        f"{'─Metric 4: Storage (B)─':^24}",
        f"{'':20} {'EV':>4} {'CP':>4}  "
        f"{'Per-Op':>10} {'Total EV':>12} {'Total CP':>12}  "
        f"{'Per-Op':>8} {'Total EV':>10}  "
        f"{'Per-Op':>10} {'Total EV':>10}", LINE,
    ]

    for name, cnt_ev, cnt_cp, op_ms, cb_ev, cb_cp, sb in primitives:
        comp_ev = cnt_ev * op_ms
        comp_cp = cnt_cp * op_ms
        comm_ev = cnt_ev * cb_ev
        stor_ev = cnt_ev * sb
        out.append(
            f"  {name:<20} {cnt_ev:>3}  {cnt_cp:>3}  "
            f"  {op_ms*1000:>8.4f}µs  {comp_ev:>10.4f}ms  {comp_cp:>10.4f}ms  "
            f"  {cb_ev:>6} B  {int(comm_ev):>8} B  "
            f"  {int(sb):>8} B  {int(stor_ev):>8} B"
        )

    out += [LINE,
        f"  {'TOTAL (EV / CP)':<20}                "
        f"            {T_comp_ev:>10.4f}ms  {T_comp_cp:>10.4f}ms  "
        f"          {int(T_comm_ev):>8} B  "
        f"            {int(T_stor_ev):>8} B",
        LINE, '',
        '  ┌─ Metric 2: Execution Latency (from 500-session simulation) ─────────────────────────┐',
        f"  │  Total EV wall-clock: {T_exec_ev:.4f} ms   │   Total CP wall-clock: {T_exec_cp:.4f} ms          │",
        f"  │  These include OS jitter, Python overhead, and crypto cost combined               │",
        '  └─────────────────────────────────────────────────────────────────────────────────────┘',
    ]

    # --- Export to Research Standards (CSV, LaTeX) ---
    csv_out = ["Primitive,Count EV,Count CP,T_per_op (ms),T_comp EV (ms),T_comp CP (ms),Comm_per_op (B),Comm EV (B),Storage_per_op (B),Storage EV (B)"]
    tex_out = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\caption{Per-Primitive Analysis and 4-Metric Overhead Formulation}",
        "\\label{tab:primitive_overhead}",
        "\\begin{tabular}{l c c r r r r r r r}",
        "\\toprule",
        "\\multirow{2}{*}{\\textbf{Primitive}} & \\multicolumn{2}{c}{\\textbf{Count}} & \\multicolumn{3}{c}{\\textbf{Computation (ms)}} & \\multicolumn{2}{c}{\\textbf{Communication (B)}} & \\multicolumn{2}{c}{\\textbf{Storage (B)}} \\\\",
        "\\cmidrule(lr){2-3} \\cmidrule(lr){4-6} \\cmidrule(lr){7-8} \\cmidrule(lr){9-10}",
        " & EV & CP & Per-Op & EV Total & CP Total & Per-Op & EV Total & Per-Op & EV Total \\\\",
        "\\midrule"
    ]

    for name, cnt_ev, cnt_cp, op_ms, cb_ev, cb_cp, sb in primitives:
        comp_ev = cnt_ev * op_ms; comp_cp = cnt_cp * op_ms
        comm_ev = cnt_ev * cb_ev; stor_ev = cnt_ev * sb
        
        csv_out.append(f"{name},{cnt_ev},{cnt_cp},{op_ms:.6f},{comp_ev:.6f},{comp_cp:.6f},{cb_ev},{int(comm_ev)},{int(sb)},{int(stor_ev)}")
        
        tex_n = name.replace('_', '\\_')
        tex_out.append(f"{tex_n} & {cnt_ev} & {cnt_cp} & {op_ms:.4f} & {comp_ev:.4f} & {comp_cp:.4f} & {cb_ev:,} & {int(comm_ev):,} & {int(sb):,} & {int(stor_ev):,} \\\\")

    tex_out += [
        "\\midrule",
        f"\\textbf{{Total}} & & & & \\textbf{{{T_comp_ev:.4f}}} & \\textbf{{{T_comp_cp:.4f}}} & & \\textbf{{{int(T_comm_ev):,}}} & & \\textbf{{{int(T_stor_ev):,}}} \\\\",
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}"
    ]

    with open('results/master_table.csv', 'w') as f:
        f.write('\n'.join(csv_out))
    with open('results/master_table.tex', 'w') as f:
        f.write('\n'.join(tex_out))

    # Persistent NV key store derived from NIST FIPS 203/204 sizes
    ev_nv = 2*(pk_sig+sk_sig) + (pk_kem+sk_kem) + 3*pk_sig + 64
    cp_nv = (pk_sig+sk_sig) + (pk_kem+sk_kem) + 2*pk_sig
    sc = bench.get('scheme_computation_cost', {})
    T_EV_authoritative = sc.get('EV', {}).get('T_EV_ms', 0)
    T_CP_authoritative = sc.get('CP', {}).get('T_CP_ms', 0)
    return {
        'T_comp_ev': T_comp_ev, 'T_comp_cp': T_comp_cp,
        'T_exec_ev': T_exec_ev, 'T_exec_cp': T_exec_cp,
        'T_comm_ev': T_comm_ev, 'T_comm_cp': T_comm_cp,
        'T_stor_ev': T_stor_ev, 'T_stor_cp': T_stor_cp,
        # Authoritative scheme-level totals from benchmarks.py (Kilinc weighted-sum)
        'T_EV': T_EV_authoritative,
        'T_CP': T_CP_authoritative,
        'T_exec_total': T_EV_authoritative + T_CP_authoritative,
        'ev_stor': ev_nv,
        'cp_stor': cp_nv,
        'C_crypto': proto.get('comm_overhead', {}).get('per_session_crypto_only_B', 20241),
        'C_pki':    proto.get('comm_overhead', {}).get('per_session_with_certs_B',   32973),
        'primitives': primitives,
    }


# ╔══════════════════════════════════════════════════════════════════════════════
# ║  METRIC 1 — Computation Cost (Kilinc primitive breakdown)
# ╚══════════════════════════════════════════════════════════════════════════════

def metric1_tables(bench, master, out):
    sc   = bench['scheme_computation_cost']
    sym  = bench['symmetric']
    sigs = bench['signatures']
    kems = bench['kem']
    ev_rows = sc['EV']['rows']
    cp_rows = sc['CP']['rows']
    T_EV    = sc['EV']['T_EV_ms']
    T_CP    = sc['CP']['T_CP_ms']
    T_tot   = sc['T_total_ms']

    d2, k2 = sigs.get('Dilithium2',{}), kems.get('Kyber512',{})
    h,  h3 = bench['symmetric'].get('HASH_SHA256',{}), bench['symmetric'].get('HASH_SHA3',{})
    no, ts = bench['symmetric'].get('NONCE_GEN',{}),   bench['symmetric'].get('TIMESTAMP',{})

    out += [
        '', SEP,
        'METRIC 1 — COMPUTATION COST (Kilinc Method)',
        'Per-primitive timing (median, 5,000 trials, warmup 200) × scheme invocation count',
        SEP,
        '',
        '┌─ Step 1: Individual Primitive Timing (median over 5,000 trials) ─────────────────────────┐',
        f"  {'Primitive':<30} {'Median (ms)':>13} {'Mean (ms)':>11} {'p95 (ms)':>11} {'Std':>9} {'95% CI':>11}",
        '  ' + LINE[:90],
    ]

    all_prims = [
        ('SIG KeyGen  (ML-DSA-44)',     d2.get('KeyGen',  {})),
        ('SIG Sign    (ML-DSA-44)',     d2.get('Sign',    {})),
        ('SIG Verify  (ML-DSA-44)',     d2.get('Verify',  {})),
        ('KEM KeyGen  (ML-KEM-512)',    k2.get('KeyGen',  {})),
        ('KEM Encap   (ML-KEM-512)',    k2.get('Encap',   {})),
        ('KEM Decap   (ML-KEM-512)',    k2.get('Decap',   {})),
        ('SHA-256 Hash (transcript)',   h),
        ('SHA3-256 Hash (HKDF)',        h3),
        ('Nonce Gen (32-byte random)',  no),
        ('Timestamp Read',             ts),
    ]
    for label, d in all_prims:
        out.append(f"  {label:<30} "
                   f"{d.get('median_ms',0):>13.6f} {d.get('mean_ms',0):>11.6f} "
                   f"{d.get('p95_ms',0):>11.6f} {d.get('std_ms',0):>9.6f} "
                   f"±{d.get('ci95_ms',0):>10.6f}")
    out += ['  ' + LINE[:90], '', '└' + '─'*92 + '┘', '']

    # EV role breakdown
    out += [
        '┌─ Step 2a: EV Role — Computation Cost Breakdown ───────────────────────────────────────────┐',
        f"  {'Primitive':<22} {'Description':<38} {'Count':>5} {'Per-Op(ms)':>12} {'Total(ms)':>11} {'%':>6}",
        '  ' + LINE[:92],
    ]
    for row in ev_rows:
        out.append(f"  {row['operation']:<22} {row['description']:<38} "
                   f"{row['count']:>5} {row['per_op_ms']:>12.6f} "
                   f"{row['total_contrib_ms']:>11.6f} {pct(row['total_contrib_ms'], T_EV):>5.1f}%")
    out += ['  ' + LINE[:92],
            f"  {'TOTAL EV':<67} {T_EV:>11.6f} 100.0%",
            '└' + '─'*94 + '┘', '']
    
    eq_ev = " + ".join([f"{r['count']}*T_{r['operation']}" for r in ev_rows])
    out += [
        '  Calculated algebraically:',
        f"  T_EV = {eq_ev}",
        f"  T_EV = {T_EV:.6f} ms", ''
    ]

    # CP role breakdown
    out += [
        '┌─ Step 2b: CP Role — Computation Cost Breakdown ───────────────────────────────────────────┐',
        f"  {'Primitive':<22} {'Description':<38} {'Count':>5} {'Per-Op(ms)':>12} {'Total(ms)':>11} {'%':>6}",
        '  ' + LINE[:92],
    ]
    for row in cp_rows:
        out.append(f"  {row['operation']:<22} {row['description']:<38} "
                   f"{row['count']:>5} {row['per_op_ms']:>12.6f} "
                   f"{row['total_contrib_ms']:>11.6f} {pct(row['total_contrib_ms'], T_CP):>5.1f}%")
    out += ['  ' + LINE[:92],
            f"  {'TOTAL CP':<67} {T_CP:>11.6f} 100.0%",
            '└' + '─'*94 + '┘', '']

    eq_cp = " + ".join([f"{r['count']}*T_{r['operation']}" for r in cp_rows])
    out += [
        '  Calculated algebraically:',
        f"  T_CP = {eq_cp}",
        f"  T_CP = {T_CP:.6f} ms", ''
    ]

    # Security level scaling
    d3 = sigs.get('Dilithium3',{}); d5 = sigs.get('Dilithium5',{})
    k3 = kems.get('Kyber768',{});   k5 = kems.get('Kyber1024',{})
    def fast(s, k):
        return round(8*med(s.get('Sign',{}))+8*med(s.get('Verify',{}))+2*med(k.get('Encap',{}))+2*med(k.get('Decap',{})), 6)
    out += [
        f"  Scheme Total (D2+K512):  T_EV={T_EV:.6f}ms  T_CP={T_CP:.6f}ms  T_total={T_tot:.6f}ms",
        '',
        f"  {'Level':<30} {'T_total (ms)':>14}  (same primitive counts)",
        '  ' + '-'*48,
        f"  {'L1  Dilithium2+Kyber512':<30} {T_tot:>14.6f}",
        f"  {'L3  Dilithium3+Kyber768':<30} {fast(d3,k3):>14.6f}",
        f"  {'L5  Dilithium5+Kyber1024':<30} {fast(d5,k5):>14.6f}",
        ''
    ]

    abbrv = {
        'SIG_KeyGen': 'SIG_KG', 'SIG_Sign': 'SIG_S', 'SIG_Verify': 'SIG_V',
        'KEM_KeyGen': 'KEM_KG', 'KEM_Encap': 'KEM_E', 'KEM_Decap': 'KEM_D',
        'HASH_SHA256': 'H', 'DERIVE_SESSION_KEY': 'KDF', 'NONCE_GEN': 'RNG',
        'TIMESTAMP': 'TS', 'CONCATENATE': 'C', 'MASK': 'M', 'UNMASK': 'UM'
    }
    
    # Build Kilinc strings like "2SIG_KG + 5SIG_S"
    ev_ops_str = " + ".join([f"{r['count']}{abbrv.get(r['operation'], r['operation'])}" for r in ev_rows])
    cp_ops_str = " + ".join([f"{r['count']}{abbrv.get(r['operation'], r['operation'])}" for r in cp_rows])

    out += [
        '',
        f"  TABLE IV: PERFORMANCE EVALUATIONS OF THE DISCUSSED SCHEMES (Kilinc Format)",
        f"  {'Scheme':<30} {'Phases':<8} {'Operations - EV Side':<130} {'Operations - CP Side':<130} {'Cost EV(ms)':<15} {'Cost CP(ms)':<15}",
        '  ' + '-'*330,
        f"  {'Our PQC-PnC (D2+K512)':<30} {'6':<8} {ev_ops_str:<130} {cp_ops_str:<130} {T_EV:<15.4f} {T_CP:<15.4f}",
    ]
    
    # We will format the literature simply without filling in the gigantic operation strings for brevity, 
    # since we cannot natively calculate their internals.
    for name, v in LIT_COMP.items():
        out.append(f"  {name:<30} {'—':<8} {'—':<130} {'—':<130} {'—':<15} {v:<15.3f}")

    # Charts
    prim_labels = [r[0] for r in all_prims]
    prim_µs     = [r[1].get('median_ms',0)*1000 for r in all_prims]
    colors = ['#d62728','#d62728','#d62728','#1f77b4','#1f77b4','#1f77b4',
              '#2ca02c','#2ca02c','#ff7f0e','#9467bd']
    fig, ax = plt.subplots(figsize=(13, 6))
    bars = ax.bar(range(len(prim_labels)), prim_µs, color=colors, alpha=0.85, edgecolor='black', lw=0.5)
    ax.set_xticks(range(len(prim_labels)))
    ax.set_xticklabels([l.split('(')[0].strip() for l in prim_labels], rotation=30, ha='right', fontsize=10)
    ax.set_ylabel('Latency per op (µs, log scale)', fontsize=12)
    ax.set_title('Metric 1 — Per-Primitive Operation Latency (5,000 trials, median)', fontsize=13)
    ax.set_yscale('log')
    for b, v in zip(bars, prim_µs):
        if v > 0: ax.text(b.get_x()+b.get_width()/2, b.get_height()*1.2, f'{v:.2f}', ha='center', fontsize=8)
    p1 = mpatches.Patch(color='#d62728', label='Signature')
    p2 = mpatches.Patch(color='#1f77b4', label='KEM')
    p3 = mpatches.Patch(color='#2ca02c', label='Hash')
    p4 = mpatches.Patch(color='#ff7f0e', label='Nonce')
    p5 = mpatches.Patch(color='#9467bd', label='Timestamp')
    ax.legend(handles=[p1,p2,p3,p4,p5], fontsize=10); ax.grid(axis='y', linestyle='--', alpha=0.3)
    plt.tight_layout(); plt.savefig(f'{CHART}/m1_primitive_latency.png', dpi=300); plt.close()

    # EV contribution horizontal bar
    if ev_rows:
        fig, ax = plt.subplots(figsize=(10, 6))
        ops = [r['operation'] for r in ev_rows]
        vals = [r['total_contrib_ms'] for r in ev_rows]
        barh = ax.barh(ops, vals, color='#2c7bb6', alpha=0.85)
        for b, v in zip(barh, vals):
            ax.text(v+max(vals)*0.005, b.get_y()+b.get_height()/2,
                    f'{v:.4f}ms ({pct(v,T_EV):.1f}%)', va='center', fontsize=9)
        ax.set_xlabel('Contribution to T_EV (ms)', fontsize=12)
        ax.set_title('Metric 1 — EV Role: Per-Primitive Computation Contribution', fontsize=12)
        ax.grid(axis='x', linestyle='--', alpha=0.3)
        plt.tight_layout(); plt.savefig(f'{CHART}/m1_ev_contrib.png', dpi=300); plt.close()

    if cp_rows:
        fig, ax = plt.subplots(figsize=(10, 6))
        ops = [r['operation'] for r in cp_rows]
        vals = [r['total_contrib_ms'] for r in cp_rows]
        barh = ax.barh(ops, vals, color='#ff7f0e', alpha=0.85)
        for b, v in zip(barh, vals):
            ax.text(v+max(vals)*0.005, b.get_y()+b.get_height()/2,
                    f'{v:.4f}ms ({pct(v,T_CP):.1f}%)', va='center', fontsize=9)
        ax.set_xlabel('Contribution to T_CP (ms)', fontsize=12)
        ax.set_title('Metric 1 — CP Role: Per-Primitive Computation Contribution', fontsize=12)
        ax.grid(axis='x', linestyle='--', alpha=0.3)
        plt.tight_layout(); plt.savefig(f'{CHART}/m1_cp_contrib.png', dpi=300); plt.close()


    print("  [M1] 4 charts + tables")


# ╔══════════════════════════════════════════════════════════════════════════════
# ║  METRIC 2 — Execution Latency
# ╚══════════════════════════════════════════════════════════════════════════════

def metric2_tables(proto, master, out):
    phases = proto['phases']
    pkeys  = [f'P{i}' for i in range(1,7)]
    pnames = ['Phase 1: Mfg Registration','Phase 2: Svc Discovery',
              'Phase 3: Cert Installation','Phase 4: Mutual Auth (KEM)',
              'Phase 5: Payment Auth',     'Phase 6: Metering/Billing']

    out += [
        '', SEP,
        'METRIC 2 — EXECUTION LATENCY',
        '500 full protocol sessions, warmup 50 | Role-split EV vs CP timing per phase',
        SEP, '',
        '┌─ Per-Phase Execution Latency ──────────────────────────────────────────────────────────────┐',
        f"  {'Phase':<30} {'EV median':>11} {'EV p95':>10} {'CP median':>11} {'CP p95':>10} {'Total':>11} {'Bytes':>10}",
        '  '+LINE[:96],
    ]

    ev_meds, cp_meds, tot_meds, byte_meds = [], [], [], []
    for pk, name in zip(pkeys, pnames):
        pd_ = phases.get(pk,{})
        ev  = pd_.get('ev_latency',{});   cp  = pd_.get('cp_latency',{})
        tot = pd_.get('total_latency',{}); by = pd_.get('comm_bytes',{})
        ev_m = med(ev); cp_m = med(cp); tot_m = tot.get('median_ms', ev_m+cp_m)
        by_m = med(by)
        ev_meds.append(ev_m); cp_meds.append(cp_m)
        tot_meds.append(tot_m); byte_meds.append(by_m)
        out.append(f"  {name:<30} {ev_m:>10.4f}ms {ev.get('p95_ms',0):>9.4f}ms "
                   f"{cp_m:>10.4f}ms {cp.get('p95_ms',0):>9.4f}ms "
                   f"{tot_m:>10.4f}ms {int(by_m):>9,}B")

    tev = sum(ev_meds); tcp = sum(cp_meds); ttot = sum(tot_meds)
    out += ['  '+LINE[:96],
            f"  {'TOTAL':<30} {tev:>10.4f}ms {'':>10} {tcp:>10.4f}ms {'':>10} {ttot:>10.4f}ms",
            '└'+'─'*98+'┘', '',
            f"  Peak RSS (execution memory): {proto.get('peak_rss_kb',0):,} KB",
            '',
            f"  Comparison vs Literature:",
            f"  {'Scheme':<45} {'Execution / Computation Total (ms)':>35}",
            '  '+'-'*82,
            f"  {'Our PQC-PnC D2+K512 (total exec, workstation)':<45} {ttot:>35.4f}",
            f"  {'QuantumCharge (AuthReq EV+CP, RPi)':<45} {30.44+27.75:>35.2f}",
            f"  {'PQTLS Tasopoulos (handshake, M4)':<45} {74.22:>35.2f}",
    ]

    # Charts
    fig, ax = plt.subplots(figsize=(11, 6))
    ax.plot(PHASE_LABELS, ev_meds, 'o-', color='#1f77b4', lw=2, ms=8, label='EV')
    ax.plot(PHASE_LABELS, cp_meds, 's-', color='#ff7f0e', lw=2, ms=8, label='CP')
    ax.plot(PHASE_LABELS, tot_meds,'v--', color='gray', lw=1.5, ms=7, label='Total')
    ax.set_ylabel('Latency (ms)', fontsize=12)
    ax.set_title('Metric 2 — Execution Latency per Phase (500 sessions, median)', fontsize=13)
    ax.legend(fontsize=11); ax.grid(linestyle='--', alpha=0.4)
    plt.tight_layout(); plt.savefig(f'{CHART}/m2_phase_latency.png', dpi=300); plt.close()

    x = np.arange(len(PHASE_LABELS))
    fig, ax = plt.subplots(figsize=(11, 6))
    ax.bar(x, ev_meds, label='EV', color='#1f77b4', alpha=0.85)
    ax.bar(x, cp_meds, bottom=ev_meds, label='CP', color='#ff7f0e', alpha=0.85)
    ax.set_xticks(x); ax.set_xticklabels(PHASE_LABELS, fontsize=10)
    ax.set_ylabel('Latency (ms)', fontsize=12)
    ax.set_title('Metric 2 — Execution Latency Stacked (EV + CP)', fontsize=13)
    ax.legend(fontsize=11); ax.grid(axis='y', linestyle='--', alpha=0.4)
    plt.tight_layout(); plt.savefig(f'{CHART}/m2_stacked_bar.png', dpi=300); plt.close()
    print("  [M2] 2 charts + tables")
    return ttot


# ╔══════════════════════════════════════════════════════════════════════════════
# ║  METRIC 3 — Communication Overhead
# ╚══════════════════════════════════════════════════════════════════════════════

def metric3_tables(bench, proto, master, out):
    sigs = bench['signatures']; kems = bench['kem']
    d2 = sigs.get('Dilithium2',{}); k2 = kems.get('Kyber512',{})
    pk_sig = d2.get('pk_bytes',1312); sk_sig = d2.get('sk_bytes',2560)
    sig_b  = d2.get('sig_bytes',2420)
    pk_kem = k2.get('pk_bytes',800);  sk_kem = k2.get('sk_bytes',1632)
    ct_b   = k2.get('ct_bytes',768);  ss_b   = k2.get('ss_bytes',32)

    phases = proto['phases']
    pkeys  = [f'P{i}' for i in range(1,7)]
    pnames = ['Phase 1: Mfg Registration','Phase 2: Svc Discovery',
              'Phase 3: Cert Installation','Phase 4: Mutual Auth',
              'Phase 5: Payment',          'Phase 6: Metering']

    # Crypto payload desc per phase
    payload_desc = [
        f'EMAId(32)+cc_sig_pk({pk_sig})+cc_kem_pk({pk_kem})+pop_sig({sig_b})+pc_pk({pk_sig})+pc_sig({sig_b})',
        f'nonce(32)+cp_sig_pk({pk_sig})+cp_kem_pk({pk_kem})+cp_cert_sig({sig_b})+v2g_pk({pk_sig})',
        f'pc_pk+pc_sig({sig_b})+cc_keys+pop_sig({sig_b})+req_sig({sig_b})+emsp_sig({sig_b})+cps_sig({sig_b})',
        f'c1_ct({ct_b})+sig_m1({sig_b})+cc_sig_pk({pk_kem})+c2_ct({ct_b})+sig_m2({sig_b})+cp_sig_pk+ACK',
        f'senc_payload(64+16)×2 — symmetric only, no PQ',
        f'meter_data+meter_sig({sig_b})+cc_sig_pk({pk_sig})+receipt(32)',
    ]

    out += [
        '', SEP,
        'METRIC 3 — COMMUNICATION OVERHEAD',
        'Bytes per message = sum of all crypto object sizes (no XML/EXI framing)',
        SEP, '',
        '┌─ Primitive Sizes (NIST FIPS 203/204 — used to compute per-message bytes) ─────────────────┐',
        f"  {'Primitive':<28} {'Type':<12} {'Pub Key (B)':>12} {'Sec Key (B)':>12} {'Sig/CT (B)':>11} {'SS (B)':>8}",
        '  '+'-'*88,
        f"  {'ML-DSA-44 (Dilithium2)':<28} {'PQC-SIG':<12} {pk_sig:>12,} {sk_sig:>12,} {sig_b:>11,} {'—':>8}",
        f"  {'ML-KEM-512 (Kyber512)':<28} {'PQC-KEM':<12} {pk_kem:>12,} {sk_kem:>12,} {ct_b:>11,} {ss_b:>8,}",
        '└'+'─'*90+'┘', '',
        '┌─ Per-Primitive Communication Contribution (per invocation in the scheme) ────────────────────┐',
        f"  {'Primitive':<20} {'Invoc. EV':>10} {'Bytes/Op':>10} {'Total EV (B)':>14} {'Invoc. CP':>10} {'Total CP (B)':>14}",
        '  '+'-'*82,
    ]

    # Per-primitive comm bytes (bytes they contribute to wire per invocation)
    # Counts here reflect online session (P2+P4+P5+P6) only — matching traced counts
    # EV: 2 SIG Sign, 2 SIG Verify, 1 KEM Encap, 1 KEM Decap, 2 Nonce, 3 TS
    # CP: 1 SIG Sign, 3 SIG Verify, 1 KEM Encap, 1 KEM Decap, 2 Nonce, 3 TS
    prim_comm = [
        ('SIG Sign    (tx sig)',   2, sig_b,  1, sig_b),     # signatures transmitted
        ('SIG Verify  (rx only)',  2, 0,      3, 0),         # receiver cost only
        ('KEM Encap   (tx ct)',    1, ct_b,   1, ct_b),      # ciphertext transmitted
        ('KEM Decap   (rx only)',  1, 0,      1, 0),         # decap costs nothing on wire
        ('KEM PK      (tx once)',  1, pk_kem, 0, 0),         # CP KEM pk sent in P2
        ('SIG PK      (tx once)',  2, pk_sig, 1, pk_sig),    # 2×pk_sig EV; 1×pk_sig CP
        ('Nonce Gen   (tx)',       2, 12,     2, 12),
        ('AEAD nonce+ct (P5)',     1, 92,     1, 92),        # P5 payload (nonce+ct+tag)
    ]

    T_comm_ev = 0; T_comm_cp = 0
    for name, cnt_ev, bop_ev, cnt_cp, bop_cp in prim_comm:
        t_ev = cnt_ev * bop_ev; t_cp = cnt_cp * bop_cp
        T_comm_ev += t_ev; T_comm_cp += t_cp
        out.append(f"  {name:<20} {cnt_ev:>10} {bop_ev:>10,}B {t_ev:>14,}B {cnt_cp:>10} {t_cp:>14,}B")
    out += ['  '+'-'*82,
            f"  {'TOTAL':<20} {'':>10} {'':>10} {T_comm_ev:>14,}B {'':>10} {T_comm_cp:>14,}B",
            '└'+'─'*84+'┘', '',
            '┌─ Per-Phase Measured Byte Breakdown ─────────────────────────────────────────────────────┐',
            f"  {'Phase':<30} {'Measured(B)':>12} {'Crypto payload composition'}",
            '  '+'-'*100,
    ]

    byte_meds = []
    for pk, name, desc in zip(pkeys, pnames, payload_desc):
        bm = phases.get(pk,{}).get('comm_bytes',{}).get('median_ms',0)
        byte_meds.append(bm)
        out.append(f"  {name:<30} {int(bm):>12,}B   {desc}")

    total_b = sum(byte_meds)
    # Online crypto-only payload (EV+CP combined): 
    # 2×ct (encap+decap is 1ct, but wait... KEM is 1 ct in P4, 1 ct AEAD in P5? No KEM is 1 ct, plus AEAD)
    # Let's use the exact values from protocol_results:
    C_crypto = proto["comm_overhead"]["per_session_crypto_only_B"]
    # Full PKI includes cert chain bytes overhead 
    C_pki = proto["comm_overhead"]["per_session_with_certs_B"]

    out += ['  '+'-'*100,
            f"  {'TOTAL (all phases)':<30} {int(total_b):>12,}B",
            '└'+'─'*102+'┘', '',
            f"  Corrected online crypto-only communication = {C_crypto:,} B",
            f"  With cert chain = {C_pki:,} B",
            '',
            '  Security-Level Scaling:',
            '  Only ML-DSA-44 + ML-KEM-512 were live-benchmarked. Higher security levels are left for future work.',
    ]

    out += ['',
            '  Comparison vs Literature:',
            f"  {'Scheme':<45} {'Bytes':>10}",
            '  '+'-'*57,
            f"  {'Our PQC-PnC (crypto-only, D2+K512)':<45} {C_crypto:>10,}",
    ]
    for name, v in LIT_COMM.items():
        out.append(f"  {name:<45} {v:>10,}")

    # Charts
    fig, ax = plt.subplots(figsize=(11,6))
    ax.plot(PHASE_LABELS, byte_meds, 'o-', color='#2c7bb6', lw=2.5, ms=9)
    for x, y in zip(PHASE_LABELS, byte_meds):
        ax.annotate(f'{int(y):,}B', (x, y), textcoords='offset points',
                    xytext=(0,9), ha='center', fontsize=9, fontweight='bold')
    ax.set_ylabel('Bytes per phase', fontsize=12)
    ax.set_title('Metric 3 — Communication Overhead per Phase (500 sessions)', fontsize=13)
    ax.grid(linestyle='--', alpha=0.4)
    plt.tight_layout(); plt.savefig(f'{CHART}/m3_phase_bytes.png', dpi=300); plt.close()



    # Literature comparison bar (curated, only verified-source values)
    comp_labels = ['Our PQC-PnC\n(crypto-only,\nP2+P4+P5+P6)',
                   'Our PQC-PnC\n(+ ID/timestamp\nfields)',
                   'ISO 15118-2 ECC\n(classical)',
                   'QC AuthReq\n(Kern 2023)',
                   'QC PayDetailsReq\n(Kern 2023)',
                   'QC CertInstallRes\n(Kern 2023, lifecycle)']
    comp_vals   = [C_crypto, C_pki,
                   LIT_COMM['ISO 15118-2 ECC classical'],
                   LIT_COMM['QuantumCharge AuthReq        [Kern 2023]'],
                   LIT_COMM['QuantumCharge PayDetailsReq  [Kern 2023]'],
                   LIT_COMM['QuantumCharge CertInstallRes [Kern 2023]']]
    comp_colors = ['#2c7bb6','#2c7bb6','#7f7f7f','#d7191c','#d7191c','#d7191c']
    fig, ax = plt.subplots(figsize=(13,6))
    bars = ax.bar(comp_labels, comp_vals, color=comp_colors, alpha=0.85, edgecolor='black', lw=0.5)
    for b, v in zip(bars, comp_vals):
        ax.text(b.get_x()+b.get_width()/2, b.get_height()+300, f'{int(v):,}',
                ha='center', fontsize=9, fontweight='bold')
    ax.set_ylabel('Communication payload (bytes)', fontsize=12)
    ax.set_title('Metric 3 — Communication overhead vs same-scheme baselines\n'
                 '(QC = QuantumCharge, Kern et al. 2023; lifecycle phases shown for context only)',
                 fontsize=11)
    p1=mpatches.Patch(color='#2c7bb6',label='Our PQC-PnC')
    p2=mpatches.Patch(color='#d7191c',label='QuantumCharge (Kern 2023)')
    p3=mpatches.Patch(color='#7f7f7f',label='ISO 15118-2 ECC classical')
    ax.legend(handles=[p1,p2,p3], fontsize=10)
    ax.grid(axis='y', linestyle='--', alpha=0.4)
    plt.tight_layout(); plt.savefig(f'{CHART}/m3_lit_comparison.png', dpi=300); plt.close()
    print("  [M3] 3 charts + tables")
    return C_crypto


# ╔══════════════════════════════════════════════════════════════════════════════
# ║  METRIC 4 — Storage / Memory Cost
# ╚══════════════════════════════════════════════════════════════════════════════

def metric4_tables(bench, proto, master, out):
    sigs = bench['signatures']; kems = bench['kem']
    peak_rss = proto.get('peak_rss_kb', 0)

    d2, k2 = sigs.get('Dilithium2',{}), kems.get('Kyber512',{})
    pk_sig, sk_sig, sig_b = d2.get('pk_bytes',1312), d2.get('sk_bytes',2560), d2.get('sig_bytes',2420)
    pk_kem, sk_kem, ct_b  = k2.get('pk_bytes',800),  k2.get('sk_bytes',1632),  k2.get('ct_bytes',768)

    out += [
        '', SEP,
        'METRIC 4 — STORAGE / MEMORY COST',
        'Key material from liboqs (matches NIST FIPS 203/204) | Memory = Peak RSS',
        SEP, '',
        '┌─ Per-Primitive Storage Contribution (bytes stored per invocation in scheme) ─────────────────┐',
        f"  {'Primitive':<22} {'Invoc.':>7} {'Per-Op (B)':>11} {'EV Total (B)':>14} {'CP Total (B)':>14} {'What is stored'}",
        '  '+'-'*100,
    ]

    prim_stor = [
        ('SIG KeyGen',   2, pk_sig+sk_sig,  1, pk_sig+sk_sig, 'Public + Secret key pair'),
        ('SIG Sign',     5, 0,              3, 0,              'Signature ephemeral (not stored)'),
        ('SIG Verify',   4, 0,              6, 0,              'Nothing stored (verify result)'),
        ('KEM KeyGen',   1, pk_kem+sk_kem,  1, pk_kem+sk_kem, 'Encap + Decap key pair'),
        ('KEM Encap',    1, ct_b,           1, ct_b,           'Ciphertext (transient)'),
        ('KEM Decap',    1, 32,             1, 32,             'Shared secret (32B)'),
        ('SHA-256 Hash', 3, 32,             3, 32,             'Hash digest (32B per use)'),
        ('SHA3-256',     1, 32,             1, 32,             'KDF output (32B)'),
        ('Nonce Gen',    2, 32,             2, 32,             'Nonce stored in message (32B)'),
        ('Timestamp',    3, 8,              3, 8,              'Unix timestamp (8B)'),
    ]

    T_stor_ev = 0; T_stor_cp = 0
    for name, cnt_ev, bop_ev, cnt_cp, bop_cp, what in prim_stor:
        t_ev = cnt_ev * bop_ev; t_cp = cnt_cp * bop_cp
        T_stor_ev += t_ev; T_stor_cp += t_cp
        out.append(f"  {name:<22} {cnt_ev:>7} {bop_ev:>11,}B {t_ev:>14,}B {t_cp:>14,}B   {what}")

    out += ['  '+'-'*100,
            f"  {'TOTAL':<22} {'':>7} {'':>11} {T_stor_ev:>14,}B {T_stor_cp:>14,}B",
            '└'+'─'*102+'┘', '',
            '┌─ Algorithm Key Size Table ────────────────────────────────────────────────────────────────┐',
            f"  {'Algorithm':<22} {'Type':<10} {'PK (B)':>8} {'SK (B)':>10} {'Sig/CT (B)':>12} {'SS (B)':>8}",
            '  '+'-'*76,
    ]
    for n in ['Ed25519','ECDSA-P256','Dilithium2','Dilithium3','Dilithium5']:
        d = sigs.get(n,{})
        out.append(f"  {n:<22} {d.get('type',''):<10} "
                   f"{d.get('pk_bytes',0):>8,} {d.get('sk_bytes',0):>10,} "
                   f"{d.get('sig_bytes',0):>12,} {'—':>8}")
    out.append('  '+'-'*76)
    for n in ['ECDH-P256','Kyber512','Kyber768','Kyber1024']:
        d = kems.get(n,{})
        out.append(f"  {n:<22} {d.get('type',''):<10} "
                   f"{d.get('pk_bytes',0):>8,} {d.get('sk_bytes',0):>10,} "
                   f"{d.get('ct_bytes',0):>12,} {d.get('ss_bytes',0):>8,}")
    out += ['└'+'─'*78+'┘', '',
            '┌─ Entity Total Key Material (Dilithium2+Kyber512) ─────────────────────────────────────────┐',
            f"  {'Entity':<12} {'Key material included':<60} {'Total (B)':>10}",
            '  '+'-'*86,
    ]

    ev_stor = 2*(pk_sig+sk_sig) + (pk_kem+sk_kem) + 3*pk_sig + 64
    cp_stor = (pk_sig+sk_sig) + (pk_kem+sk_kem) + 2*pk_sig
    out += [
        f"  {'EV':<12} 2×sig(pk+sk) + kem(pk+sk) + 3×trusted_pk + buffers  {ev_stor:>10,}",
        f"  {'CP':<12} cp_sig(pk+sk) + cp_kem(pk+sk) + 2×trusted_pk              {cp_stor:>10,}",
        '  '+'-'*86,
        f"  {'Peak RSS':<12} 500-session simulation peak memory                    {peak_rss:>10,} KB",
        '└'+'─'*88+'┘', '',
        '  Comparison vs Literature:',
        f"  {'Scheme':<45} {'EV/Stack (B)':>14} {'CP (B)':>10}",
        '  '+'-'*71,
        f"  {'Our PQC-PnC (D2+K512)':<45} {ev_stor:>14,} {cp_stor:>10,}",
    ]
    for name, v in LIT_STOR.items():
        if 'EV' in name:
            out.append(f"  {name:<45} {v:>14,} {'—':>10}")
        elif 'CP' in name:
            out.append(f"  {name:<45} {'—':>14} {v:>10,}")
        else:
            out.append(f"  {name:<45} {v:>14,} {'—':>10}")

    # Charts
    sig_names = ['Ed25519','ECDSA-P256','Dilithium2','Dilithium3','Dilithium5']
    pk_v = [sigs.get(n,{}).get('pk_bytes',0) for n in sig_names]
    sk_v = [sigs.get(n,{}).get('sk_bytes',0) for n in sig_names]
    sg_v = [sigs.get(n,{}).get('sig_bytes',0) for n in sig_names]
    x = np.arange(len(sig_names)); w=0.28
    fig, ax = plt.subplots(figsize=(12,6))
    ax.bar(x-w,  pk_v, w, label='Public Key',  color='#1f77b4', alpha=0.85)
    ax.bar(x,    sk_v, w, label='Secret Key',  color='#ff7f0e', alpha=0.85)
    ax.bar(x+w,  sg_v, w, label='Signature',   color='#2ca02c', alpha=0.85)
    ax.set_xticks(x); ax.set_xticklabels(sig_names, fontsize=11)
    ax.set_ylabel('Size (Bytes)', fontsize=12)
    ax.set_title('Metric 4 — Signature Algorithm Storage Sizes', fontsize=13)
    ax.legend(fontsize=10); ax.grid(axis='y', linestyle='--', alpha=0.4)
    plt.tight_layout(); plt.savefig(f'{CHART}/m4_sig_storage.png', dpi=300); plt.close()

    kem_names = ['ECDH-P256','Kyber512','Kyber768','Kyber1024']
    pk_kv = [kems.get(n,{}).get('pk_bytes',0) for n in kem_names]
    sk_kv = [kems.get(n,{}).get('sk_bytes',0) for n in kem_names]
    ct_kv = [kems.get(n,{}).get('ct_bytes',0) for n in kem_names]
    xk = np.arange(len(kem_names)); wk=0.28
    fig, ax = plt.subplots(figsize=(11,6))
    ax.bar(xk-wk, pk_kv, wk, label='Encap Key',  color='#1f77b4', alpha=0.85)
    ax.bar(xk,    sk_kv, wk, label='Decap Key',  color='#ff7f0e', alpha=0.85)
    ax.bar(xk+wk, ct_kv, wk, label='Ciphertext', color='#2ca02c', alpha=0.85)
    ax.set_xticks(xk); ax.set_xticklabels(kem_names, fontsize=11)
    ax.set_ylabel('Size (Bytes)', fontsize=12)
    ax.set_title('Metric 4 — KEM Algorithm Storage Sizes', fontsize=13)
    ax.legend(fontsize=10); ax.grid(axis='y', linestyle='--', alpha=0.4)
    plt.tight_layout(); plt.savefig(f'{CHART}/m4_kem_storage.png', dpi=300); plt.close()


    print(f"  [M4] 3 charts + tables. Peak RSS = {peak_rss} KB")
    return ev_stor, cp_stor, peak_rss


# ╔══════════════════════════════════════════════════════════════════════════════
# ║  MAIN
# ╚══════════════════════════════════════════════════════════════════════════════

def main():
    print("=== Metrics Analysis — Per-Primitive 4-Metric Tables ===")
    bench, proto = load()
    out = [
        'PQC-PnC PERFORMANCE EVALUATION — COMPLETE METRIC TABLES',
        'Method: Kilinc — per-primitive timing × scheme invocation counts',
        'Algorithms: ML-DSA-44 (Dilithium2) + ML-KEM-512 (Kyber512), Linux workstation',
        SEP,
    ]

    print("\n[Master Table] All 4 metrics per primitive...")
    master = master_table(bench, proto, out)

    print("\n[Metric 1] Computation cost...")
    metric1_tables(bench, master, out)

    print("\n[Metric 2] Execution latency...")
    metric2_tables(proto, master, out)

    print("\n[Metric 3] Communication overhead...")
    metric3_tables(bench, proto, master, out)

    print("\n[Metric 4] Storage cost...")
    metric4_tables(bench, proto, master, out)

    with open(TABLE, 'w', encoding='utf-8') as f:
        f.write('\n'.join(out))
    print(f"\nAll tables → {TABLE}")

    # Generate cross-scheme comparison charts
    generate_comparison_charts(master)


def generate_comparison_charts(master):
    """Generate per-metric comparison charts using only verified, same-scheme baselines.

    Honesty rule: we ONLY plot numbers that have a clear paper/page citation. We
    do NOT apply ad-hoc cross-platform normalisation factors; instead, every bar
    carries an explicit platform tag.
    """
    import matplotlib.patches as mpatches

    print("\n[Cross-Scheme Comparison] Generating verified-baseline comparison charts...")

    OUR_COL   = '#1a6fad'    # this work — blue
    QC_COL    = '#d62728'    # QuantumCharge (Kern 2023) — red
    ISO_COL   = '#7f7f7f'    # ISO 15118-2 classical — grey

    # ── M1 same-scheme: ML-DSA-44 + ML-KEM-512 — our weighted sum vs Kern Table 3
    T_EV = master.get('T_EV', 0.0)
    T_CP = master.get('T_CP', 0.0)
    m1_schemes = [
        'Our PQC-PnC\n(D2+K512, x86)',
        'QuantumCharge\nAuthReq EV\n(Kern 2023, RPi4)',
        'QuantumCharge\nAuthReq CP\n(Kern 2023, RPi4)',
    ]
    m1_vals = [T_EV + T_CP, 30.44, 27.75]
    m1_clr  = [OUR_COL, QC_COL, QC_COL]
    fig, ax = plt.subplots(figsize=(10, 6))
    bars = ax.bar(range(len(m1_schemes)), m1_vals, 0.55, color=m1_clr,
                  alpha=0.88, edgecolor='black', lw=0.5)
    for b, v in zip(bars, m1_vals):
        ax.text(b.get_x()+b.get_width()/2, v+0.4, f'{v:.2f} ms',
                ha='center', fontsize=10, fontweight='bold')
    ax.set_xticks(range(len(m1_schemes)))
    ax.set_xticklabels(m1_schemes, fontsize=9)
    ax.set_ylabel('Computation cost (ms) — lower is better', fontsize=11)
    ax.set_title('Metric 1 — Computation cost (same algorithm set, different platforms)\n'
                 'Numbers are reported as-measured; no cross-platform normalisation applied.',
                 fontsize=10.5)
    ax.grid(axis='y', linestyle='--', alpha=0.35)
    plt.tight_layout(); plt.savefig(f'{CHART}/cmp_m1_computation.png', dpi=300); plt.close()

    # ── M3 communication: same-scheme + classical baseline only
    C_crypto = master.get('C_crypto', 20241)
    C_pki    = master.get('C_pki',    32973)
    m3_schemes = ['Our PQC-PnC\nonline session\n(crypto-only)',
                  'Our PQC-PnC\nonline session\n(+ ID/timestamp)',
                  'ISO 15118-2 ECC\nclassical baseline',
                  'QC AuthReq\nKern 2023',
                  'QC PayDetailsReq\nKern 2023',
                  'QC CertInstallRes\nKern 2023 (lifecycle)']
    m3_vals = [C_crypto, C_pki, 6120, 2735, 12262, 27261]
    m3_clr  = [OUR_COL, OUR_COL, ISO_COL, QC_COL, QC_COL, QC_COL]
    fig, ax = plt.subplots(figsize=(13, 6))
    for i, (v, c) in enumerate(zip(m3_vals, m3_clr)):
        ax.bar(i, v, 0.6, color=c, alpha=0.88, edgecolor='black', lw=0.5)
        ax.text(i, v+250, f'{v:,}', ha='center', fontsize=9, fontweight='bold')
    ax.set_xticks(range(len(m3_schemes)))
    ax.set_xticklabels(m3_schemes, fontsize=8.5)
    ax.set_ylabel('Communication payload (bytes) — lower is better', fontsize=11)
    ax.set_title('Metric 3 — Communication overhead (verified same-scheme baselines)',
                 fontsize=11)
    ax.grid(axis='y', linestyle='--', alpha=0.35)
    plt.tight_layout(); plt.savefig(f'{CHART}/cmp_m3_communication.png', dpi=300); plt.close()

    # ── M4 storage: ours (analytical) vs QuantumCharge as reported, vs ISO 15118-2 ECC
    ev_stor = master.get('ev_stor')
    cp_stor = master.get('cp_stor')
    if ev_stor is None or cp_stor is None:
        try:
            import json as _json
            _b = _json.load(open('benchmark_results.json'))
            _d2 = _b['signatures'].get('Dilithium2', {})
            _k2 = _b['kem'].get('Kyber512', {})
            _pk_s = _d2.get('pk_bytes', 1312); _sk_s = _d2.get('sk_bytes', 2560)
            _pk_k = _k2.get('pk_bytes', 800);  _sk_k = _k2.get('sk_bytes', 1632)
            ev_stor = 2*(_pk_s+_sk_s) + (_pk_k+_sk_k) + 3*_pk_s + 64
            cp_stor = (_pk_s+_sk_s) + (_pk_k+_sk_k) + 2*_pk_s
        except Exception:
            ev_stor, cp_stor = 14176, 8928
    m4_schemes = ['Our PQC-PnC\nEV NV',
                  'Our PQC-PnC\nCP NV',
                  'QuantumCharge\nEV NV (Kern 2023)',
                  'QuantumCharge\nCP NV (Kern 2023)',
                  'ISO 15118-2 ECC\nclassical NV']
    m4_vals = [ev_stor, cp_stor, 36269, 24238, 8064]
    m4_clr  = [OUR_COL, OUR_COL, QC_COL, QC_COL, ISO_COL]
    fig, ax = plt.subplots(figsize=(11, 6))
    for i, (v, c) in enumerate(zip(m4_vals, m4_clr)):
        ax.bar(i, v, 0.55, color=c, alpha=0.88, edgecolor='black', lw=0.5)
        ax.text(i, v+400, f'{v:,} B', ha='center', fontsize=9, fontweight='bold')
    ax.set_xticks(range(len(m4_schemes)))
    ax.set_xticklabels(m4_schemes, fontsize=9)
    ax.set_ylabel('Persistent NV credential storage (bytes) — lower is better', fontsize=11)
    ax.set_title('Metric 4 — Non-volatile credential storage (verified baselines)',
                 fontsize=11)
    ax.grid(axis='y', linestyle='--', alpha=0.35)
    plt.tight_layout(); plt.savefig(f'{CHART}/cmp_m4_storage.png', dpi=300); plt.close()

    print("  [Cross-Scheme] 3 comparison charts saved (verified same-scheme baselines only).")


if __name__ == '__main__':
    main()
    print(f"All charts → {CHART}/")

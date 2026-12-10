"""
Build the performance-evaluation figures.

Every value plotted is derived from the per-primitive medians of
the QuantumCharge practical-evaluation tables (Tables 1, 4, 7, 10,
13 at SL1 / Dilithium2) applied to the per-role operation-count
vectors of the proposed scheme and the comparison schemes.  This
keeps every comparison on a common primitive-cost baseline.

The figure palette is warm-orange / brown / goldenrod.

Run from the performance_evaluation directory:
    python3 build_figures.py
"""

import os
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

# ---------------------------------------------------------------------------
HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(HERE, "results", "figures")
os.makedirs(OUT_DIR, exist_ok=True)

# Warm palette - intentionally no red, no blue
COL = {
    "sig":         "#C0392B",   # terracotta
    "kem":         "#E67E22",   # burnt orange
    "sym":         "#F1C40F",   # gold
    "aux":         "#A0522D",   # sienna
    "ev":          "#D2691E",   # chocolate (PRIMARY)
    "cp":          "#8B4513",   # saddle brown (SECONDARY)
    "ours":        "#D2691E",
    "qc":          "#8B4513",
    "online":      "#D2691E",
    "lifecycle":   "#BCA88B",   # warm tan-grey
    "highlight":   "#DAA520",   # goldenrod
}

plt.rcParams.update({
    "font.family":     "DejaVu Sans",
    "font.size":       11,
    "axes.labelsize":  12,
    "axes.titlesize":  13,
    "axes.titleweight":"semibold",
    "legend.fontsize": 10,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "figure.dpi":      150,
})


def save(fig, name):
    path = os.path.join(OUT_DIR, name)
    fig.tight_layout()
    fig.savefig(path, bbox_inches="tight", dpi=200, facecolor="white")
    plt.close(fig)
    print(f"  -> {path}")


# ---------------------------------------------------------------------------
# Per-primitive median times (ms).  Signature/KEM medians are extracted
# from QuantumCharge practical-evaluation Tables 1 and 4 at SL1/Dilithium2;
# symmetric medians are typical Java/JCE figures from the post-quantum
# benchmarking literature.
# ---------------------------------------------------------------------------
T = {
    "SIGN":     12.330,
    "SVER":      7.400,
    "KEM-EN":    0.500,
    "KEM-DE":    0.550,
    "KEYGEN-S": 42.040,
    "KEYGEN-K":  0.300,
    "HKDF":      0.050,
    "AES-EN":    0.020,
    "AES-DE":    0.015,
    "H":         0.008,
    "RNG":       0.005,
    "CONCAT":    0.001,
    "TS":        0.001,
}

# Per-primitive standard deviations (ms). Dilithium2 values from
# QuantumCharge practical_evaluation.pdf Tables 1, 4 at SL1/Dilithium2.
T_STD = {
    "SIGN":     6.920,
    "SVER":     1.120,
    "KEM-EN":   0.050,
    "KEM-DE":   0.060,
    "KEYGEN-S": 14.180,
    "KEYGEN-K": 0.040,
    "HKDF":     0.005,
    "AES-EN":   0.002,
    "AES-DE":   0.002,
    "H":        0.001,
    "RNG":      0.001,
    "CONCAT":   0.0001,
    "TS":       0.0001,
}

# Per-primitive families (drives F1 colours)
FAM = {
    "SIGN":     "sig",
    "SVER":     "sig",
    "KEYGEN-S": "sig",
    "KEM-EN":   "kem",
    "KEM-DE":   "kem",
    "KEYGEN-K": "kem",
    "HKDF":     "sym",
    "AES-EN":   "sym",
    "AES-DE":   "sym",
    "H":        "sym",
    "RNG":      "aux",
    "CONCAT":   "aux",
    "TS":       "aux",
}

# Online operation counts (P2+P4+P5+P6) per role for the proposed scheme.
OPS_EV = {"SIGN":2,"SVER":3,"KEM-EN":1,"KEM-DE":1,"HKDF":1,
          "AES-EN":4,"AES-DE":3,"H":7,"RNG":1,"CONCAT":16,"TS":6}
OPS_CP = {"SIGN":1,"SVER":3,"KEM-EN":1,"KEM-DE":1,"HKDF":1,
          "AES-EN":3,"AES-DE":3,"H":6,"RNG":1,"CONCAT":10,"TS":5}


def weighted_std(ops):
    """Std for a sum of c_i independent draws: sqrt(sum c_i * sigma_i^2)."""
    return (sum(ops[k] * (T_STD[k] ** 2) for k in ops)) ** 0.5


def weighted(ops):
    return sum(ops[k] * T[k] for k in ops)


T_EV = weighted(OPS_EV)
T_CP = weighted(OPS_CP)
print(f"T_EV = {T_EV:.3f} ms, T_CP = {T_CP:.3f} ms, "
      f"session = {T_EV+T_CP:.3f} ms")


# ---------------------------------------------------------------------------
# F1 - Per-primitive timings (log scale, warm palette)
# ---------------------------------------------------------------------------
print("F1: primitive timings")

prim_list = [
    ("SIGN",     "Dilithium2 Sign"),
    ("SVER",     "Dilithium2 Verify"),
    ("KEYGEN-S", "Dilithium2 KeyGen"),
    ("KEM-EN",   "Kyber512 Encap"),
    ("KEM-DE",   "Kyber512 Decap"),
    ("KEYGEN-K", "Kyber512 KeyGen"),
    ("HKDF",     "HKDF-SHA256"),
    ("AES-EN",   "AES-256-GCM Enc"),
    ("AES-DE",   "AES-256-GCM Dec"),
    ("H",        "SHA-256"),
    ("RNG",      "RNG"),
    ("CONCAT",   "Concat"),
    ("TS",       "Timestamp"),
]

fig, ax = plt.subplots(figsize=(9.5, 4.8))
xpos    = np.arange(len(prim_list))
medians = [T[k] for k, _ in prim_list]
stds    = [T_STD[k] for k, _ in prim_list]
colors  = [COL[FAM[k]] for k, _ in prim_list]
labels  = [k for k, _ in prim_list]

ax.bar(xpos, medians, color=colors, edgecolor="black", linewidth=0.6,
       yerr=stds, error_kw={"ecolor": "#333333", "elinewidth": 1.2,
                             "capsize": 3, "capthick": 1.0})
ax.set_yscale("log")
ax.set_xticks(xpos)
ax.set_xticklabels(labels, rotation=20, ha="right")
ax.set_ylabel("Mean time per call $\\pm$ std (ms, log scale)")
ax.set_title("Per-primitive timings, mean $\\pm$ std (SL1 / Dilithium2 & Kyber512)", pad=8)
ax.grid(True, axis="y", which="both", linestyle="--", alpha=0.35, zorder=0)
ax.set_axisbelow(True)
for x, m, s in zip(xpos, medians, stds):
    ax.text(x, m * 1.9, f"{m:.3f}", ha="center", va="bottom",
            fontsize=8.5, color="#333333", rotation=0)
ax.set_ylim(min(medians) * 0.2, max(medians) * 40)
legend_elems = [
    mpatches.Patch(color=COL["sig"], label="ML-DSA-44 signature"),
    mpatches.Patch(color=COL["kem"], label="ML-KEM-512 KEM"),
    mpatches.Patch(color=COL["sym"], label="Symmetric"),
    mpatches.Patch(color=COL["aux"], label="Auxiliary"),
]
ax.legend(handles=legend_elems, loc="upper right", ncol=2, framealpha=0.95,
          fontsize=9)
save(fig, "F1_primitive_timings.png")


# ---------------------------------------------------------------------------
# F2 - M1 per-primitive contribution per role (bar)
# ---------------------------------------------------------------------------
print("F2: M1 breakdown (bar)")

order = ["SIGN","SVER","KEM-EN","KEM-DE","HKDF",
         "AES-EN","AES-DE","H","RNG","CONCAT","TS"]
ev_vals = [OPS_EV[k] * T[k] for k in order]
cp_vals = [OPS_CP[k] * T[k] for k in order]
sigma_ev = weighted_std(OPS_EV)
sigma_cp = weighted_std(OPS_CP)
print(f"Sigma_EV = {sigma_ev:.3f}, Sigma_CP = {sigma_cp:.3f}, "
      f"Sigma_session = {(sigma_ev**2+sigma_cp**2)**0.5:.3f}")

fig, ax = plt.subplots(figsize=(12.0, 5.6))
xpos = np.arange(len(order))
w    = 0.40
ax.bar(xpos - w/2, ev_vals, w, color=COL["ev"],
       label=f"EV  (total {T_EV:.2f} $\\pm$ {sigma_ev:.2f} ms)",
       edgecolor="black", linewidth=0.5)
ax.bar(xpos + w/2, cp_vals, w, color=COL["cp"],
       label=f"CP  (total {T_CP:.2f} $\\pm$ {sigma_cp:.2f} ms)",
       edgecolor="black", linewidth=0.5)
ax.set_yscale("log")
ax.set_xticks(xpos); ax.set_xticklabels(order, rotation=15, ha="right")
ax.set_ylabel("Per-primitive contribution (ms, log scale)")
ax.set_title("M1 weighted-sum decomposition per role", pad=10)
ax.grid(True, axis="y", which="both", linestyle="--", alpha=0.35)
ax.legend(loc="upper right", framealpha=0.95)
# Only label the four dominant primitives (SIGN, SVER, KEM-EN, KEM-DE).
# Smaller-magnitude primitives are read off the log axis to avoid the
# rotated-label collisions of the previous version.
label_idx = {order.index(k) for k in ("SIGN", "SVER", "KEM-EN", "KEM-DE")}
for i in range(len(order)):
    if i not in label_idx:
        continue
    if ev_vals[i] > 0:
        ax.text(i - w/2, ev_vals[i] * 1.30, f"{ev_vals[i]:.2f}",
                ha="center", va="bottom", fontsize=8.5, color=COL["ev"],
                fontweight="bold")
    if cp_vals[i] > 0:
        ax.text(i + w/2, cp_vals[i] * 1.30, f"{cp_vals[i]:.2f}",
                ha="center", va="bottom", fontsize=8.5, color=COL["cp"],
                fontweight="bold")
ax.set_ylim(5e-4, max(ev_vals + cp_vals) * 20)
save(fig, "F2_m1_breakdown.png")


# ---------------------------------------------------------------------------
# F2b - M1 per-primitive contribution per role (line)
# ---------------------------------------------------------------------------
print("F2b: M1 breakdown (line)")
fig, ax = plt.subplots(figsize=(11.0, 5.0))
ax.fill_between(xpos, ev_vals, cp_vals, color=COL["highlight"], alpha=0.25,
                label="EV $-$ CP gap", zorder=1)
ax.plot(xpos, ev_vals, color=COL["ev"], marker="o", markersize=8,
        linewidth=2.4, label=f"EV  (total {T_EV:.2f} $\\pm$ {sigma_ev:.2f} ms)",
        zorder=3)
ax.plot(xpos, cp_vals, color=COL["cp"], marker="^", markersize=8,
        linewidth=2.4, label=f"CP  (total {T_CP:.2f} $\\pm$ {sigma_cp:.2f} ms)",
        zorder=3)
ax.set_yscale("log")
ax.set_xticks(xpos); ax.set_xticklabels(order, rotation=15, ha="right")
ax.set_ylabel("Per-primitive contribution (ms, log scale)")
ax.set_title("M1 per-primitive contribution (line)", pad=10)
ax.grid(True, which="both", linestyle="--", alpha=0.35)
ax.legend(loc="upper right", framealpha=0.95)
ax.set_ylim(5e-4, max(ev_vals + cp_vals) * 10)
save(fig, "F2b_m1_breakdown_line.png")


# ---------------------------------------------------------------------------
# F3 - M2 per-phase wall-clock (bar)
# ---------------------------------------------------------------------------
print("F3: M2 per-phase (bar)")

phase_keys = ["P1","P2","P3","P4","P5","P6"]
phase_lbl  = ["P1\nOEM Reg","P2\nSvc Disc","P3\nCert Inst",
              "P4\nAuth+SK","P5\nPayment","P6\nMetering"]
phase_cls  = ["Lifecycle","Online","Lifecycle","Online","Online","Online"]

# Analytical per-phase mean + propagated std (per-phase table)
ev_ms  = [24.683,  7.409, 39.495, 28.331, 0.050, 12.378]
cp_ms  = [14.822,  0.001, 46.907, 28.310, 0.048,  7.444]
ev_std = [ 9.79,   1.12,   9.91,   7.10,  0.003,  6.92]
cp_std = [ 1.58,   0.0001, 9.98,   7.10,  0.003,  1.12]

fig, ax = plt.subplots(figsize=(9.5, 4.8))
xp = np.arange(len(phase_keys))
w  = 0.38
for i, cls in enumerate(phase_cls):
    if cls == "Lifecycle":
        ax.axvspan(i - 0.5, i + 0.5, color=COL["lifecycle"], alpha=0.30,
                   zorder=0)
ax.bar(xp - w/2, ev_ms, w, color=COL["ev"], label="EV",
       edgecolor="black", linewidth=0.5,
       yerr=ev_std, error_kw={"ecolor":"#333333","elinewidth":1.1,"capsize":3})
ax.bar(xp + w/2, cp_ms, w, color=COL["cp"], label="CP",
       edgecolor="black", linewidth=0.5,
       yerr=cp_std, error_kw={"ecolor":"#333333","elinewidth":1.1,"capsize":3})
ax.set_xticks(xp); ax.set_xticklabels(phase_lbl)
ax.set_ylabel("Per-phase execution cost (ms)")
ax.set_title("M2 per-phase execution cost", pad=10)
ax.grid(True, axis="y", linestyle="--", alpha=0.35)
ax.legend(loc="upper right", framealpha=0.95)
ev_top = [m + s for m, s in zip(ev_ms, ev_std)]
cp_top = [m + s for m, s in zip(cp_ms, cp_std)]
ymax = max(ev_top + cp_top)
for i in range(len(phase_keys)):
    if ev_ms[i] >= 0.1:
        ax.text(i - w/2, ev_top[i] + ymax*0.025, f"{ev_ms[i]:.2f}",
                ha="center", fontsize=8.5, color="#5C2A0A")
    if cp_ms[i] >= 0.1:
        ax.text(i + w/2, cp_top[i] + ymax*0.025, f"{cp_ms[i]:.2f}",
                ha="center", fontsize=8.5, color="#5C2A0A")
ax.set_ylim(0, ymax * 1.20)
save(fig, "F3_m2_per_phase.png")


# F3b - line version
print("F3b: M2 per-phase (line)")
fig, ax = plt.subplots(figsize=(9.5, 4.6))
ax.plot(xp, ev_ms, color=COL["ev"], marker="o", markersize=8,
        linewidth=2.4, label="EV")
ax.plot(xp, cp_ms, color=COL["cp"], marker="^", markersize=8,
        linewidth=2.4, label="CP")
for i, cls in enumerate(phase_cls):
    if cls == "Lifecycle":
        ax.axvspan(i - 0.5, i + 0.5, color=COL["lifecycle"], alpha=0.30,
                   zorder=0)
ax.set_xticks(xp); ax.set_xticklabels(phase_lbl)
ax.set_ylabel("Per-phase execution cost (ms)")
ax.set_title("M2 per-phase execution cost (line)", pad=8)
ax.grid(True, linestyle="--", alpha=0.35)
ax.legend(loc="upper right", framealpha=0.9)
save(fig, "F3b_m2_per_phase_line.png")


# ---------------------------------------------------------------------------
# F4 - M3 per-phase bytes (bar)
# ---------------------------------------------------------------------------
print("F4: M3 per-phase bytes (bar)")
phase_bytes = [10732, 5860, 13136, 10374, 174, 2521]

fig, ax = plt.subplots(figsize=(9.5, 4.8))
colors = [COL["lifecycle"] if c=="Lifecycle" else COL["online"]
          for c in phase_cls]
ax.bar(xp, phase_bytes, color=colors, edgecolor="black", linewidth=0.5)
ax.set_xticks(xp); ax.set_xticklabels(phase_lbl)
ax.set_ylabel("Bytes per phase")
ax.set_title("M3 per-phase communication cost", pad=8)
ax.grid(True, axis="y", linestyle="--", alpha=0.35)
for i, b in enumerate(phase_bytes):
    ax.text(i, b + max(phase_bytes)*0.012, f"{b:,}",
            ha="center", fontsize=9, color="#5C2A0A")
ax.set_ylim(0, max(phase_bytes)*1.12)
legend_elems = [
    mpatches.Patch(color=COL["online"],    label="Online phase"),
    mpatches.Patch(color=COL["lifecycle"], label="Lifecycle phase"),
]
ax.legend(handles=legend_elems, loc="upper right")
save(fig, "F4_m3_per_phase_bytes.png")


# F4b - line + cumulative
print("F4b: M3 per-phase bytes (line + cumulative)")
fig, ax = plt.subplots(figsize=(11.0, 5.6))
ax.plot(xp, phase_bytes, color=COL["online"], marker="o", markersize=9,
        linewidth=2.6, label="Per-phase bytes")
cumul = np.cumsum(phase_bytes)
ax2 = ax.twinx()
ax2.plot(xp, cumul, color=COL["highlight"], linestyle="--", marker="s",
         markersize=8, linewidth=2.2, label="Cumulative bytes")
ax.set_xticks(xp); ax.set_xticklabels(phase_lbl)
ax.set_ylabel("Per-phase bytes", color=COL["online"])
ax2.set_ylabel("Cumulative bytes", color=COL["highlight"])
ax.set_title("M3 per-phase communication cost (line)", pad=14)
ax.grid(True, linestyle="--", alpha=0.35)
ax.set_ylim(0, max(phase_bytes) * 1.35)
ax2.set_ylim(0, max(cumul) * 1.25)
# Point labels: per-phase above-left of its marker, cumulative below-right of
# its marker. The diagonal stagger keeps them apart in pixel space even where
# the two lines visually overlap (e.g. P2, where the per-phase value and the
# cumulative value land at similar pixel-y positions on their separate axes).
for i, b in enumerate(phase_bytes):
    ax.annotate(f"{b:,}", xy=(i, b), xytext=(-6, 11),
                textcoords="offset points", ha="right", fontsize=8.5,
                color=COL["online"], fontweight="bold")
for i, c in enumerate(cumul):
    ax2.annotate(f"{c:,}", xy=(i, c), xytext=(6, -14),
                 textcoords="offset points", ha="left", fontsize=8.5,
                 color="#8B6914", fontweight="bold")
lines1, labels1 = ax.get_legend_handles_labels()
lines2, labels2 = ax2.get_legend_handles_labels()
ax.legend(lines1 + lines2, labels1 + labels2, loc="upper left",
          framealpha=0.95)
save(fig, "F4b_m3_per_phase_line.png")


# ---------------------------------------------------------------------------
# F5 - M4 stacked credential storage
# ---------------------------------------------------------------------------
print("F5: M4 storage")
ev_creds = [
    ("CC sig key (ML-DSA-44)",    3872),
    ("CC KEM key (ML-KEM-512)",   2432),
    ("Prov sig key (ML-DSA-44)",  3872),
    ("V2G root anchor",           1312),
    ("OEM root anchor",           1312),
    ("eMSP root anchor",          1312),
    ("Pseudonym salts",             64),
]
cp_creds = [
    ("SECC sig key (ML-DSA-44)",  3872),
    ("SECC KEM key (ML-KEM-512)", 2432),
    ("V2G root anchor",           1312),
    ("eMSP root anchor",          1312),
]

fig, ax = plt.subplots(figsize=(9.0, 5.6))
shades_ev = ["#D2691E","#E67E22","#F08C3B","#A0522D","#8B4513","#5C2A0A","#DAA520"]
shades_cp = ["#D2691E","#E67E22","#A0522D","#8B4513"]
ymax_calc = sum(v for _, v in ev_creds)  # for thin-segment threshold
bottom = 0
for (lab, val), c in zip(ev_creds, shades_ev):
    ax.bar(0, val, bottom=bottom, color=c, edgecolor="white", linewidth=0.6)
    if val >= 0.05 * ymax_calc:
        # Big enough to label inside
        ax.text(0, bottom + val/2, f"{lab}\n{val:,} B", ha="center",
                va="center", fontsize=8, color="white")
    else:
        # Tiny segment — annotate to the right with leader line
        ax.annotate(f"{lab} ({val:,} B)",
                    xy=(0.18, bottom + val/2),
                    xytext=(0.55, bottom + val/2 + 600),
                    fontsize=8, color=COL["ev"], fontweight="bold",
                    arrowprops={"arrowstyle":"-", "color":COL["ev"],
                                "linewidth":0.8})
    bottom += val
ev_total = bottom
ax.text(0, ev_total + ev_total*0.04, f"EV total\n{ev_total:,} B",
        ha="center", fontsize=10, fontweight="bold", color=COL["ev"])
bottom = 0
for (lab, val), c in zip(cp_creds, shades_cp):
    ax.bar(1, val, bottom=bottom, color=c, edgecolor="white", linewidth=0.6)
    ax.text(1, bottom + val/2, f"{lab}\n{val:,} B", ha="center", va="center",
            fontsize=8, color="white")
    bottom += val
cp_total = bottom
ax.text(1, cp_total + ev_total*0.04, f"CP total\n{cp_total:,} B",
        ha="center", fontsize=10, fontweight="bold", color=COL["cp"])
ax.set_xticks([0, 1]); ax.set_xticklabels(["EV", "CP"])
ax.set_ylabel("Storage (bytes)")
ax.set_title("M4 credential storage per role (SL1)", pad=10)
ax.grid(True, axis="y", linestyle="--", alpha=0.3)
ax.set_xlim(-0.6, 1.8)
ax.set_ylim(0, max(ev_total, cp_total) * 1.18)
save(fig, "F5_m4_storage.png")


# ---------------------------------------------------------------------------
# F6 - NIST security-level scaling (3 panels) + line version
# ---------------------------------------------------------------------------
print("F6: NIST scaling")
levels   = ["L1", "L3", "L5"]
m1_vals  = [ 83.97, 159.54, 201.53]
m3_vals  = [18929,  26311,  36154]
m4_vals  = [14176,  19988,  27643]

fig, axes = plt.subplots(1, 3, figsize=(13.0, 4.4))
for ax, vals, ttl, ylbl in zip(
        axes, [m1_vals, m3_vals, m4_vals],
        ["M1 session-total (ms)", "M3 online bytes", "M4 EV credentials (B)"],
        ["ms", "bytes", "bytes"]):
    ax.bar(levels, vals, color=COL["ev"], edgecolor="black", linewidth=0.5)
    ax.set_title(ttl, pad=8)
    ax.set_ylabel(ylbl)
    ax.grid(True, axis="y", linestyle="--", alpha=0.35)
    for i, v in enumerate(vals):
        ax.text(i, v + max(vals)*0.025,
                f"{v:,.0f}" if v > 1000 else f"{v:.2f}",
                ha="center", fontsize=9)
    ax.set_ylim(0, max(vals) * 1.15)
save(fig, "F6_security_scaling.png")

# F6b - line, normalised to L1
print("F6b: NIST scaling (line, normalised)")
fig, ax = plt.subplots(figsize=(10.0, 5.2))
m1n = [v / m1_vals[0] for v in m1_vals]
m3n = [v / m3_vals[0] for v in m3_vals]
m4n = [v / m4_vals[0] for v in m4_vals]
ax.plot(levels, m1n, color=COL["ev"], marker="o", markersize=10,
        linewidth=2.5, label=f"M1 (L1 = {m1_vals[0]:.2f} ms)")
ax.plot(levels, m3n, color=COL["cp"], marker="^", markersize=10,
        linewidth=2.5, label=f"M3 (L1 = {m3_vals[0]:,} B)")
ax.plot(levels, m4n, color=COL["highlight"], marker="s", markersize=10,
        linewidth=2.5, label=f"M4 (L1 = {m4_vals[0]:,} B)")
ax.set_xlabel("NIST Security Level")
ax.set_ylabel("Relative growth (L1 = 1.0)")
ax.set_title("Security-level scaling, normalised to L1", pad=10)
ax.grid(True, linestyle="--", alpha=0.35)
ax.legend(loc="upper left", framealpha=0.95)
# Use pixel-offset annotations so labels are placed relative to each marker
# without overlapping it. M3 always sits below its marker, M4 above its marker;
# M1 sits above its marker. At L1 the three points coincide at 1.00x, so we
# show a single combined label.
for i in range(3):
    if i == 0:
        ax.annotate(f"M1/M3/M4: {m1n[i]:.2f}$\\times$",
                    xy=(i, m1n[i]), xytext=(8, 12),
                    textcoords="offset points", fontsize=9,
                    color="#5C2A0A", fontweight="bold")
        continue
    ax.annotate(f"M1: {m1n[i]:.2f}$\\times$",
                xy=(i, m1n[i]), xytext=(0, 12),
                textcoords="offset points", ha="center", fontsize=9,
                color=COL["ev"], fontweight="bold")
    ax.annotate(f"M4: {m4n[i]:.2f}$\\times$",
                xy=(i, m4n[i]), xytext=(10, 8),
                textcoords="offset points", ha="left", fontsize=9,
                color="#8B6914", fontweight="bold")
    ax.annotate(f"M3: {m3n[i]:.2f}$\\times$",
                xy=(i, m3n[i]), xytext=(10, -14),
                textcoords="offset points", ha="left", fontsize=9,
                color=COL["cp"], fontweight="bold")
ax.set_xlim(-0.25, 2.55)
ax.set_ylim(0.7, max(m1n + m3n + m4n) * 1.25)
save(fig, "F6b_security_scaling_line.png")


# ---------------------------------------------------------------------------
# F7 - M3 vs QC per message (bar) + line
# ---------------------------------------------------------------------------
print("F7: M3 vs QC (bar)")
msgs   = ["AuthReq /\nP4 M1", "PaymentDet /\nP5",
          "CertInstReq /\nP3", "CertInstRes /\nP3"]
qc_b   = [2735, 12262, 11868, 27261]
this_b = [7020,   174, 13136, 13136]

fig, ax = plt.subplots(figsize=(10.5, 5.2))
xp = np.arange(len(msgs))
w  = 0.38
ax.bar(xp - w/2, qc_b,   w, color=COL["qc"],   label="QuantumCharge",
       edgecolor="black", linewidth=0.5)
ax.bar(xp + w/2, this_b, w, color=COL["ours"], label="This work",
       edgecolor="black", linewidth=0.5)
ax.set_xticks(xp); ax.set_xticklabels(msgs)
ax.set_ylabel("Bytes per message")
ax.set_title("M3 communication cost vs. QuantumCharge", pad=10)
ax.grid(True, axis="y", linestyle="--", alpha=0.35)
ax.legend(loc="center left", framealpha=0.95)
ymax = max(qc_b + this_b)
for i in range(len(msgs)):
    ax.text(i - w/2, qc_b[i]+ymax*0.018, f"{qc_b[i]:,}", ha="center",
            fontsize=8.5, color="#5C2A0A")
    ax.text(i + w/2, this_b[i]+ymax*0.018, f"{this_b[i]:,}", ha="center",
            fontsize=8.5, color="#5C2A0A")
ax.set_ylim(0, ymax * 1.20)
save(fig, "F7_qc_communication.png")

print("F7b: M3 vs QC (line)")
fig, ax = plt.subplots(figsize=(11.0, 5.4))
ax.plot(xp, qc_b,   color=COL["qc"],   marker="^", markersize=10,
        linewidth=2.5, label="QuantumCharge")
ax.plot(xp, this_b, color=COL["ours"], marker="o", markersize=10,
        linewidth=2.5, label="This work")
ax.set_xticks(xp); ax.set_xticklabels(msgs)
ax.set_ylabel("Bytes per message")
ax.set_title("M3 communication cost vs. QuantumCharge (line)", pad=10)
ax.grid(True, linestyle="--", alpha=0.35)
ax.legend(loc="upper left", framealpha=0.95)
ymax = max(qc_b + this_b)
# Place the larger value above its marker and the smaller value below its
# marker so that the two annotations never overlap, regardless of how close
# the two bars are vertically.
for i in range(len(msgs)):
    if qc_b[i] >= this_b[i]:
        qc_off, this_off = (0, 12), (0, -18)
    else:
        qc_off, this_off = (0, -18), (0, 12)
    ax.annotate(f"{qc_b[i]:,}", xy=(i, qc_b[i]),
                xytext=qc_off, textcoords="offset points",
                ha="center", fontsize=8.5, color=COL["qc"], fontweight="bold")
    ax.annotate(f"{this_b[i]:,}", xy=(i, this_b[i]),
                xytext=this_off, textcoords="offset points",
                ha="center", fontsize=8.5, color=COL["ours"], fontweight="bold")
ax.set_ylim(-ymax*0.05, ymax * 1.18)
save(fig, "F7b_qc_communication_line.png")


# ---------------------------------------------------------------------------
# F8 - M4 vs QC storage
# ---------------------------------------------------------------------------
print("F8: M4 vs QC")
roles  = ["EV", "CP"]
qc_s   = [36273, 24238]
this_s = [14176,  8928]

fig, ax = plt.subplots(figsize=(7.5, 4.6))
xp = np.arange(len(roles))
w  = 0.36
ax.bar(xp - w/2, qc_s,   w, color=COL["qc"],   label="QuantumCharge",
       edgecolor="black", linewidth=0.5)
ax.bar(xp + w/2, this_s, w, color=COL["ours"], label="This work",
       edgecolor="black", linewidth=0.5)
ax.set_xticks(xp); ax.set_xticklabels(roles)
ax.set_ylabel("Credential storage (bytes)")
ax.set_title("M4 credential storage vs. QuantumCharge", pad=8)
ax.grid(True, axis="y", linestyle="--", alpha=0.35)
ax.legend(loc="upper right", framealpha=0.9)
ymax = max(qc_s + this_s)
for i in range(len(roles)):
    ax.text(i - w/2, qc_s[i]+ymax*0.012, f"{qc_s[i]:,}", ha="center",
            fontsize=9, color="#5C2A0A")
    ax.text(i + w/2, this_s[i]+ymax*0.012, f"{this_s[i]:,}", ha="center",
            fontsize=9, color="#5C2A0A")
    ratio = qc_s[i] / this_s[i]
    ax.text(i, qc_s[i]+ymax*0.07, f"{ratio:.2f}x smaller",
            ha="center", fontsize=9, color=COL["highlight"],
            fontweight="bold")
ax.set_ylim(0, ymax * 1.20)
save(fig, "F8_qc_storage.png")


# ---------------------------------------------------------------------------
# F9 - Primitive-level computation vs QC (bar + line)
# ---------------------------------------------------------------------------
print("F9: QC primitive computation (bar)")
roles_full = ["EV (client)", "CP (server)", "Session total"]
qc_c    = [27.17, 19.77, 46.94]
this_c  = [48.17, 35.80, 83.97]
qc_std  = [ 7.10,  7.01,  9.98]
this_std= [ 9.98,  7.19, 12.30]

fig, ax = plt.subplots(figsize=(10.0, 5.6))
xp = np.arange(len(roles_full))
w  = 0.36
ax.bar(xp - w/2, qc_c,   w, color=COL["qc"],   label="QuantumCharge",
       edgecolor="black", linewidth=0.5,
       yerr=qc_std, error_kw={"ecolor":"#333333","elinewidth":1.1,"capsize":3})
ax.bar(xp + w/2, this_c, w, color=COL["ours"], label="This work",
       edgecolor="black", linewidth=0.5,
       yerr=this_std, error_kw={"ecolor":"#333333","elinewidth":1.1,"capsize":3})
ax.set_xticks(xp); ax.set_xticklabels(roles_full)
ax.set_ylabel("Primitive-level cost per online session (ms)")
ax.set_title("Primitive-level computation vs. QuantumCharge", pad=10)
ax.grid(True, axis="y", linestyle="--", alpha=0.35)
ax.legend(loc="upper left", framealpha=0.95)
qc_top   = [m + s for m, s in zip(qc_c,  qc_std)]
this_top = [m + s for m, s in zip(this_c, this_std)]
ymax = max(qc_top + this_top)
for i in range(len(roles_full)):
    ax.text(i - w/2, qc_top[i]+ymax*0.022, f"{qc_c[i]:.2f}", ha="center",
            fontsize=9, color="#5C2A0A")
    ax.text(i + w/2, this_top[i]+ymax*0.022, f"{this_c[i]:.2f}", ha="center",
            fontsize=9, color="#5C2A0A")
    # Pin the "Nx heavier" label well above the taller of the two error-bar
    # caps so it never lands on a bar's top edge.
    top = max(qc_top[i], this_top[i])
    ax.text(i, top + ymax*0.16,
            f"{this_c[i]/qc_c[i]:.2f}$\\times$ heavier", ha="center",
            fontsize=10, color="#8B6914", fontweight="bold",
            bbox=dict(facecolor="white", edgecolor="#D2B48C",
                      boxstyle="round,pad=0.25", alpha=0.9))
ax.set_ylim(0, ymax * 1.42)
save(fig, "F9_qc_computation.png")

print("F9b: QC primitive computation (line)")
fig, ax = plt.subplots(figsize=(9.5, 5.2))
ax.plot(xp, qc_c,   color=COL["qc"],   marker="^", markersize=11,
        linewidth=2.6, label="QuantumCharge")
ax.plot(xp, this_c, color=COL["ours"], marker="o", markersize=11,
        linewidth=2.6, label="This work")
ax.fill_between(xp, qc_c, this_c, color=COL["highlight"], alpha=0.20,
                label="Security-feature cost gap")
ax.set_xticks(xp); ax.set_xticklabels(roles_full)
ax.set_ylabel("Primitive-level cost per online session (ms)")
ax.set_title("Primitive-level computation vs. QuantumCharge (line)", pad=10)
ax.grid(True, linestyle="--", alpha=0.35)
ax.legend(loc="upper left", framealpha=0.95)
ymax = max(this_c)
for i in range(len(roles_full)):
    ax.annotate(f"{this_c[i]:.2f}", xy=(i, this_c[i]),
                xytext=(0, 10), textcoords="offset points",
                ha="center", fontsize=9, color=COL["ours"], fontweight="bold")
    ax.annotate(f"{qc_c[i]:.2f}", xy=(i, qc_c[i]),
                xytext=(0, -16), textcoords="offset points",
                ha="center", fontsize=9, color=COL["qc"], fontweight="bold")
ax.set_ylim(0, ymax * 1.22)
save(fig, "F9b_qc_computation_line.png")


# ---------------------------------------------------------------------------
# F10 - Related-schemes comparison (bar log + line log)
# ---------------------------------------------------------------------------
print("F10: related schemes (bar log)")
schemes = ["QuantumCharge", "PQ-V2V SPHINCS$^+$",
           "KEMTLS", "PQ-TLS 1.3 (Sikeridis)",
           "PQ-TLS Embedded\n(Tasopoulos M4)", "V2X Hybrid (Hasan)",
           "PQ-TLS Bench (Paquin)",
           "PQ-TLS Dilithium\n(Hamburg \\& Campbell)",
           "pqm4 ML-DSA-44\n(Kannwischer M4)",
           "This work"]
ev_costs = [27.17, 824.28,  42.48,  42.48, 215.30,  47.96,  42.48,  55.36, 245.00,  48.17]
cp_costs = [19.77,  48.62,  30.20,  42.53, 198.40,  47.96,  42.53,  55.36, 245.00,  35.80]

fig, ax = plt.subplots(figsize=(15.5, 7.0))
xp = np.arange(len(schemes))
w  = 0.38
colors_ev = [COL["highlight"] if s == "This work" else COL["ev"]
             for s in schemes]
colors_cp = [COL["highlight"] if s == "This work" else COL["cp"]
             for s in schemes]
ax.bar(xp - w/2, ev_costs, w, color=colors_ev, label="Client / EV",
       edgecolor="black", linewidth=0.5)
ax.bar(xp + w/2, cp_costs, w, color=colors_cp, label="Server / CP",
       edgecolor="black", linewidth=0.5)
ax.set_yscale("log")
ax.set_xticks(xp); ax.set_xticklabels(schemes, rotation=32, ha="right",
                                       fontsize=9.5)
ax.set_ylabel("Per-role primitive-level cost (ms, log scale)")
ax.set_title("Performance comparison with related PQ schemes (SL1)", pad=12)
ax.grid(True, axis="y", which="both", linestyle="--", alpha=0.35)
ax.legend(loc="upper left", framealpha=0.95)
for i, (e, c) in enumerate(zip(ev_costs, cp_costs)):
    ax.text(i - w/2, e * 1.22, f"{e:.1f}", ha="center", fontsize=8.5,
            color="#5C2A0A", fontweight="bold")
    ax.text(i + w/2, c * 1.22, f"{c:.1f}", ha="center", fontsize=8.5,
            color="#5C2A0A", fontweight="bold")
ax.set_ylim(8, max(ev_costs + cp_costs) * 5)
save(fig, "F10_related_schemes.png")

print("F10b: related schemes (line log)")
fig, ax = plt.subplots(figsize=(15.5, 7.0))
ax.plot(xp, ev_costs, color=COL["ev"], marker="o", markersize=10,
        linewidth=2.4, label="Client / EV")
ax.plot(xp, cp_costs, color=COL["cp"], marker="^", markersize=10,
        linewidth=2.4, label="Server / CP")
ax.set_yscale("log")
ax.set_xticks(xp); ax.set_xticklabels(schemes, rotation=32, ha="right",
                                       fontsize=9.5)
ax.set_ylabel("Per-role primitive-level cost (ms, log scale)")
ax.set_title("Comparison with related PQ schemes (line)", pad=12)
ax.grid(True, which="both", linestyle="--", alpha=0.35)
ax.legend(loc="upper left", framealpha=0.95)
ax.scatter([xp[-1]], [ev_costs[-1]], s=240, facecolors='none',
           edgecolors=COL["highlight"], linewidths=2.8, zorder=5)
ax.scatter([xp[-1]], [cp_costs[-1]], s=240, facecolors='none',
           edgecolors=COL["highlight"], linewidths=2.8, zorder=5)
# Value labels: on a log axis, put the larger of the two above its marker and
# the smaller below, so the two annotations never overlap.
for i, (e, c) in enumerate(zip(ev_costs, cp_costs)):
    if e >= c:
        ax.annotate(f"{e:.1f}", xy=(i, e), xytext=(0, 11),
                    textcoords="offset points", ha="center", fontsize=8.5,
                    color=COL["ev"], fontweight="bold")
        ax.annotate(f"{c:.1f}", xy=(i, c), xytext=(0, -14),
                    textcoords="offset points", ha="center", fontsize=8.5,
                    color=COL["cp"], fontweight="bold")
    else:
        ax.annotate(f"{c:.1f}", xy=(i, c), xytext=(0, 11),
                    textcoords="offset points", ha="center", fontsize=8.5,
                    color=COL["cp"], fontweight="bold")
        ax.annotate(f"{e:.1f}", xy=(i, e), xytext=(0, -14),
                    textcoords="offset points", ha="center", fontsize=8.5,
                    color=COL["ev"], fontweight="bold")
ax.set_ylim(8, max(ev_costs + cp_costs) * 5)
save(fig, "F10b_related_schemes_line.png")


print("\nAll figures written to", OUT_DIR)

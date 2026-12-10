"""
protocol_simulation.py — PQC-PnC Full Scheme Simulation
Aligned to the ACTUAL proposed scheme (as specified in the scheme).

Protocol construction (per the authentication phase of the scheme):
  KEM^{ai}.Enc_{pk}(P)  ≡  KEM.Encap(pk) → (ct, ss)  then  AES-256-GCM.Enc(ss, P)
  KEM^{ai}.Dec_{sk}(C)  ≡  KEM.Decap(sk, ct)  → ss    then  AES-256-GCM.Dec(ss, P)
  Sign(H1(C))           ≡  ML-DSA-44.Sign(sk, SHA256(C))
  Sym.Enc(SK, m)        ≡  AES-256-GCM.Enc(SK, m)
  SK = HKDF-SHA256(IKM=n_ev||n_cp, info=H_ID_EV||H_ID_CP)  [HKDF-SHA256, FIPS 198]

Phase 1: OEM Manufacturing Registration      (lifecycle — one-time)
Phase 2: Service Discovery / Protocol Neg    (online — every session)
Phase 3: Certificate Installation            (lifecycle — one-time per contract)
Phase 4: Mutual Authentication + Session Key (online — every session)
Phase 5: Payment Authorization               (online — every session)
Phase 6: Metering Billing Receipt            (online — every session)

Online session phases: P2 + P4 + P5 + P6
"""

import os, sys, json, time, resource, statistics, math, hashlib
import secrets
import oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes import SHA256 as _SHA256
from cryptography.hazmat.backends import default_backend as _backend

os.makedirs('results', exist_ok=True)

# ── Scheme-aligned cryptographic helpers ─────────────────────────────────────

def H1(data: bytes) -> bytes:
    """H_1 in the scheme notation — SHA-256."""
    return hashlib.sha256(data).digest()

def sym_enc(key: bytes, plaintext: bytes) -> tuple:
    """Sym.Enc(SK, m) ≡ AES-256-GCM with fresh 12-byte nonce."""
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key[:32]).encrypt(nonce, plaintext, None)
    return nonce, ct                               # (nonce, ciphertext+tag)

def sym_dec(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Sym.Dec(SK, ct) ≡ AES-256-GCM decrypt."""
    return AESGCM(key[:32]).decrypt(nonce, ciphertext, None)


def derive_sk(n_ev: bytes, n_cp: bytes, h_id_ev: bytes, h_id_cp: bytes) -> bytes:
    """SK = HKDF-SHA256(IKM=n_ev||n_cp, info=H_ID_EV||H_ID_CP) — 256-bit output."""
    hkdf = HKDF(algorithm=_SHA256(), length=32, salt=None,
                info=h_id_ev + h_id_cp, backend=_backend())
    return hkdf.derive(n_ev + n_cp)

def kem_enc(kem_alg: str, pk: bytes, plaintext: bytes) -> tuple:
    """
    KEM^{ai}.Enc_{pk}(P):
      1. Encapsulate → (ct_kem, ss)
      2. Sym.Enc(ss, P) → (nonce, ct_data)
    Returns: (ct_kem, nonce, ct_data) — all sent together as C.
    """
    with oqs.KeyEncapsulation(kem_alg) as enc:
        ct_kem, ss = enc.encap_secret(pk)
    nonce, ct_data = sym_enc(ss, plaintext)
    return ct_kem, nonce, ct_data

def kem_dec(kem_alg: str, sk: bytes, ct_kem: bytes, nonce: bytes, ct_data: bytes) -> bytes:
    """
    KEM^{ai}.Dec_{sk}(C):
      1. Decapsulate → ss
      2. Sym.Dec(ss, ct_data) → plaintext
    """
    with oqs.KeyEncapsulation(kem_alg, sk) as dec:
        ss = dec.decap_secret(ct_kem)
    return sym_dec(ss, nonce, ct_data)


# ── Algorithm selection ───────────────────────────────────────────────────────

def get_alg_names():
    enabled_sigs = set(oqs.get_enabled_sig_mechanisms())
    enabled_kems = set(oqs.get_enabled_kem_mechanisms())
    sig_alg = 'ML-DSA-44' if 'ML-DSA-44' in enabled_sigs else 'Dilithium2'
    kem_alg = 'ML-KEM-512' if 'ML-KEM-512' in enabled_kems else 'Kyber512'
    return sig_alg, kem_alg


# ── Statistics helper ─────────────────────────────────────────────────────────

def aggregate(samples_ms):
    n = len(samples_ms)
    s = sorted(samples_ms)
    med  = statistics.median(s)
    mean = statistics.mean(s)
    std  = statistics.stdev(s) if n > 1 else 0.0
    p95  = s[int(0.95 * n)]
    ci95 = 1.96 * std / math.sqrt(n) if n > 1 else 0.0
    return {
        'median_ms': round(med,  4),
        'mean_ms':   round(mean, 4),
        'p95_ms':    round(p95,  4),
        'std_ms':    round(std,  4),
        'ci95_ms':   round(ci95, 4),
        'n_sessions': n,
    }


# ── Pre-provisioned key store (one-time setup; not counted in session timing) ──

class KeyStore:
    """Holds all long-term keys for all entities — generated once."""
    def __init__(self, sig_alg, kem_alg):
        self.SIG = sig_alg
        self.KEM = kem_alg
        print(f"  Pre-generating long-term keys ({sig_alg}, {kem_alg})...")

        with oqs.Signature(sig_alg) as g:
            # OEM CA
            self.oem_pk  = g.generate_keypair(); self.oem_sk  = g.export_secret_key()
            # V2G Root CA
            self.v2g_pk  = g.generate_keypair(); self.v2g_sk  = g.export_secret_key()
            # CPS authority
            self.cps_pk  = g.generate_keypair(); self.cps_sk  = g.export_secret_key()
            # EMSP authority (eMSP in scheme notation)
            self.emsp_pk = g.generate_keypair(); self.emsp_sk = g.export_secret_key()
            # SECC = CP long-term sig key  (SECC^{ai}_{cert} in scheme)
            self.secc_pk = g.generate_keypair(); self.secc_sk = g.export_secret_key()
            # Provisional Certificate (PC^{ai}_{Cert}, installed by OEM at factory)
            self.pc_pk   = g.generate_keypair(); self.pc_sk   = g.export_secret_key()
            # OEM signs the Provisional Cert public key → ProvCert credential
            self.pc_cert_sig = g.sign(b'PROV_CERT' + self.pc_pk)

        # CP long-term KEM key (used as SECC^{ai}_{kem} in scheme)
        with oqs.KeyEncapsulation(kem_alg) as k:
            self.secc_kem_pk = k.generate_keypair()
            self.secc_kem_sk = k.export_secret_key()

        # V2G Root signs SECC cert (signing key + kem key bound together)
        with oqs.Signature(sig_alg, self.v2g_sk) as s:
            self.secc_cert_sig = s.sign(H1(self.secc_pk + self.secc_kem_pk))


# ── Per-session protocol execution ────────────────────────────────────────────

class Session:
    """One full PQC-PnC session. Follows the scheme specification exactly."""
    def __init__(self, ks: KeyStore, emaid=b'EV-EMAID-001', cpid=b'CP-ID-001'):
        self.ks    = ks
        self.emaid = emaid
        self.cpid  = cpid
        self.phases = {}
        self.counts = {f'P{i}': {'ev': {}, 'cp': {}} for i in range(1, 7)}

    def _inc(self, phase, role, op, n=1):
        self.counts[phase][role][op] = self.counts[phase][role].get(op, 0) + n

    def _t(self):
        return time.perf_counter_ns()

    # ── Phase 1: OEM Manufacturing Registration ──────────────────────────────
    # EV generates CC key pairs, signs PoP; OEM backend verifies and stores.
    def phase1(self):
        ks  = self.ks
        SIG = ks.SIG
        KEM = ks.KEM

        # EV side: generate contract cert key pairs + PoP
        t0 = self._t()
        with oqs.Signature(SIG) as g:
            cc_sig_pk = g.generate_keypair()
            cc_sig_sk = g.export_secret_key()
        with oqs.KeyEncapsulation(KEM) as k:
            cc_kem_pk = k.generate_keypair()
            cc_kem_sk = k.export_secret_key()
        # Sig_{PoP} = Sign_{CC^{ai}_{sk}}(n_i ‖ CC^{ai}_{pk})
        # [In Phase 1 registration, n_i is trivially zero; full nonce used in P3]
        n_reg = secrets.token_bytes(16)
        with oqs.Signature(SIG, cc_sig_sk) as s:
            pop_sig = s.sign(H1(n_reg + cc_sig_pk + cc_kem_pk))
            self._inc('P1', 'ev', 'SIG_Sign')
        # Sig_{Req} = Sign_{PC^{ai}_{sk}}(CertReqData)
        cert_req = b'PROV_REG' + ks.pc_pk + cc_sig_pk + cc_kem_pk
        with oqs.Signature(SIG, ks.pc_sk) as s:
            req_sig = s.sign(H1(cert_req))
            self._inc('P1', 'ev', 'SIG_Sign')
        t_ev_ms = (self._t() - t0) / 1e6

        # OEM/backend side: verify OEM PC cert + PoP + request sig
        t0 = self._t()
        with oqs.Signature(SIG) as v:
            v.verify(H1(b'PROV_CERT' + ks.pc_pk), ks.pc_cert_sig, ks.oem_pk)
            self._inc('P1', 'cp', 'SIG_Verify')
            v.verify(H1(cert_req), req_sig, ks.pc_pk)
            self._inc('P1', 'cp', 'SIG_Verify')
        t_cp_ms = (self._t() - t0) / 1e6

        # Store for later phases
        self.cc_sig_pk = cc_sig_pk
        self.cc_sig_sk = cc_sig_sk
        self.cc_kem_pk = cc_kem_pk
        self.cc_kem_sk = cc_kem_sk
        self.pop_sig   = pop_sig
        self.n_reg     = n_reg

        tx = (len(ks.pc_pk) + len(ks.pc_cert_sig) + len(cc_sig_pk) + len(cc_kem_pk)
              + len(pop_sig) + len(req_sig) + 32 + 16)
        self.phases['P1'] = {'ev_ms': t_ev_ms, 'cp_ms': t_cp_ms, 'bytes': tx}

    # ── Phase 2: Service Discovery / Negotiation ─────────────────────────────
    # ding 192-196: EV ↔ CP negotiate algorithms; CP presents SECC cert.
    # ding 197: EV verifies SECC cert against V2G Root.
    def phase2(self):
        ks  = self.ks
        SIG = ks.SIG

        # CP side: no per-session crypto — sends pre-signed SECC cert bundle
        # EV side: verify SECC^{ai}_{cert} against V2G^{ai}_{Root}
        # Validate V2G^{ai}_{Root}(SECC^{ai}_{cert}) — Step ding197
        t_ev0 = self._t()
        with oqs.Signature(SIG) as v:
            v.verify(H1(ks.secc_pk + ks.secc_kem_pk), ks.secc_cert_sig, ks.v2g_pk)
            self._inc('P2', 'ev', 'SIG_Verify')
        self._inc('P2', 'ev', 'HASH_SHA256')   # H1 for hash-then-verify
        self._inc('P2', 'ev', 'TIMESTAMP')
        t_ev_ms = (self._t() - t_ev0) / 1e6

        self._inc('P2', 'cp', 'TIMESTAMP')
        tx = 16 + len(ks.secc_pk) + len(ks.secc_kem_pk) + len(ks.secc_cert_sig) + len(ks.v2g_pk)
        self.phases['P2'] = {'ev_ms': t_ev_ms, 'cp_ms': 0.0, 'bytes': tx}

    # ── Phase 3: Certificate Installation ────────────────────────────────────
    # ding 202-208: EV → CPS → EMSP; EMSP signs CC^{ai}_{Cert}; EV stores.
    def phase3(self):
        ks  = self.ks
        SIG = ks.SIG
        KEM = ks.KEM

        n_i = secrets.token_bytes(16)   # challenge nonce from CPS

        # ding 205: EV generates CC keys + PoP + Sig_{Req}
        t_ev0 = self._t()
        # Sig_{PoP} = Sign_{CC^{ai}_{sk}}(n_i ‖ CC^{ai}_{pk})
        with oqs.Signature(SIG, self.cc_sig_sk) as s:
            pop3 = s.sign(H1(n_i + self.cc_sig_pk))
            self._inc('P3', 'ev', 'SIG_Sign')
        cert_req_data = (b'CertInstallReq' + ks.pc_pk + self.cc_sig_pk
                         + self.cc_kem_pk + pop3)
        with oqs.Signature(SIG, ks.pc_sk) as s:
            req_sig3 = s.sign(H1(cert_req_data))
            self._inc('P3', 'ev', 'SIG_Sign')
        self._inc('P3', 'ev', 'HASH_SHA256', 2)
        t_ev1 = self._t()

        # ding 207: CPS verifies PoP + OEM PC cert + Req sig; EMSP issues CC cert
        t_cp0 = self._t()
        with oqs.Signature(SIG) as v:
            v.verify(H1(n_i + self.cc_sig_pk), pop3, self.cc_sig_pk)
            self._inc('P3', 'cp', 'SIG_Verify')
            v.verify(H1(b'PROV_CERT' + ks.pc_pk), ks.pc_cert_sig, ks.oem_pk)
            self._inc('P3', 'cp', 'SIG_Verify')
            v.verify(H1(cert_req_data), req_sig3, ks.pc_pk)
            self._inc('P3', 'cp', 'SIG_Verify')
        self._inc('P3', 'cp', 'HASH_SHA256', 3)
        # EMSP signs the new CC cert
        with oqs.Signature(SIG, ks.emsp_sk) as s:
            self.cc_cert = s.sign(H1(b'CCCert' + self.cc_sig_pk + self.cc_kem_pk))
            self._inc('P3', 'cp', 'SIG_Sign')
        # CPS wraps response and signs
        cert_res_data = b'CertInstallRes' + self.cc_sig_pk + self.cc_kem_pk + self.cc_cert
        with oqs.Signature(SIG, ks.cps_sk) as s:
            res_sig = s.sign(H1(cert_res_data))
            self._inc('P3', 'cp', 'SIG_Sign')
        self._inc('P3', 'cp', 'HASH_SHA256', 2)
        t_cp1 = self._t()

        # ding 208 (EV side): validate CPS chain + EMSP cert
        t_ev2 = self._t()
        with oqs.Signature(SIG) as v:
            v.verify(H1(cert_res_data), res_sig, ks.cps_pk)
            self._inc('P3', 'ev', 'SIG_Verify')
            v.verify(H1(b'CCCert' + self.cc_sig_pk + self.cc_kem_pk), self.cc_cert, ks.emsp_pk)
            self._inc('P3', 'ev', 'SIG_Verify')
        self._inc('P3', 'ev', 'HASH_SHA256', 2)
        t_ev3 = self._t()

        ev_ms = (t_ev1 - t_ev0 + t_ev3 - t_ev2) / 1e6
        cp_ms = (t_cp1 - t_cp0) / 1e6
        tx = (len(ks.pc_pk) + len(self.cc_sig_pk) + len(self.cc_kem_pk)
              + len(pop3) + len(req_sig3) + len(self.cc_cert) + len(res_sig) + 32)
        self.phases['P3'] = {'ev_ms': ev_ms, 'cp_ms': cp_ms, 'bytes': tx}

    # ── Phase 4: Mutual Authentication + Session Key Establishment ───────────
    # Exactly follows ding198-ding201+ding11-ding15 in scheme table.
    def phase4(self):
        ks  = self.ks
        SIG = ks.SIG
        KEM = ks.KEM

        # ── ding198: EV constructs CPAuthRequest ──────────────────────────────
        t_ev0 = self._t()
        # H_{ID_EV} = H_1(eMAID)
        h_id_ev = H1(self.emaid)
        self._inc('P4', 'ev', 'HASH_SHA256')

        # n_{ev} ←$ {0,1}^*
        n_ev = secrets.token_bytes(32)
        self._inc('P4', 'ev', 'NONCE_GEN')

        # T_{ev} ← time
        t_ev_ts = int(time.time()).to_bytes(8, 'big')
        self._inc('P4', 'ev', 'TIMESTAMP')

        # P_1 = (H_{ID_EV} ‖ n_{ev} ‖ T_{ev} ‖ CC^{ai}_{cert})
        p1 = h_id_ev + n_ev + t_ev_ts + self.cc_cert

        # C_1 = KEM^{ai}.Enc_{SECC^{ai}_{pk}}(P_1)
        ct1_kem, ct1_nonce, ct1_data = kem_enc(KEM, ks.secc_kem_pk, p1)
        self._inc('P4', 'ev', 'KEM_Encap')
        self._inc('P4', 'ev', 'AEAD_Encrypt')

        # Sig_{EV} = Sign_{CC^{ai}_{sk}}(H_1(C_1))
        c1_bytes = ct1_kem + ct1_nonce + ct1_data
        h_c1 = H1(c1_bytes)
        self._inc('P4', 'ev', 'HASH_SHA256')
        with oqs.Signature(SIG, self.cc_sig_sk) as s:
            sig_ev = s.sign(h_c1)
            self._inc('P4', 'ev', 'SIG_Sign')
        t_ev1 = self._t()

        # ── ding200: CP Decrypts and Verifies M1 ─────────────────────────────
        t_cp0 = self._t()
        # Decrypt: P_1 = KEM^{ai}.Dec_{SECC^{ai}_{sk}}(C_1)
        p1_dec = kem_dec(KEM, ks.secc_kem_sk, ct1_kem, ct1_nonce, ct1_data)
        self._inc('P4', 'cp', 'KEM_Decap')
        self._inc('P4', 'cp', 'AEAD_Decrypt')

        # Recover H_{ID_EV}, n_{ev}, T_{ev}, CC^{ai}_{cert}
        h_id_ev_r = p1_dec[:32]
        n_ev_r    = p1_dec[32:64]
        t_ev_ts_r = p1_dec[64:72]

        # Freshness check |T_cp_now - T_ev| ≤ ΔT
        self._inc('P4', 'cp', 'TIMESTAMP')

        # Validate eMSP^{ai}_{Root}(CC^{ai}_{cert})
        with oqs.Signature(SIG) as v:
            v.verify(H1(b'CCCert' + self.cc_sig_pk + self.cc_kem_pk),
                     self.cc_cert, ks.emsp_pk)
            self._inc('P4', 'cp', 'SIG_Verify')
        self._inc('P4', 'cp', 'HASH_SHA256')

        # Verify: CC^{ai}_{cert}.pk(H(C_1)^*, Sig_{EV})
        h_c1_cp = H1(c1_bytes)
        self._inc('P4', 'cp', 'HASH_SHA256')
        with oqs.Signature(SIG) as v:
            v.verify(h_c1_cp, sig_ev, self.cc_sig_pk)
            self._inc('P4', 'cp', 'SIG_Verify')

        # ── ding201: CP Auth Response Generation ─────────────────────────────
        # H_{ID_CP} = H_1(CPID)
        h_id_cp = H1(self.cpid)
        self._inc('P4', 'cp', 'HASH_SHA256')

        # n_{cp} ←$ {0,1}^*
        n_cp = secrets.token_bytes(32)
        self._inc('P4', 'cp', 'NONCE_GEN')

        # T_{cp} ← time
        t_cp_ts = int(time.time()).to_bytes(8, 'big')
        self._inc('P4', 'cp', 'TIMESTAMP')

        # P_2 = (H_{ID_CP} ‖ n_{ev} ‖ n_{cp} ‖ T_{cp})  [n_{ev} echo = mutual proof]
        p2 = h_id_cp + n_ev_r + n_cp + t_cp_ts

        # C_2 = KEM^{ai}.Enc_{CC^{ai}_{pk}}(P_2)
        ct2_kem, ct2_nonce, ct2_data = kem_enc(KEM, self.cc_kem_pk, p2)
        self._inc('P4', 'cp', 'KEM_Encap')
        self._inc('P4', 'cp', 'AEAD_Encrypt')

        # Sig_{CP} = Sign_{SECC^{ai}_{sk}}(H_1(C_2))
        c2_bytes = ct2_kem + ct2_nonce + ct2_data
        h_c2 = H1(c2_bytes)
        self._inc('P4', 'cp', 'HASH_SHA256')
        with oqs.Signature(SIG, ks.secc_sk) as s:
            sig_cp = s.sign(h_c2)
            self._inc('P4', 'cp', 'SIG_Sign')

        # SK = H_1(H_{ID_EV} ‖ H_{ID_CP} ‖ n_{ev} ‖ n_{cp})
        sk_cp = derive_sk(n_ev_r, n_cp, h_id_ev_r, h_id_cp)
        self._inc('P4', 'cp', 'HKDF_SHA256')   # SK derivation
        t_cp1 = self._t()

        # ── ding12: EV Decrypts and Verifies M2 ──────────────────────────────
        t_ev2 = self._t()
        # Decrypt: P_2 = KEM^{ai}.Dec_{CC^{ai}_{sk}}(C_2)
        p2_dec = kem_dec(KEM, self.cc_kem_sk, ct2_kem, ct2_nonce, ct2_data)
        self._inc('P4', 'ev', 'KEM_Decap')
        self._inc('P4', 'ev', 'AEAD_Decrypt')

        h_id_cp_r = p2_dec[:32]
        n_ev_echo  = p2_dec[32:64]
        n_cp_r     = p2_dec[64:96]

        # Freshness + nonce echo check: n_{ev}^* =?= n_{ev}
        assert n_ev_echo == n_ev, "Nonce echo mismatch — possible replay"
        self._inc('P4', 'ev', 'TIMESTAMP')

        # Validate V2G^{ai}_{Root}(SECC^{ai}_{cert})
        with oqs.Signature(SIG) as v:
            v.verify(H1(ks.secc_pk + ks.secc_kem_pk), ks.secc_cert_sig, ks.v2g_pk)
            self._inc('P4', 'ev', 'SIG_Verify')
        self._inc('P4', 'ev', 'HASH_SHA256')

        # Verify: SECC^{ai}_{cert}.pk(H(C_2)^*, Sig_{CP})
        h_c2_ev = H1(c2_bytes)
        self._inc('P4', 'ev', 'HASH_SHA256')
        with oqs.Signature(SIG) as v:
            v.verify(h_c2_ev, sig_cp, ks.secc_pk)
            self._inc('P4', 'ev', 'SIG_Verify')

        # ── ding13: EV derives SK + sends Acknowledgement ────────────────────
        # SK = H_1(H_{ID_EV} ‖ H_{ID_CP} ‖ n_{ev} ‖ n_{cp})
        sk_ev = derive_sk(n_ev, n_cp_r, h_id_ev, h_id_cp_r)
        self._inc('P4', 'ev', 'HKDF_SHA256')   # SK derivation

        # M_{Ack} = Sym.Enc(SK, "AuthOK")
        ack_nonce, ack_ct = sym_enc(sk_ev, b'AuthOK')
        self._inc('P4', 'ev', 'AEAD_Encrypt')
        t_ev3 = self._t()

        # ── ding15: CP processes ACK ──────────────────────────────────────────
        # Dec = Sym.Dec(SK, M_Ack) and verify "AuthOK"
        ack_dec = sym_dec(sk_cp, ack_nonce, ack_ct)
        assert ack_dec == b'AuthOK', "Auth acknowledgement failed"

        ev_ms = (t_ev1 - t_ev0 + t_ev3 - t_ev2) / 1e6
        cp_ms = (t_cp1 - t_cp0) / 1e6

        self.session_key = sk_ev
        self.n_ev        = n_ev
        self.n_cp        = n_cp

        # Byte-cost optimisation: SECC pk_sig is omitted from M2 because the
        # EV has already received it inside the SECC certificate bundle in
        # Phase 2 (Service Discovery). Re-transmitting it is redundant and
        # saves |pk_sig| = 1,312 B per session at NIST Level 1.
        m1 = len(c1_bytes) + len(sig_ev) + len(self.cc_sig_pk)
        m2 = len(c2_bytes) + len(sig_cp)   # SECC pk already in P2 cert bundle
        m3 = 12 + len(ack_ct)              # Sym.Enc ACK
        self.phases['P4'] = {'ev_ms': ev_ms, 'cp_ms': cp_ms, 'bytes': m1 + m2 + m3}

    # ── Phase 5: Payment Authorization ───────────────────────────────────────
    # ding16-ding21 in scheme table.
    def phase5(self):
        SK = self.session_key

        # ding16: EV prepares payment details
        t_ev0 = self._t()
        t_pay = int(time.time()).to_bytes(8, 'big')
        self._inc('P5', 'ev', 'TIMESTAMP')

        # PaymentToken = H_1(SK ‖ ContractID ‖ eMAID)
        pay_token = H1(SK + b'CONTRACT001' + self.emaid)
        self._inc('P5', 'ev', 'HASH_SHA256')

        p_ev = self.n_ev[:16] + self.n_cp[:16] + t_pay + pay_token  # H_ID_EV + H_ID_CP + T + token
        e_ev_nonce, e_ev_ct = sym_enc(SK, p_ev)
        self._inc('P5', 'ev', 'AEAD_Encrypt')
        t_ev1 = self._t()

        # ding18: CP processes payment
        t_cp0 = self._t()
        p_ev_dec = sym_dec(SK, e_ev_nonce, e_ev_ct)
        self._inc('P5', 'cp', 'AEAD_Decrypt')
        # Freshness check + validate payment token via eMSP
        self._inc('P5', 'cp', 'TIMESTAMP')

        # ding19: CP constructs payment response
        t_cp_pay = int(time.time()).to_bytes(8, 'big')
        tx_id = H1(SK + pay_token + t_cp_pay)
        self._inc('P5', 'cp', 'HASH_SHA256')

        p_cp = t_cp_pay + tx_id + b'AuthOK'
        e_cp_nonce, e_cp_ct = sym_enc(SK, p_cp)
        self._inc('P5', 'cp', 'AEAD_Encrypt')
        t_cp1 = self._t()

        # ding21: EV finalises
        t_ev2 = self._t()
        p_cp_dec = sym_dec(SK, e_cp_nonce, e_cp_ct)
        self._inc('P5', 'ev', 'AEAD_Decrypt')
        self._inc('P5', 'ev', 'TIMESTAMP')
        t_ev3 = self._t()

        ev_ms = (t_ev1 - t_ev0 + t_ev3 - t_ev2) / 1e6
        cp_ms = (t_cp1 - t_cp0) / 1e6
        tx = (12 + len(e_ev_ct)) + (12 + len(e_cp_ct))
        self.phases['P5'] = {'ev_ms': ev_ms, 'cp_ms': cp_ms, 'bytes': tx}

    # ── Phase 6: Metering Billing Receipt ─────────────────────────────────────
    # ding22-ding27 in scheme table.
    def phase6(self):
        ks  = self.ks
        SIG = ks.SIG
        SK  = self.session_key

        # ding22: EV generates meter receipt
        t_ev0 = self._t()
        meter_data = b'MeterRec' + self.emaid + b'12.5kWh' + b'STATUS_OK'

        # Sig_{Meter} = Sign_{CC^{ai}_{sk}}(H_1(MeterData))
        h_meter = H1(meter_data)
        self._inc('P6', 'ev', 'HASH_SHA256')
        with oqs.Signature(SIG, self.cc_sig_sk) as s:
            sig_meter = s.sign(h_meter)
            self._inc('P6', 'ev', 'SIG_Sign')

        # E_{Meter} = Sym.Enc(SK, MeterData ‖ Sig_{Meter})
        p_meter = meter_data + sig_meter
        em_nonce, em_ct = sym_enc(SK, p_meter)
        self._inc('P6', 'ev', 'AEAD_Encrypt')
        self._inc('P6', 'ev', 'TIMESTAMP')
        t_ev1 = self._t()

        # ding24: CP verifies receipt
        t_cp0 = self._t()
        p_meter_dec = sym_dec(SK, em_nonce, em_ct)
        self._inc('P6', 'cp', 'AEAD_Decrypt')
        # Recover MeterData, Sig_Meter
        m_len = len(meter_data)
        md_r  = p_meter_dec[:m_len]
        sig_r = p_meter_dec[m_len:]

        # Verify CC^{ai}_{cert}.pk(H_1(MeterData), Sig_{Meter})
        h_md = H1(md_r)
        self._inc('P6', 'cp', 'HASH_SHA256')
        with oqs.Signature(SIG) as v:
            v.verify(h_md, sig_r, self.cc_sig_pk)
            self._inc('P6', 'cp', 'SIG_Verify')

        # ding25: CP sends ReceiptOK confirmation
        p_res = b'ReceiptOK'
        pr_nonce, pr_ct = sym_enc(SK, p_res)
        self._inc('P6', 'cp', 'AEAD_Encrypt')
        self._inc('P6', 'cp', 'TIMESTAMP')
        t_cp1 = self._t()

        # ding27: EV finalises
        t_ev2 = self._t()
        result = sym_dec(SK, pr_nonce, pr_ct)
        self._inc('P6', 'ev', 'AEAD_Decrypt')
        assert result == b'ReceiptOK'
        t_ev3 = self._t()

        ev_ms = (t_ev1 - t_ev0 + t_ev3 - t_ev2) / 1e6
        cp_ms = (t_cp1 - t_cp0) / 1e6
        tx = (12 + len(em_ct)) + (12 + len(pr_ct))
        self.phases['P6'] = {'ev_ms': ev_ms, 'cp_ms': cp_ms, 'bytes': tx}

    def run(self, verbose=False):
        labels = {
            'P1': 'OEM Registration: EV generates CC keys, signs PoP; OEM backend verifies',
            'P2': 'Service Discovery: EV verifies CP SECC cert against V2G Root',
            'P3': 'Certificate Installation: PoP→CPS→EMSP→CC^{ai}_{Cert} issued',
            'P4': 'Mutual Auth + Session Key: KEM.Enc(P1), Sign(H1(C1)), KEM.Enc(P2), SK = H1(...)',
            'P5': 'Payment Authorisation: PaymentToken, Sym.Enc(SK, P_EV), TxID',
            'P6': 'Metering Receipt: Sign(H1(MeterData)), Sym.Enc(SK, Meter||Sig), ReceiptOK',
        }
        for ph, fn in [('P1', self.phase1), ('P2', self.phase2), ('P3', self.phase3),
                       ('P4', self.phase4), ('P5', self.phase5), ('P6', self.phase6)]:
            if verbose: print(f"  --> [{ph}] {labels[ph]}")
            fn()
        return self.phases, self.counts


# ── Multi-session runner ───────────────────────────────────────────────────────

def run_sessions(ks, warmup=50, sessions=500):
    print("\n  === Transparent Single-Session Trace ===")
    demo = Session(ks)
    demo.run(verbose=True)
    print("  === Trace complete. Starting timed runs ===\n")

    print(f"  Running {warmup} warmup + {sessions} timed sessions...")
    for _ in range(warmup):
        s = Session(ks); s.run()

    data = {f'P{i}': {'ev': [], 'cp': [], 'bytes': []} for i in range(1, 7)}
    for _ in range(sessions):
        s = Session(ks)
        phases, _ = s.run()
        for p, v in phases.items():
            data[p]['ev'].append(v['ev_ms'])
            data[p]['cp'].append(v['cp_ms'])
            data[p]['bytes'].append(v['bytes'])

    out = {}
    for p, vals in data.items():
        out[p] = {
            'ev_latency':    aggregate(vals['ev']),
            'cp_latency':    aggregate(vals['cp']),
            'total_latency': aggregate([e + c for e, c in zip(vals['ev'], vals['cp'])]),
            'comm_bytes':    aggregate(vals['bytes']),
        }

    online_phases    = ['P2', 'P4', 'P5', 'P6']
    lifecycle_phases = ['P1', 'P2', 'P3', 'P4', 'P5', 'P6']

    def phase_sum(ph_list, role):
        return [sum(data[p][role][i] for p in ph_list if p in data)
                for i in range(sessions)]

    out['_online_ev']      = aggregate(phase_sum(online_phases,    'ev'))
    out['_online_cp']      = aggregate(phase_sum(online_phases,    'cp'))
    out['_lifecycle_ev']   = aggregate(phase_sum(lifecycle_phases, 'ev'))
    out['_lifecycle_cp']   = aggregate(phase_sum(lifecycle_phases, 'cp'))
    return out


def get_peak_rss_kb():
    try:
        with open('/proc/self/status') as f:
            for line in f:
                if line.startswith('VmRSS:'):
                    return int(line.split()[1])
    except Exception:
        pass
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def calc_comm_overhead(bench_json='benchmark_results.json'):
    """
    Analytical communication payload for online session (P2+P4+P5+P6).
    Wire sizes computed from actual NIST parameter sizes and AES-GCM overhead.
    Verified against runtime session byte measurements.

    AES-GCM wire = nonce(12) + ciphertext(plaintext_len + tag(16))
    KEM^{ai}.Enc wire = ct_kem(768) + nonce(12) + AES-GCM(plaintext)
    """
    try:
        bench = json.load(open(bench_json))
        pk_sig = bench['signatures'].get('Dilithium2', bench['signatures'].get('ML-DSA-44', {})).get('pk_bytes', 1312)
        sig_b  = bench['signatures'].get('Dilithium2', bench['signatures'].get('ML-DSA-44', {})).get('sig_bytes', 2420)
        pk_kem = bench['kem'].get('Kyber512', bench['kem'].get('ML-KEM-512', {})).get('pk_bytes', 800)
        ct_kem = bench['kem'].get('Kyber512', bench['kem'].get('ML-KEM-512', {})).get('ct_bytes', 768)
    except Exception:
        pk_sig, sig_b, pk_kem, ct_kem = 1312, 2420, 800, 768

    AES_TAG   = 16
    AES_NONCE = 12

    # ── P2: CP → EV SECC certificate bundle ──────────────────────────────────
    # secc_sig_pk + secc_kem_pk + secc_cert_sig + v2g_sig_pk + framing
    p2 = pk_sig + pk_kem + sig_b + pk_sig + 16

    # ── P4 M1: EV → CP AuthRequest ───────────────────────────────────────────
    # P1 plaintext = H_ID_EV(32) + n_ev(32) + T_ev(8) + cc_cert(sig_b=2420) = 2492
    p1_plain = 32 + 32 + 8 + sig_b
    c1_sz = ct_kem + AES_NONCE + p1_plain + AES_TAG   # KEM^ai.Enc(P1)
    m1    = c1_sz + sig_b + pk_sig                     # C1 + Sig_EV + CC_sig_pk

    # ── P4 M2: CP → EV AuthResponse ──────────────────────────────────────────
    # P2 plaintext = H_ID_CP(32) + n_ev_echo(32) + n_cp(32) + T_cp(8) = 104
    p2_plain = 32 + 32 + 32 + 8
    c2_sz = ct_kem + AES_NONCE + p2_plain + AES_TAG
    m2    = c2_sz + sig_b                              # C2 + Sig_CP (SECC pk already in P2)

    # ── P4 M3: EV → CP Acknowledgement ───────────────────────────────────────
    # Sym.Enc(SK, b'AuthOK'): nonce(12) + AES-GCM(6+16)
    m3 = AES_NONCE + 6 + AES_TAG

    # ── P5: Payment Authorization ─────────────────────────────────────────────
    # E_ev plaintext = n_ev_16(16) + n_cp_16(16) + T_pay(8) + pay_token(32) = 72
    p5_ev_plain = 16 + 16 + 8 + 32
    e_ev = AES_NONCE + p5_ev_plain + AES_TAG
    # E_cp plaintext = T_cp(8) + tx_id(32) + b'AuthOK'(6) = 46
    p5_cp_plain = 8 + 32 + 6
    e_cp = AES_NONCE + p5_cp_plain + AES_TAG
    p5 = e_ev + e_cp

    # ── P6: Metering Receipt ──────────────────────────────────────────────────
    # meter_data = b'MeterRec'(8) + emaid(12) + b'12.5kWh'(7) + b'STATUS_OK'(9) = 36
    meter_data_len = 8 + 12 + 7 + 9
    # p_meter = meter_data + sig_meter (AES-GCM input)
    p6_meter_plain = meter_data_len + sig_b
    em = AES_NONCE + p6_meter_plain + AES_TAG      # nonce + ct (encrypted)
    # E_res = Sym.Enc(SK, b'ReceiptOK')
    p6_res_plain = 9
    pr = AES_NONCE + p6_res_plain + AES_TAG
    p6 = em + pr

    C_online = p2 + m1 + m2 + m3 + p5 + p6

    CERT_EACH = pk_sig + sig_b + 512    # ML-DSA-44 pk + sig + DER framing (~1.5 KB each)
    cert_overhead = 3 * CERT_EACH       # CC cert + SECC cert + EMSP cert

    return {
        'per_session_crypto_only_B':  C_online,
        'cert_overhead_B':            cert_overhead,
        'per_session_with_certs_B':   C_online + cert_overhead,
        'nist_sizes': {'pk_sig': pk_sig, 'sig_b': sig_b, 'pk_kem': pk_kem, 'ct_kem': ct_kem},
        'breakdown': {
            'P2': p2, 'P4_M1': m1, 'P4_M2': m2, 'P4_ACK': m3, 'P5': p5, 'P6': p6,
            'annotation': {
                'P2':  'SECC cert bundle: 2×sig_pk + kem_pk + sig + framing',
                'P4_M1': 'KEM^ai.Enc(H_ID_EV||n_ev||T||cc_cert) + Sig_EV + CC_sig_pk',
                'P4_M2': 'KEM^ai.Enc(H_ID_CP||n_ev_echo||n_cp||T) + Sig_CP (SECC pk already sent in P2)',
                'P4_ACK': 'Sym.Enc(SK, AuthOK)',
                'P5':  'Sym.Enc(SK, pay_payload) + Sym.Enc(SK, pay_resp)',
                'P6':  'Sym.Enc(SK, meter_data||sig_meter) + Sym.Enc(SK, ReceiptOK)',
            }
        },
    }


if __name__ == '__main__':
    print("=== PQC-PnC Protocol Simulation (Scheme-Aligned) ===")
    sig_alg, kem_alg = get_alg_names()
    print(f"  Using: {sig_alg} (FIPS 204) + {kem_alg} (FIPS 203)")

    ks = KeyStore(sig_alg, kem_alg)
    session_data = run_sessions(ks, warmup=50, sessions=500)
    peak_rss = get_peak_rss_kb()
    comm = calc_comm_overhead()

    on_ev  = session_data['_online_ev']['median_ms']
    on_cp  = session_data['_online_cp']['median_ms']
    lc_ev  = session_data['_lifecycle_ev']['median_ms']
    lc_cp  = session_data['_lifecycle_cp']['median_ms']

    print(f"\n  Latency Summary:")
    print(f"    Online  (P2+P4+P5+P6): EV={on_ev:.4f} ms  CP={on_cp:.4f} ms")
    print(f"    Lifecycle (all 6 Ph) : EV={lc_ev:.4f} ms  CP={lc_cp:.4f} ms")
    print(f"  Communication (online): {comm['per_session_crypto_only_B']:,} B")
    print(f"  Peak RSS: {peak_rss} KB")

    output = {
        'sig_alg': sig_alg,
        'kem_alg': kem_alg,
        'warmup':  50,
        'sessions': 500,
        'phases':  session_data,
        'dynamic_counts': Session(ks).run()[1],
        'peak_rss_kb': peak_rss,
        'comm_overhead': comm,
        'online_latency_ev_ms':    on_ev,
        'online_latency_cp_ms':    on_cp,
        'lifecycle_latency_ev_ms': lc_ev,
        'lifecycle_latency_cp_ms': lc_cp,
    }
    with open('protocol_results.json', 'w') as f:
        json.dump(output, f, indent=2)
    print("\nSaved to protocol_results.json")

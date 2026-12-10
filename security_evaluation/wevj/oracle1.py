#!/usr/bin/env python3
# Proof-goal oracle for PQC_PnC_WEVJ.spthy, first ranking (secrecy and agreement lemmas of
# installation, forward secrecy, non-repudiation of metering). Tamarin calls it with the lemma name
# as argument and the open goals on stdin as "<index>: <goal>" lines; the oracle prints goal
# indices, most urgent first. Ranking changes only the order of the search, so it cannot make a
# false lemma verify.
#  -3  a case split taken from a proved [reuse] lemma (it names a Running/Commit event or
#      adversary knowledge of a key)
#  -2  the adversary deriving the session key; in a secrecy lemma, also the secret it is about
#      (a derived key or token, or a session nonce)
#  -1  in a secrecy lemma, adversary knowledge of a long-term private key
#   0  protocol state facts and secure-channel inputs (unfold the protocol's structure)
#   1  a signature under a key that decides authentication (OEM provisioning, EV contract, SECC,
#      backend): its origin is the honest signer, which closes the case, or a revealed key
#   2  adversary knowledge of a long-term private key (only a reveal rule produces one)
#   3  adversary knowledge of an encrypted payload or of another signature
#   4  disjunctions introduced by restrictions
#   5  adversary knowledge of other fresh values (eMAID, nonces, readings, timestamps)
#   6  a certificate-authority signature over a certificate body (rarely decisive, many sources)
#   7  everything else (public values, hashes, tuples)
# The authentication lemmas of the session (AUTH_SESSION below) are ranked by rank_auth: the goals
# that decide them come first (the key-confirmation message, the CP's signature over M2, the session
# key, the private keys of the session's parties and the reveals naming them), then the state facts
# of the session, the M1 exchange and the root signature over an SECC certificate; goals of
# certificate installation and registration come after those. The two CP-side lemmas
# (AUTH_CP) are ranked by rank_auth_cp, since the CP may have accepted a contract key that was
# installed for someone else: adversary knowledge of any private key first, then the session's
# state facts and messages, the signatures that decide where a contract certificate comes from, and
# the state facts of installation; registration comes last.
import re, sys

goals = []
for ln in sys.stdin.buffer.read().decode('utf-8', 'replace').splitlines():
    m = re.match(r'^(\d+):\s*(.*)$', ln)
    if m: goals.append((int(m.group(1)), m.group(2)))

KEYEND = r'(\.\d+)?\s*\)\s*\)\s*@'
STATE = re.compile(r'^\s*!?[A-Z][A-Za-z0-9_]*\(.*▶')
DECISIVE = re.compile(r'!KU\(\s*pqc_sign\(.*~(pc_priv|cc_sig_priv|secc_sig_priv|cps_ca_priv)' + KEYEND)
CASIG = re.compile(r'!KU\(\s*pqc_sign\(.*~(v2g_ca_priv|emsp_ca_priv|oem_ca_priv)' + KEYEND)
PRIVKEY = re.compile(r'!KU\(\s*~[A-Za-z_]*priv')
CRYPTO = re.compile(r'!KU\(\s*(pqc_sign|senc|kem_enc)\(')
FRESH = re.compile(r'!KU\(\s*~')

LEMMA = sys.argv[1] if len(sys.argv) > 1 else ''
SECRECY = re.search(r'secrecy|privacy|forward|strong', LEMMA)
SECRET = re.compile(r'!KU\(\s*(kdf\(|h1\(<|~n_)')

def rank(g):
    if '∥' in g and re.search(r'(Running|Commit)_|!KU\(', g): return -3
    if re.search(r'!KU\(\s*kdf\(', g): return -2
    if SECRECY and SECRET.search(g): return -2
    if SECRECY and PRIVKEY.search(g): return -1
    if STATE.search(g) and not g.lstrip().startswith('!KU'): return 0
    if DECISIVE.search(g): return 1
    if PRIVKEY.search(g): return 2
    if CASIG.search(g): return 6
    if CRYPTO.search(g): return 3
    if '∥' in g: return 4
    if FRESH.search(g): return 5
    return 7

AUTH_SESSION = {'auth_inj_agreement_auth_EV'}
AUTH_CP = {'auth_non_inj_agreement_auth_CP', 'auth_inj_agreement_auth_CP'}
INSTALL = re.compile(r"'P_inst|CertInstallReq_Backend|CertInstallRes_Backend|'RegisterReq'|!EMSP_Contract|!EV_Prov_"
                     r"|!CPS_|!OEM_|!EMSP_|EV_State_Install|!KU\(\s*~(pc_priv|cps_ca_priv|cps_kem_priv|oem_ca_priv|emsp_ca_priv)")
SESSION_MSG = re.compile(r"!KU\(\s*(senc\(\s*kdf\(|pqc_sign\(Dilithium,\s*h1\(kem_enc\(Kyber,[^<]*<\s*'P2'.*~secc_sig_priv" + KEYEND + ")")
SESSION_KEY = re.compile(r'!KU\(\s*~(secc_sig_priv|secc_kem_priv|cc_sig_priv|cc_kem_priv|v2g_ca_priv)(\.\d+)?\s*\)\s*@')
M1 = re.compile(r"!KU\(\s*(kem_enc|pqc_sign)\(.*'P1'")
SECC_CA = re.compile(r"!KU\(\s*pqc_sign\(Dilithium,\s*<\s*'SECC_cert'")
SECC_CA_KEY = re.compile(r"!KU\(\s*pqc_sign\(Dilithium,\s*<\s*'SECC_cert'.*~v2g_ca_priv" + KEYEND)

def rank_auth(g):
    if '∥' in g and re.search(r'(Running|Commit)_|!KU\(', g): return -3
    if re.search(r'!KU\(\s*kdf\(', g): return -2
    if SESSION_KEY.search(g) or re.match(r'\s*(KeyReveal|Honest)\(', g): return -1
    if INSTALL.search(g): return 6
    if STATE.search(g) and not g.lstrip().startswith('!KU'): return 0
    if SESSION_MSG.search(g): return 1
    if M1.search(g) or SECC_CA_KEY.search(g): return 2
    if SECC_CA.search(g): return 7
    if PRIVKEY.search(g): return 3
    if CRYPTO.search(g): return 4
    if '∥' in g or FRESH.search(g): return 5
    return 8

REGISTER = re.compile(r"'RegisterReq'|!EV_Prov_Credentials|!OEM_")

ANYKEY = re.compile(r'!KU\(\s*~[A-Za-z_]*priv(\.\d+)?\s*\)\s*@')
CONTRACT_CA = re.compile(r'!KU\(\s*pqc_sign\(.*~emsp_ca_priv' + KEYEND)

def rank_auth_cp(g):
    if '∥' in g and re.search(r'(Running|Commit)_|!KU\(', g): return -3
    if re.search(r'!KU\(\s*kdf\(', g): return -2
    if ANYKEY.search(g) or re.match(r'\s*(KeyReveal|Honest)\(', g): return -1
    if REGISTER.search(g): return 8
    if STATE.search(g) and not g.lstrip().startswith('!KU'): return 4 if INSTALL.search(g) else 0
    if SESSION_MSG.search(g): return 1
    if M1.search(g) or SECC_CA_KEY.search(g) or CONTRACT_CA.search(g): return 2
    if DECISIVE.search(g): return 3
    if SECC_CA.search(g): return 7
    if CRYPTO.search(g): return 5
    if '∥' in g or FRESH.search(g): return 6
    return 9

if LEMMA in AUTH_SESSION: rank = rank_auth
if LEMMA in AUTH_CP: rank = rank_auth_cp

for idx, g in sorted(goals, key=lambda x: (rank(x[1]), x[0])):
    print(idx)

#!/usr/bin/env python3
# Tamarin proof-goal oracle for PQC_PnC_WEVJ.spthy.
# Tamarin calls it with the lemma name as argument and the open goals on stdin as "<index>: <goal>"
# lines; the oracle prints goal indices, most urgent first. Ranking changes only the order of the
# search, so it cannot make a false lemma verify.
#  -3  a case split taken from a proved [reuse] lemma: it settles the case at once
# -2.5 an action atom of the lemma (SessionKey, Commit_*, Running_*, KeyReveal, Honest, ...)
#  -2  the adversary deriving the session key (and, in a secrecy lemma, the secret it is about)
#  -1  in a secrecy lemma, adversary knowledge of a long-term private key
#   0  protocol state facts and secure-channel inputs (unfold the protocol's structure)
#   1  a signature under a key that decides authentication (OEM provisioning, EV contract, SECC,
#      backend): its origin is the honest signer, which closes the case, or a revealed key
#   2  adversary knowledge of a long-term private key (only a reveal rule produces one)
#   3  adversary knowledge of any other signature
#   4  disjunctions introduced by restrictions
#   5  adversary knowledge of other fresh values (eMAID, nonces, readings, timestamps)
#   6  delivery of an encrypted payload, and certificate-authority signatures over certificate
#      bodies: needed only to show a message can reach its receiver, rarely decisive, many sources
#   7  everything else (public values, hashes, tuples)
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
SIG = re.compile(r'!KU\(\s*pqc_sign\(')
DELIVERY = re.compile(r'!KU\(\s*(senc|kem_enc)\(')
FRESH = re.compile(r'!KU\(\s*~')
# a reused lemma's conclusion names a Running/Commit event, adversary knowledge of a key, or the
# session key's secrecy
REUSE_SPLIT = re.compile(r'(Running|Commit)_|!KU\(|K\(\s*kdf\(')

LEMMA = sys.argv[1] if len(sys.argv) > 1 else ''
SECRECY = re.search(r'secrecy|privacy|forward|strong', LEMMA)
# in a secrecy lemma, the secret itself: a derived key or token, or a session nonce
SECRET = re.compile(r'!KU\(\s*(kdf\(|h1\(<|~n_)')
# the identifier a privacy lemma is about
TARGET = re.compile(r'!KU\(\s*~emaid') if 'emaid' in LEMMA else re.compile(r'!KU\(\s*~pc_?id') if 'pcid' in LEMMA else None

# an action atom of the lemma (SessionKey, Commit_*, Running_*, KeyReveal, Honest, ...): solving it
# fixes which protocol step the formula is about, which narrows every case that follows
ACTION = re.compile(r'^\s*[A-Za-z][A-Za-z0-9_]*\(.*\)\s*@\s*#')

def rank(g):
    if '∥' in g and REUSE_SPLIT.search(g): return -3
    if ACTION.search(g): return -2.5
    if SECRECY and (SECRET.search(g) or (TARGET and TARGET.search(g))): return -2
    if re.search(r'!KU\(\s*kdf\(', g): return -2
    if SECRECY and PRIVKEY.search(g): return -1
    if STATE.search(g) and not g.lstrip().startswith('!KU'): return 0
    if DECISIVE.search(g): return 1
    if PRIVKEY.search(g): return 2
    if CASIG.search(g) or DELIVERY.search(g): return 6
    if SIG.search(g): return 3
    if '∥' in g: return 4
    if FRESH.search(g): return 5
    return 7

for idx, g in sorted(goals, key=lambda x: (rank(x[1]), x[0])):
    print(idx)

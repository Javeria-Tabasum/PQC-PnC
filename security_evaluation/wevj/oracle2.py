#!/usr/bin/env python3
# Proof-goal oracle, variant for session-phase lemmas (payment, power delivery, metering,
# key confirmation). Tamarin calls it with the lemma name as argument and the open goals on stdin
# as "<index>: <goal>" lines; the oracle prints goal indices, most urgent first. Ranking changes
# only the order of the search, so it cannot make a false lemma verify.
#  -3  a case split taken from a proved [reuse] lemma
# -2.5 an action atom of the lemma (Commit_*, Running_*, SessionKey, KeyReveal, Honest, ...)
#  -2  the adversary deriving a session key: a reused secrecy lemma closes the case
#   0  linear protocol state facts (one session's steps)
#  0.5 origin of a message encrypted under a session key
#   1  a signature under a key that decides authentication
#   2  adversary knowledge of a long-term private key
#   3  adversary knowledge of any other signature
#   4  disjunctions introduced by restrictions
#   5  adversary knowledge of other fresh values
#   6  delivery of a KEM ciphertext, certificate-authority signatures over certificate bodies
#  6.5 long-lived facts (credentials, identities, certificates, key stores): where a credential
#      came from matters only if a case cannot be closed otherwise
#   7  everything else
import re, sys

goals = []
for ln in sys.stdin.buffer.read().decode('utf-8', 'replace').splitlines():
    m = re.match(r'^(\d+):\s*(.*)$', ln)
    if m: goals.append((int(m.group(1)), m.group(2)))

KEYEND = r'(\.\d+)?\s*\)\s*\)\s*@'
STATE = re.compile(r'^\s*!?[A-Z][A-Za-z0-9_]*\(.*▶')
PERSIST = re.compile(r'^\s*![A-Z][A-Za-z0-9_]*\(.*▶')
DECISIVE = re.compile(r'!KU\(\s*pqc_sign\(.*~(pc_priv|cc_sig_priv|secc_sig_priv|cps_ca_priv)' + KEYEND)
CASIG = re.compile(r'!KU\(\s*pqc_sign\(.*~(v2g_ca_priv|emsp_ca_priv|oem_ca_priv)' + KEYEND)
PRIVKEY = re.compile(r'!KU\(\s*~[A-Za-z_]*priv')
SIG = re.compile(r'!KU\(\s*pqc_sign\(')
SENC = re.compile(r'!KU\(\s*senc\(')
KEMENC = re.compile(r'!KU\(\s*kem_enc\(')
FRESH = re.compile(r'!KU\(\s*~')
REUSE_SPLIT = re.compile(r'(Running|Commit)_|!KU\(|K\(\s*kdf\(')
ACTION = re.compile(r'^\s*[A-Za-z][A-Za-z0-9_]*\(.*\)\s*@\s*#')

def rank(g):
    if '∥' in g and REUSE_SPLIT.search(g): return -3
    if ACTION.search(g): return -2.5
    if re.search(r'!KU\(\s*kdf\(', g): return -2
    if STATE.search(g) and not g.lstrip().startswith('!KU'):
        return 6.5 if PERSIST.search(g) else 0
    if SENC.search(g): return 0.5
    if DECISIVE.search(g): return 1
    if PRIVKEY.search(g): return 2
    if CASIG.search(g) or KEMENC.search(g): return 6
    if SIG.search(g): return 3
    if '∥' in g: return 4
    if FRESH.search(g): return 5
    return 7

for idx, g in sorted(goals, key=lambda x: (rank(x[1]), x[0])):
    print(idx)

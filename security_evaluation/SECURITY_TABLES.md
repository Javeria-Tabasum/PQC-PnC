# Security analysis tables

Tables of the security analysis in the WEVJ article (Section 6), reproduced here with their notes. The per-lemma verdicts behind them are in `security_evaluation/wevj/results/summary.tsv`, and the screenshots in `security_evaluation/wevj/screenshots/`.

## Size of the Tamarin model and proof effort

Size of the Tamarin model and proof effort (release wevj-r1).

| Item | Value |
|---|---|
| Model file | 1546 lines; 62 rules, 5 restrictions |
| Function symbols and equations | 21 symbols (constants included); 5 equations |
| Lemmas | 73: 51 all-traces, 22 exists-trace |
| Lemmas verified | 73 of 73 |
| Proof steps | 4514 in total; median 24, largest 885 (revocation enforcement) |
| Proof time (wall clock) | 7.1 h in total; median 257 s, longest 1481 s (complete ISO 15118 session) |
| Goal orderings used | default ranking (38 lemmas), proof-goal oracles (35 lemmas) |
| Platform | Tamarin 1.11.0, Maude 3.4, Linux, 4-core virtual machine |

Times are wall-clock seconds with two to four proofs sharing the machine. The verdict, step count, time, and goal ordering of each lemma, the log of each proof, and terminal screenshots of the runs are in the repository.  

## Lemma groups

Tamarin lemma groups: what they prove, the attacks they exclude, and verification outcome.

| Group (type) | What the lemmas prove | Attacks excluded | Verified |
|---|---|---|---|
| I. Reachability (exists) | Each step of the certificate-installation chain can be completed by honest parties | Vacuous model | 7/7 |
| II. Correctness (exists) | Each phase, a complete ISO 15118 session, and a second authentication with the same installed certificate complete with no key revealed | Vacuous model, unusable protocol | 15/15 |
| III. Agreement (all) | Weak, non-injective, and injective agreement for installation, authentication, registration, payment, metering, and power delivery | Impersonation, MITM, rogue installation, replay, reflection | 15/15 |
| IV. Secrecy (all) | Secrecy of session keys and payment data; distinct sessions derive distinct keys; a session key stays secret after a later signing-key reveal | Eavesdropping, key compromise | 6/6 |
| V. Replay and freshness (all) | Uniqueness of nonces, SessionIDs, and installation timestamps; each authentication and metering record is accepted once | Replay, relay | 7/7 |
| VI. Integrity and non-repudiation (all) | Metering records, payment receipts, and contract certificates come from their claimed signer; transaction identifiers are unique | Metering fraud, billing manipulation, authorization transplant | 7/7 |
| VII. Privacy (all)^1 | Secrecy of the eMAID and of the registration identifier | Identifier exposure to observers | 3/3 |
| VIII. Enforcement (all) | No revoked algorithm or certificate is accepted after revocation; algorithm synchronization at installation; power only after authorization in the same session | Downgrade, use of revoked credentials, charging without authorization | 6/6 |
| IX. Temporal ordering (all) | Installation precedes authentication, authentication precedes payment, payment precedes metering | Skipped or reordered phases | 3/3 |
| X. Supporting (all) | Typing of decrypted values; secrecy of the session nonces; session-key secrecy in adversary-knowledge form | Used by the proofs above | 4/4 |

exists = exists-trace; all = all-traces. Verified: lemmas verified on the released model over the group's size. ^1 Confidentiality only; cross-session unlinkability is an observational-equivalence property and is not claimed.  

## Requirements, attacks countered, and enforcing mechanisms

Security requirements, attacks countered, and enforcing mechanisms.

| Requirement | Attack countered | Enforcing mechanism | Security guarantee | Lemmas^1 |
|---|---|---|---|---|
| R1 Mutual auth. | Impersonation, MITM, reflection, rogue certificate installation | Unforgeable ML-DSA signatures + bilateral nonce challenge | Injective agreement (both directions) | III |
| R2 Freshness | Replay of stale messages | Fresh nonces + bounded timestamps | Nonce/timestamp uniqueness | V |
| R3 Transcript binding | Transcript splicing | All session values bound in one transcript | Agreement + binding | III, V |
| R4 Key secrecy | Eavesdropping, key compromise | KEM-established SK over bilateral nonces | Secrecy (fwd. under signing-key loss) | IV |
| R5 Authorization integrity | Billing manipulation, auth. transplant, reordered phases | TxID bound to session and authorization context | Origin + temporal ordering | VI, VIII, IX |
| R6 Replay/relay | Replay, relay | Nonce/session-ID uniqueness + injectivity | Agreement + freshness | III, V |
| R7 Identifier confidentiality | eMAID exposure to observers | Hashed identity on the wire; eMAID only inside protected payloads | Confidentiality vs. network observer | VII |
| R8 Non-repudiation | Metering fraud | ML-DSA-signed metering receipt | Integrity/origin | VI |
| R9 Downgrade resistance | Downgrade/ substitution, revoked algorithm or certificate | Suite fixed at negotiation; every later object validated against session state | Suite integrity, given negotiation integrity | VIII |
| R10 Fail-secure | State confusion, DoS amplification | Fail-closed abort + state erasure | By construction | – |

^1 Lemma groups (table above) whose lemmas state the guarantee. R10 is not a trace property; it holds by construction.  

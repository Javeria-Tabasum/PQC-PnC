# PQC-PnC Tamarin model (WEVJ release)

`PQC_PnC_WEVJ.spthy` is the Tamarin model described in Section 6 of the WEVJ article. It models the
protocol of Section 5 inside the ISO 15118 message sequence:

SupportedAppProtocol -> SessionSetup (the SECC assigns the SessionID carried in every later header)
-> ServiceDetail -> certificate installation -> mutual authentication and key establishment
(M1, M2, M3) -> PaymentDetails -> PowerDelivery -> ChargingStatus -> MeteringReceipt -> SessionStop.

Each role advances through linear state facts, so no step can be skipped, repeated or reordered.
The model enforces the checks of Section 5.6: replay caches for the EV nonce (CP) and the
installation timestamp (backend), the match between the hashed identity and the certified eMAID,
revocation of contract and SECC certificates, and algorithm revocation at every issuing, accepting
and settling step. The certificate installation request carries the ISO 15118-2 OEM provisioning
signature, which the eMSP verifies against the provisioning certificate enrolled with the contract.

Size: 62 rules, 5 restrictions, 73 lemmas (51 `all-traces`, 22 `exists-trace`).

`wellformedness.txt` is Tamarin's output for this file without `--prove`, with the
message-derivation check allowed to run to the end (`--derivcheck-timeout=3600`; it took 22 s on
an idle machine). Every check passes except the message-derivation check, which reports that in
ten rules the private key under a checked signature cannot be derived from the rule's premises.
This is how the model writes signature verification: a rule accepts `pqc_sign(Dilithium, m, k)`
only together with the verification key `pqc_pk(Dilithium, k)` it trusts, which accepts exactly
the signatures the verification equation accepts. In those rules the key occurs only inside that
signature and that public key (and in the `SigUsed` action read by lemmas); no rule outputs it,
stores it on its own, or signs with it. The proof logs end with "Derivation checks timed out":
under Tamarin's default limit of 5 s the check did not finish while several proofs shared the
machine.

## Lemmas

- `typing` (sources lemma, smart ranking `heuristic=S`) types the values a role recovers from a
  decrypted payload.
- `secrecy_nonce_cp`, `secrecy_nonce_ev`, `secrecy_session_key`,
  `auth_non_inj_agreement_install_CPS` and `secrecy_session_key_ku` are `[reuse]` lemmas: proved
  like every other lemma and then used as established facts in the proofs of the lemmas that
  follow them in the file.
- `secrecy_session_key` states session-key secrecy with the adversary's send action `K(sk)`;
  `secrecy_session_key_ku` states it with the adversary's knowledge `!KU(sk)`, the form a proof
  about a message encrypted under the session key can use. It follows from `secrecy_session_key`
  (a key the adversary knows it can also send) and is proved on its own like the others. It is
  placed after the lemmas whose proofs did not need it, so their proof context is the same as in
  the 72-lemma version of this file.
- 22 `exists-trace` lemmas (reachability and correctness) show that every phase and the full ISO
  15118 session can complete with no key compromised.
- The remaining `all-traces` lemmas state the security claims: agreement (installation,
  authentication, payment, metering, power delivery), secrecy, replay and freshness, integrity and
  non-repudiation, identifier confidentiality, revocation enforcement, and temporal ordering.

## Proving

Tamarin Prover 1.11.0 with Maude 3.4. Every lemma is proved by its own invocation; the open-chain
bound is raised so that precomputation completes. Reachability and correctness lemmas use the
default ranking, which the model declares (`heuristic: I`); `typing` declares its own (`heuristic=S`):

```bash
tamarin-prover -c=20 --prove=<lemma> PQC_PnC_WEVJ.spthy +RTS -M5G -N1 -RTS
```

Some `exists-trace` lemmas need a long witness trace. For them the search runs with a depth bound,
`--bound=150`, which stops Tamarin from following any branch deeper than 150 steps. The bound cannot
turn a missing trace into a found one: a lemma reported as verified this way has a trace that
Tamarin found. The ordering column of `results/summary.tsv` shows the bound where one was used.

A security lemma is proved under one of four goal orderings: the default ranking (command above),
or one of the three proof-goal oracles in this folder:

```bash
# oracle.py: secrecy and agreement lemmas of installation and authentication
tamarin-prover -c=20 --quiet --heuristic=o --oraclename=./oracle.py --prove=<lemma> PQC_PnC_WEVJ.spthy +RTS -M5G -N1 -RTS
# oracle1.py: the first ranking of the same kind, without the rules of oracle.py for the lemma's own
# events and for encrypted payloads; the authentication lemmas between EV and CP have rankings of
# their own in it (see its header)
tamarin-prover -c=20 --quiet --heuristic=o --oraclename=./oracle1.py --prove=<lemma> PQC_PnC_WEVJ.spthy +RTS -M5G -N1 -RTS
# oracle2.py: lemmas of the session phases (payment, power delivery, metering, key confirmation)
tamarin-prover -c=20 --quiet --heuristic=o --oraclename=./oracle2.py --prove=<lemma> PQC_PnC_WEVJ.spthy +RTS -M5G -N1 -RTS
```

An oracle only orders the proof goals Tamarin offers; it creates none, and it cannot make a false
lemma verify. `prove_all.sh` runs a list of lemmas this way, one Tamarin process per lemma, and
records for each the verdict Tamarin itself prints for that lemma in its `summary of summaries`,
with the flags used:

```bash
TFLAGS="-c=20" ./prove_all.sh PQC_PnC_WEVJ.spthy results 0 1 <lemmas>
TFLAGS="-c=20 --quiet --heuristic=o --oraclename=./oracle2.py" ./prove_all.sh PQC_PnC_WEVJ.spthy results 1200 2 <lemmas>
```

## Screenshots

`screenshots/` holds terminal screenshots taken on the machine that ran the proofs. Each was taken
by typing the commands shown in it into a bash shell in this folder.

- `lemmas/<lemma>.png`, one per lemma: the lemma's row of `results/summary.tsv`, and the lines of
  its log that name the analyzed file, the processing time and Tamarin's verdict for the lemma.
- `00_toolchain.png`: the Tamarin and Maude versions, the checksum of `PQC_PnC_WEVJ.spthy` and its
  number of lemmas.
- `01_results_table.png`: the whole of `results/summary.tsv`.
- `02_verdict_count.png`: the number of lemmas per verdict, and the number of logs.
- `03_wellformedness.png`: the well-formedness section of `wellformedness.txt`.

The tables and figures of the article are in `../SECURITY_TABLES.md`,
`../../performance_evaluation/RESULTS.md` and `../../figures/`.

## Verdicts

`results/summary.tsv` has one row per lemma: its kind, its group in the verdict table of the
article (I to X), Tamarin's verdict, the proof steps, the wall-clock seconds (on a 4-core virtual
machine running two to four proofs at a time), and the goal ordering used. `results/logs/` holds
Tamarin's output for each verified lemma. A lemma is reported as verified only when Tamarin's own
summary line for that lemma says `verified`. For a lemma proved with an oracle, the oracle in this
folder gives, for every oracle call recorded in its log, the answer recorded there.

Eight lemmas were restated after most proofs had run. The rules, the restrictions and the other
lemmas are unchanged, and none of the eight is reused, so no other proof depends on them.

- `auth_inj_agreement_registration`: the uniqueness clause read
  `¬(∃ pcid2 #i2. EV_Register_Complete(pcid2) @ #i2 ∧ ¬(#i2 = #i))`, which forbids a second
  registration of any EV, and Tamarin falsified it. It now reads
  `¬(∃ #i2. EV_Register_Complete(pcid) @ #i2 ∧ ¬(#i2 = #i))`, the uniqueness clause of injective
  agreement.
- `auth_inj_agreement_install_CPS`, `freshness_timestamp_install` and
  `security_revocation_enforcement`: `CPS_CertInstallRes2` matches the eMSP's reply to a stored
  request by the contract keys alone. An adversary holding a revealed contract signing key, or a
  revealed provisioning key, can therefore have one stored request committed twice, or committed
  under an `H_ID` of its choice, which these statements excluded. Each now also allows a reveal of
  the contract signing key being installed. The last two allowed no reveal at all; they now also
  allow a reveal of a party named by the committing rule (`Honest` at `#i`), as the other
  installation lemmas do.
- `auth_weak_agreement_install_CPS_synchronized` also required, in its reveal clause, that no
  algorithm of `PCID` had been revoked. The backend knows the EV only by `H_ID`, which the adversary
  can choose, and checks no revocation against it. The condition is removed, so the lemma now states
  what `auth_non_inj_agreement_install_CPS` states.
- `auth_inj_agreement_meter_receipts_EMSP`: with a revealed provisioning key, an adversary can obtain
  a contract certificate for a key of its own under that EV's eMAID and sign metering records with
  it. The lemma now also allows a reveal that names the record's eMAID, as the provisioning-key
  reveal does.
- `secrecy_payment_data` paired the payment token with any earlier session key of the same EV and
  CP. It now names the session key the token is computed from, `h1(<sk, 'ContractID', emaid>)`, so
  its reveal clause refers to the parties of the payment's own session.
- `correctness_mult_auth_single_install` asked for two `SessionKey` events without saying whose.
  The CP's rule emits `SessionKey` too, so the statement also matched one CP serving two EVs, and
  the search for a trace did not end. Both events are now paired with `EV_Session_Established`, as
  in `temporal_ordering_install_before_auth`. As in `correctness_iso_session`, each step may run
  once, except the steps that the second session repeats, which may run at most twice. A trace
  that satisfies the new statement also satisfies the old one.

Logs produced before a restatement print the earlier statement in the theory text they reproduce;
the lemma each log proves is stated there as in this file.

Each log ends with the name of the file Tamarin analyzed. Some lemmas were proved before this file
got its final name, on working copies of it: `PQC_PnC_WEVJ_v4.spthy` is this file before the
restatements above; `ThesisI_PQC_PnC_v3.spthy` (in `results/`) has the same rules and restrictions
and the same lemmas, in a different order, apart from `secrecy_session_key_ku` and the restatements
above. It was used only for lemmas that come before `secrecy_session_key_ku` in this file; for them
the rules, the sources lemma and the reused lemmas before them are the same in both files.

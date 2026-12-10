# Performance results and comparisons

Tables reported in the WEVJ article (Sections 6 and 7), reproduced here with their notes. The per-session figures are computed by `metrics_analysis.py` from `benchmark_results.json` and `protocol_results.json`; `python3 run_all.py` regenerates the measurements and figures.

## Measurement testbed

Measurement testbed and software versions.

| Component | Configuration |
|---|---|
| CPU | x86-64, 4 cores / 8 threads, 1.6–4.2 GHz |
| Memory | 16 GB DDR4 |
| OS | Kali Linux, kernel 6.x (amd64) |
| Interpreter | CPython 3.13.4 |
| Post-quantum library | liboqs 0.15.0 via oqs-python 0.14.1 |
| Symmetric | cryptography 42.x (OpenSSL) |
| Analysis | NumPy 1.26+, Matplotlib 3.8+ |
| Formal verification | Tamarin prover 1.11.0 |
| Timer | time.perf_counter_ns() |
| Trials | 5,000/primitive (1,250 for key generation); 500/session (+ warmup) |
| Power | Balanced; non-realtime kernel |

## Per-primitive cost basis (metric M1)

Per-primitive cost basis for metric M1, as arithmetic means.

| Symbol | Operation | Mean (ms) | Std (ms) | Source |
|---|---|---|---|---|
| SIGN | ML-DSA-44 Sign | 12.330 | 6.920 | QC [kern2023quantumcharge_eval]^1 |
| SVER | ML-DSA-44 Verify | 7.400 | 1.120 | QC [kern2023quantumcharge_eval]^1 |
| KEYGEN-S | ML-DSA-44 KeyGen | 42.040 | 14.180 | QC [kern2023quantumcharge_eval]^1 |
| KEM-EN | ML-KEM-512 Encap | 0.500 | 0.050 | This work^2 |
| KEM-DE | ML-KEM-512 Decap | 0.550 | 0.060 | This work^2 |
| KEYGEN-K | ML-KEM-512 KeyGen | 0.300 | 0.040 | This work^2 |
| KDF | HKDF-SHA256 | 0.050 | 0.005 | This work^2 |
| Sym.Enc | AES-256-GCM Encrypt | 0.020 | 0.002 | This work^2 |
| Sym.Dec | AES-256-GCM Decrypt | 0.015 | 0.002 | This work^2 |
| H | SHA-256 | 0.008 | 0.001 | This work^2 |
| RNG | Random generation | 0.005 | 0.001 | This work^2 |
| CONCAT | Concatenation | 0.001 | 0.0001 | This work^2 |
| TS | Timestamp read | 0.001 | 0.0001 | This work^2 |

^1 QC: adopted from QuantumCharge's published evaluation [kern2023quantumcharge_eval]. ^2 This work: a conservative reference cost, set above this paper's own measured mean for the same operation. Both bases are described in the performance section of the article.  

## Cryptographic operations per role and online phase

Cryptographic operations invoked per role, per online phase.

| Primitive | Auth (P4) EV | Auth (P4) CP | Payment (P5) EV | Payment (P5) CP | Metering (P6) EV | Metering (P6) CP | Online total EV | Online total CP |
|---|---|---|---|---|---|---|---|---|
| Sign (ML-DSA) | 1 | 1 | 0 | 0 | 1 | 0 | 2 | 1 |
| Verify (ML-DSA) | 2 | 2 | 0 | 0 | 0 | 1 | 3 | 3 |
| KEM Encapsulate | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 1 |
| KEM Decapsulate | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 1 |
| Sym. Encrypt/Decrypt | 3 | 2 | 2 | 2 | 2 | 2 | 7 | 6 |
| Hash/HKDF + auxiliary | 15 | 14 | 8 | 6 | 6 | 2 | 31 | 23 |
| Total | 23 | 21 | 10 | 8 | 9 | 5 | 45 | 35 |

^1 Online total includes the service-discovery/negotiation step (P2), which adds one SECC chain verification and a few auxiliary calls beyond the three displayed phases. The Hash/HKDF and auxiliary row counts concatenations analytically (16 EV, 10 CP) alongside the calls the implementation instruments at runtime; the row is about 0.3% of each total.  

## Results (metrics M1 to M4)

| Metric | EV | CP | Notes |
|---|---|---|---|
| M1, computation per online session | 48.17 ± 9.98 ms | 35.80 ± 7.19 ms | Weighted sum over Tables above; ML-DSA about 97% of each total |
| M2, per-phase computation | Authentication about 59% of the EV total | Authentication about 79% of the CP total | Payment is pure authenticated encryption |
| M3, communication per online session | 18,929 B in total | | Authentication 10,374 B (54.8%); service discovery 5,860 B; payment 174 B; metering 2,521 B; 31,661 B without certificate caching |
| M4, long-term credential storage | 14,176 B | 8,928 B | Raw key material; EV uses about 43% of a 32 KB secure element |
| Combined per-session cost | 83.97 ± 12.30 ms | | Upper bound; the prototype's own measured primitives give 0.77 ms for the same operation counts |

## Comparison with related post-quantum schemes

Normalized per-role cost of related post-quantum schemes (ms).

| Scheme | Prob. | RTT | Client ops^1 | Server ops^1 | EV^2 | CP^2 |
|---|---|---|---|---|---|---|
| QuantumCharge [kern2023quantumcharge] (prim.) | M-LWE | 3 | 1S + 2V + 4H + 1R | 1S + 1V + 4H + 1R | 27.17 | 19.77 |
| SPHINCS+-128f [bernstein2019sphincs; kern2023quantumcharge_eval] | Hash | 2 | 1S + 2H | 1V + 2H | 824.28 | 48.62 |
| KEMTLS (depth-4) [schwabe2020kemtls] | M-LWE | 2 | 1S + 4V + 1E + 1K | 4V + 1D + 1K | 42.48 | 30.20 |
| PQ-TLS 1.3 [sikeridis2020assessing] | M-LWE | 2 | 1S + 4V + 1E + 1K | 1S + 4V + 1D + 1K | 42.48 | 42.53 |
| PQ-TLS Embedded [tasopoulos2022performance] | M-LWE | 2 | 1S + 1V + 1E + 1K | 1S + 1V + 1D + 1K | 215.30 | 198.40 |
| Hybrid TLS/SSH [crockett2019prototyping] | Hyb. | 2 | 2S + 3V + 1E + 1D + 1K | 2S + 3V + 1E + 1D + 1K | 47.96 | 47.96 |
| PQ-TLS Bench [paquin2020benchmarking] | M-LWE | 2 | 1S + 4V + 1E + 1K | 1S + 4V + 1D + 1K | 42.48 | 42.53 |
| PQ-TLS Dilithium [sikeridis2020overhead] | M-LWE | 2 | 2S + 4V + 1E + 1D + 1K | 2S + 4V + 1E + 1D + 1K | 55.36 | 55.36 |
| pqm4 (Cortex-M4) [kannwischer2019pqm4] | M-LWE | 2 | 1S + 3V + 1E + 1K | 1S + 3V + 1D + 1K | 358.29 | 359.84 |
| This work (PQC-PnC) | M-LWE | 4 | 2S + 3V + 1E + 1D + 1K | 1S + 3V + 1E + 1D + 1K | 48.17 | 35.80 |

^1 Operation codes: S = ML-DSA Sign, V = ML-DSA Verify, E = ML-KEM Encapsulate, D = ML-KEM Decapsulate, H = hash, K = HKDF, R = RNG. The EV and CP columns give the client and server cost (ms), respectively. Embedded (Cortex-M4) entries: PQ-TLS Embedded, pqm4.  
^2 Normalized costs, not the cited papers' reported measurements; the basis and the per-scheme sources are given in the performance section of the article. The PQC-PnC row additionally carries the symmetric and auxiliary terms of Table , which the operation columns do not itemize and which add 0.21 (EV) and 0.17 ms (CP).  

## Security comparison with representative prior schemes

Security comparison with representative prior schemes.

| Security feature | Deployed ISO 15118 [vanaubel2022security] | Zelle et al. [zelle2018anonymous] | Kern et al., DAA [kern2022privacy] | POPCORN [hoefer2013popcorn] | Cui et al., C-V2X [cui2024cv2x] | QuantumCharge [kern2023quantumcharge] | DynamiQS [bianchi2024dynamiqs] | PQC-PnC (this work) |
|---|---|---|---|---|---|---|---|---|
| Mutual authentication | ✓ | ✗ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ |
| Injective agreement (formal) | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ |
| Session-key establishment | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ |
| Session-key secrecy | ✗ | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ |
| Forward secrecy | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ |
| Replay resistance (nonce freshness) | ✓ | ✗ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ |
| Impersonation resistance | ✓ | ✗ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ |
| MITM resistance | ✓ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ |
| Message integrity | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| User identity anonymity | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ |
| Session unlinkability | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✗ |
| Identifier confidentiality (eMAID/CPID) | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ |
| Session binding | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ |
| Temporal ordering | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ | ✓ |
| Quantum resistance | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ |
| Formal verification (Tamarin) | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ | ✓ |
| Application-layer security | ✗ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ |
| Crypto-agility / compatibility | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ | ✓ |

✓ = property provided or claimed within the scheme's published scope; ✗ = outside it. Column sources are named in the header row. The PQC-PnC entries for formal properties correspond to lemma groups of Table : injective agreement (III), session-key secrecy (IV), replay resistance (V), identifier confidentiality (VII), session binding (III, V), and temporal ordering (IX).  

## References

- [kern2023quantumcharge_eval] Kern, Dustin and Krauß, Christoph and Lauser, Timm and Alnahawi, Nouri and Wiesmaier, Alexander and Niederhagen, Ruben. QuantumCharge: Post-Quantum Cryptography for Electric Vehicle Charging (extended version). Cryptology ePrint Archive, Paper 2023/430, 2023.
- [kern2023quantumcharge] Kern, Dustin and Krauß, Christoph and Lauser, Timm and Alnahawi, Nouri and Wiesmaier, Alexander and Niederhagen, Ruben. QuantumCharge: Post-quantum cryptography for electric vehicle charging. International Conference on Applied Cryptography and Network Security, 2023.
- [bernstein2019sphincs] Bernstein, Daniel J. and Hülsing, Andreas and Kölbl, Stefan and Niederhagen, Ruben and Rijneveld, Joost and Schwabe, Peter. SPHINCS+: Submission to the NIST Post-Quantum Cryptography Standardisation Project (Round 3). NIST Post-Quantum Cryptography Standardization — Round 3 Submission, 2020.
- [schwabe2020kemtls] Schwabe, Peter and Stebila, Douglas and Wiggers, Thom. Post-Quantum TLS Without Handshake Signatures. 2020 ACM SIGSAC Conference on Computer and Communications Security (CCS 2020), 2020.
- [sikeridis2020assessing] Sikeridis, Dimitrios and Kampanakis, Panos and Devetsikiotis, Michael. Post-Quantum Authentication in TLS 1.3: A Performance Study. 27th Annual Network and Distributed System Security Symposium (NDSS 2020), 2020.
- [tasopoulos2022performance] Tasopoulos, George and Li, Jinhui and Fournaris, Apostolos P. and Zhao, Raymond K. and Sakzad, Amin and Steinfeld, Ron. Performance Evaluation of Post-Quantum TLS 1.3 on Resource-Constrained Embedded Systems. Information Security Practice and Experience (ISPEC 2022), 2022. https://doi.org/10.1007/978-3-031-21280-2_24
- [crockett2019prototyping] Crockett, Eric and Paquin, Christian and Stebila, Douglas. Prototyping Post-Quantum and Hybrid Key Exchange and Authentication in TLS and SSH. Cryptology ePrint Archive, Paper 2019/858, 2019.
- [paquin2020benchmarking] Paquin, Christian and Stebila, Douglas and Tamvada, Goutam. Benchmarking Post-Quantum Cryptography in TLS. Post-Quantum Cryptography (PQCrypto), 2020.
- [sikeridis2020overhead] Sikeridis, Dimitrios and Kampanakis, Panos and Devetsikiotis, Michael. Assessing the Overhead of Post-Quantum Cryptography in TLS 1.3 and SSH. 16th International Conference on Emerging Networking EXperiments and Technologies (CoNEXT 2020), 2020.
- [kannwischer2019pqm4] Kannwischer, Matthias J. and Rijneveld, Joost and Schwabe, Peter and Stoffelen, Ko. pqm4: Testing and Benchmarking NIST PQC on ARM Cortex-M4. Cryptology ePrint Archive, Paper 2019/844, 2019.
- [vanaubel2022security] Van Aubel, Pol and Poll, Erik. Security of EV-Charging Protocols. arXiv:2202.04631 [cs.CR], 2022.
- [zelle2018anonymous] Zelle, Daniel and Springer, Markus and Zhdanova, Maria and Krauß, Christoph. Anonymous Charging and Billing of Electric Vehicles. 13th International Conference on Availability, Reliability and Security (ARES 2018), 2018.
- [kern2022privacy] Kern, Dustin and Lauser, Timm and Krauß, Christoph. Integrating Privacy into the Electric Vehicle Charging Architecture. Proceedings on Privacy Enhancing Technologies, 2022.
- [hoefer2013popcorn] Höfer, Christina and Petit, Jonathan and Schmidt, Robert and Kargl, Frank. POPCORN: Privacy-Preserving Charging for e-Mobility. 2013 ACM Workshop on Security, Privacy and Dependability for Cyber Vehicles (CyCAR 2013), 2013.
- [cui2024cv2x] Cui, Beibei and He, Wei and Cui, Yan. A dynamic C-V2X anonymous authentication and group key agreement protocol. International Journal of Information Security, 2024.
- [bianchi2024dynamiqs] Bianchi, Tommaso and Brighente, Alessandro and Conti, Mauro. DynamiQS: Quantum Secure Authentication for Dynamic Charging of Electric Vehicles. 17th ACM Conference on Security and Privacy in Wireless and Mobile Networks (WiSec), 2024.

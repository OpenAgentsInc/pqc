# Dec 30, 2026 USG Follow-Up Joint Statement: Engineering Breakdown & Bitcoin / ECC Impact

On **December 30, 2026**, **ODNI, ONCD, NSA, CISA, and NIST** issued the [*USG Follow-Up Joint Statement on Post-Quantum Cryptography*](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/), expanding on the December 2, 2026 advisory with **algorithm-level prioritization for the private sector** in light of mathematical discoveries by U.S. frontier SI labs.

This guide translates the Dec 30 advisory into concrete engineering triage — including its direct implications for **256-bit elliptic curves**, **pairing-based cryptography**, **Bitcoin (`secp256k1`)**, and **Nostr**.

---

## 1. The Two-Tier Algorithm Prioritization

Unlike the broad Dec 2 statement, the Dec 30 follow-up names four specific algorithm families and explicitly splits them into two urgency tiers — while **omitting RSA** and **sparing `P-384` / `P-521` as an interim bridge**:

| Priority Tier | Algorithms Flagged (Dec 30, 2026) | Underlying Math | USG Action Directive |
| :--- | :--- | :--- | :--- |
| **Tier 1 — Mitigate Immediately** | **DSA** (Digital Signature Algorithm) | Finite-field DLP in $\mathbb{F}_p^*$ | *"Most vulnerable — mitigate immediately"* via approved crypto, compensating controls eliminating exposure, and/or added protection layers. |
| **Tier 1 — Mitigate Immediately** | **Deprecated Diffie-Hellman groups** *(e.g., IKE groups 22, 23, 24 — RFC 5114 160/224/256-bit prime-order subgroups)* | Small-subgroup finite-field DLP in $\mathbb{F}_p^*$ | Mitigate immediately (disable RFC 5114 / MODP-1024/768 groups in VPN/IPsec/SSH/TLS; move to hybrid PQ KEM or interim approved groups). |
| **Tier 1 — Mitigate Immediately** | **Elliptic Curve Pairing-based cryptography** *(e.g., BN254 / `alt_bn128`, BLS12-381, BLS12-377, Groth16 / Plonk / KZG / threshold BLS)* | Bilinear pairings mapping ECDLP into $\mathbb{F}_{p^k}^*$ | Mitigate immediately; audit ZK proof systems, validator signature aggregation, and identity-based encryption for pairing dependencies. |
| **Tier 2 — Accelerated PQC Migration** | **Prime Field Elliptic Curves other than `P-384` or `P-521`** *(explicitly citing ECDH `P-256`, ECDSA `P-256`, `Ed25519` — and mathematically including `X25519` & `secp256k1`)* | ~256-bit prime-field ECDLP | *"Quickly transitioned"* to NIST PQC standards (ML-KEM / ML-DSA / SLH-DSA), or interim NIST-approved / CNSA 1.0 (`P-384` / `P-521`) where PQC is not yet possible. |
| **Interim Approved / Omitted** | **`P-384` / `P-521`** *(explicitly carved out)*; **RSA** *(omitted from the 4-item list)*; **AES-256 / ChaCha20 / SHA-256 / SHA-3** *(symmetric & hashes)* | 384/521-bit ECC; integer factoring; symmetric/hash | Keep on planned NIST PQC roadmap (do not treat `P-384`/`P-521` or RSA as permanently quantum-safe, but do not conflate them with Tier 1 immediate emergencies). Symmetric 256-bit AEAD and 256-bit+ hashes remain quantum-safe. |

---

## 2. Cryptographic Calibration: What Changed vs. Dec 2, 2026

1. **This is no longer just National Security Systems (CNSA) boilerplate:** After Dec 2, many engineers reasonably assumed NSA's preference for `P-384` / `P-521` merely reflected legacy CNSA 1.0 baselines. On Dec 30, **ODNI, ONCD, NSA, CISA, and NIST jointly** applied *"Prime Field Elliptic Curves other than P-384 or P-521"* directly to **private-sector guidance**.
2. **Every flagged algorithm is a Discrete Logarithm (DLP / ECDLP) primitive ordered by effective margin:** Finite-field small-subgroup DLP (DSA, IKE 22–24) and pairings (which reduce ECDLP into extension-field DLP $\mathbb{F}_{p^k}^*$) are in **Tier 1 (immediate)**; ~256-bit prime-field elliptic curves are in **Tier 2 (accelerated)**; `P-384` / `P-521` remain interim-approved; and **RSA is not listed**.
3. **Keep anti-FUD discipline:** Classical ECC is **not** publicly broken tonight, and the statement explicitly separates Tier 1 (*mitigate immediately*) from Tier 2 (*quickly transition*). Prioritize using the statement's own five risk axes:
   - **Algorithm brittleness** (Tier 1 before Tier 2)
   - **Asset / system value** (keys underpinning trust anchors, auth, custody, and high-value funds first)
   - **Confidentiality lifetime** (Harvest-Now-Decrypt-Later exposure on long-lived sensitive data)
   - **Adversarial exposure** (internet-facing systems before isolated internal links)
   - **Time to transition** (protocols with multi-year consensus or hardware upgrade cycles must start earliest)

---

## 3. Direct Impact on Bitcoin (`secp256k1`), Nostr, and Crypto Ecosystems

### Does Bitcoin's `secp256k1` fall under Tier 2?

**Yes — unambiguously.** `secp256k1` is a **256-bit prime-field elliptic curve** ($y^2 = x^3 + 7$ over the prime $p = 2^{256} - 2^{32} - 977$, prime subgroup order $n \approx 2^{256}$). It sits in the exact ~256-bit prime-field curve class named alongside `P-256` and `Ed25519` — and as a Koblitz curve ($j$-invariant $0$) with an efficiently computable GLV endomorphism, it has *more* algebraic structure than a generic random curve, not less.

### Crucial Distinctions Across Crypto Protocols

| System / Component | Dec 30 Tier | Practical Exposure |
| :--- | :--- | :--- |
| **Bitcoin Proof-of-Work (`SHA-256d`), Merkle trees, `HASH160`** | **Unaffected** | Hash-only; no DLP or ECC. |
| **Bitcoin L1 signatures (`ECDSA`, `BIP-340` Schnorr), `BIP-324`, Lightning, Spark L2** | **Tier 2** (`secp256k1`) | Zero pairings (not Tier 1), but directly inside sub-384-bit prime-field ECC. High-value, internet-facing bearer assets with a multi-year consensus transition window. |
| **Nostr (`NIP-01` Schnorr, `NIP-44` ECDH)** | **Tier 2** (`secp256k1`) | `NIP-44` confidentiality is HNDL-exposed if not wrapped in an outer PQ KEM envelope (e.g., `X25519 + ML-KEM-768`). |
| **Pairing-based networks & ZK stacks** *(Ethereum PoS BLS12-381 aggregation, Groth16 / Plonk / KZG on BN254 / BLS12-381)* | **Tier 1 (Immediate)** | Directly inside *"Elliptic Curve Pairing-based cryptography — most vulnerable, mitigate immediately."* Hash-based ZK systems (FRI-STARKs using SHA-2/SHA-3/BLAKE3/Poseidon2) avoid pairings completely. |

### Bitcoin UTXO Exposure Tiers

Not all Bitcoin UTXOs face equal risk under a future `secp256k1` break:

1. **Exposure Class A — Public Key Already On-Chain (Highest Risk; Exposed at Rest):**
   - **Early `P2PK` outputs** (~1.7–2M BTC, including Satoshi-era coinbases).
   - **Taproot (`P2TR`, `bc1p...`)** — puts the 32-byte tweaked `secp256k1` x-only public key directly in the `scriptPubKey`.
   - **Any reused address (`P2PKH`, `P2WPKH`, `P2WSH`)** that has been spent from at least once (spending reveals the pubkey in the witness / `scriptSig`).
   - **Leaked `xpub`s** (expose public keys across non-hardened derivation paths).
   - *Why Class A comes first:* Even a slow, expensive offline ECDLP attack (taking days or weeks of compute) threatens static on-chain public keys immediately.
2. **Exposure Class B — Public Key Hidden Behind a Hash Until Spend (Mempool-Only Exposure):**
   - **Fresh, single-use `P2WPKH` (`bc1q...`), `P2WSH`, and `P2PKH` outputs** commit only `HASH160(pubkey)` or `SHA256(witnessScript)` on-chain.
   - Safe at rest until a spend transaction is broadcast; an attacker would need a *fast* break (within the ~10-minute confirmation window) to steal funds via mempool front-running / RBF.

### Actionable Hardening for Bitcoin & Nostr Engineering Teams Today

Because Bitcoin L1 and Nostr L1 are **`protocol-pinned-external-l1`** (individual applications cannot unilaterally swap `secp256k1` on L1 consensus rules):

1. **Eliminate address reuse everywhere** and keep `xpub` distribution minimal.
2. **For cold storage / treasuries:** Prefer **fresh single-use `P2WPKH` (`bc1q...`) or `P2WSH`** (hash-hidden pubkeys) over **`P2TR` (`bc1p...`)** until Bitcoin adopts a post-quantum output type.
3. **Bound hot L2 / Lightning / Spark balances:** Keep operational spending balances capped and separate from long-term treasury custody.
4. **Wrap off-chain channels & backups in PQC today:** Protect local key vaults with 256-bit symmetric AEAD (`AES-256-GCM` / `XChaCha20-Poly1305`) and wrap off-chain custody, MPC, and Nostr `NIP-17`/`NIP-59`/`NIP-44` transport in outer hybrid **`X25519 + ML-KEM-768`** envelopes (e.g., `openagents.nostr.custody-pq.v2`).
5. **Document the boundary in your CBOM** (`openagents:migrationPolicy = protocol-pinned-external-l1`, `openagents:usgDec30Tier = tier2-accelerated-pqc`) and track Bitcoin PQC soft-fork proposals (**BIP-360 / P2QRH**, **SLH-DSA**, and compact dual-mode hash-based schemes such as **SHRINCS**).

---

## 4. Practical Triage Checklist (Updated for Dec 30, 2026)

1. **Day 1 — Hunt & Kill Tier 1 (`DSA`, IKE DH 22–24, Pairings):**
   ```sh
   ./tools/repo-audit.sh --cbom cbom.cdx.json /path/to/your/repo
   ```
   Check specifically for `crypto-dsa`, `crypto-dh-deprecated`, and `crypto-ecc-pairings`. Disable `ssh-dss`, RFC 5114 IKE groups 22/23/24, and legacy MODP-1024/768 immediately; add compensating transport/wrapping layers around any pairing dependency that cannot be swapped overnight.
2. **Week 1 — Lock Down Confidentiality (Hybrid PQ TLS & Envelopes):**
   - Enable **`X25519MLKEM768`** and **`SecP384r1MLKEM1024`** on ingress (with `secp384r1` ahead of `X25519`/`prime256v1` if an interim classical fallback is required for compliance).
   - Verify live endpoints with `./tools/tls-check.sh --strict`.
3. **Month 1 — Accelerate Sub-384-Bit ECC (`P-256`, `Ed25519`, `X25519`) to Hybrid PQC:**
   - Move routine signing/auth/API proofs to **`ML-DSA-65`** (or hybrid `Ed25519 + ML-DSA-65` / `P-256 + ML-DSA-65` via versioned envelopes; see [`../agility/envelope-format.md`](../agility/envelope-format.md)).
   - Where a third-party ecosystem or HSM does not yet support FIPS 203/204, migrate interim classical keys from `P-256`/`Ed25519` to **`P-384` / `P-521`** per NIST's revised guidelines.
   - Use **`SLH-DSA` (FIPS 205)** for long-lived root trust anchors and release/firmware roots.

---

## 5. What Changed in `OpenAgentsInc/pqc` (Dec 30, 2026)

In response to the Dec 30 statement, we updated this repository's tooling, configs, and public hardening audit ([full report](../hardening/2026-12-30-usg-followup-advisory.md)):

- **Tier 1 & Tier 2 static scanner ([`tools/repo-audit.sh`](../tools/repo-audit.sh)):** Now scans explicitly for **DSA**, **deprecated DH groups (IKE 22–24 / RFC 5114)**, and **elliptic-curve pairings (`BN254` / `BLS12-381`)**, separates sub-384-bit prime-field ECC (`P-256`, `secp256k1`, `Ed25519/X25519`) from interim `P-384` / `P-521`, and tags every CycloneDX 1.6 CBOM asset with `openagents:usgDec30Tier` and `openagents:bitcoinUtxoGuidance`.
- **TLS fallback alignment ([`examples/hybrid-tls/nginx.conf`](../examples/hybrid-tls/nginx.conf), [`tools/tls-check.sh`](../tools/tls-check.sh)):** Places `SecP384r1MLKEM1024` and `secp384r1` ahead of classical 256-bit fallback curves while keeping `X25519MLKEM768` as the primary group.
- **Refreshed CycloneDX 1.6 CBOMs ([`cbom-openagents.cdx.json`](../hardening/cbom-openagents.cdx.json), [`cbom-coax.cdx.json`](../hardening/cbom-coax.cdx.json)):** Zero Tier 1 exposure in `OpenAgentsInc/openagents` (`0` DSA, `0` deprecated DH, `0` pairings — production ZK is hash-only FRI-STARK); `3` standalone library/benchmark pairing files in `OpenAgentsInc/coax` verified with **0 production callers**.
- **18 / 18 active production domains verified `PQ-OK` (`X25519MLKEM768`)** via `./tools/tls-check.sh --strict --file hardening/prod-domains.txt`, including `notify`, `relay`, `relay-coax`, `room`, and `room-staging`, alongside `1,667 / 1,667` passing NIST ACVP FIPS 202/203/204/205 vectors.

---

## Primary Sources

- [ODNI / ONCD / NSA / CISA / NIST — USG Follow-Up Joint Statement on Post-Quantum Cryptography (Dec 30, 2026)](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/)
- [ONCD / NSA / CISA — Initial Joint Statement (Dec 2, 2026)](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
- [NSA Cybersecurity Advisory — *Immediate Actions to Push Toward Post-Quantum* (Dec 1, 2026, PDF)](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
- [Executive Order 14412 — *Securing the Nation Against Advanced Cryptographic Attacks* (June 2026)](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/)
- [NIST Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions)

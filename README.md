# `@syzygy-pqc/neuro-privacy-verify`

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Runtime Deps: 1](https://img.shields.io/badge/deps-1%20(%40noble%2Fpost--quantum)-06b6d4.svg)](./package.json)

Apache-2.0 (`€0 Forever`) offline BCI & neural-data compliance verifier implementing **24 fail-closed deterministic rules (`NEURO-01..24`)** across:

- **EU AI Act `(EU) 2024/1689` Art. 5(1)(a),(b),(f) (live Feb 2, 2025, `€35M / 7%` penalty):** Hard veto on subliminal manipulation, vulnerability exploitation, and workplace/educational emotion inference from EEG/BCI even with user consent, plus Chile `Ley 21.383` (*Girardi v. Emotiv*), `UNESCO SHS/BIO/REC-NEURO/2025` (`NON_BINDING_SOFT_LAW`), and **`IEEE Std 2794-2026`**.
- **All 5 Enacted US Neurorights State Laws:** Colorado `HB 24-1058`, California `SB 1223`, Montana `SB 163` (per-purpose/third-party consent + judicial warrant gate), Connecticut `SB 1295` (CNS-only statutory scope), and Vermont `Act 101` / `VT S.71` (eff. Jan 1, 2028) — while explicitly tagging US Senate `S. 2925` & Illinois `SB 2994` as **`UNENACTED_PROPOSED_BILL`**.
- **Biophysics & Signal-Level Privacy Firewall:** Honest skull attenuation (`1:15–1:80`, zero mind-reading hype), P300 oddball side-channel blocker, resting-state alpha/beta re-identification `ε`-LDP (`SNR_LDP = σ_sig² / (σ_noise² + 2·(Δf/ε)²)`), `EDF+` header PII scrubbing, and revocation zeroization.
- **Lab Streaming Layer (`LSL`) Two-Tier Post-Quantum Streams:** Enforces `ML-KEM-1024` session keying + `AES-256-GCM` real-time frames (`<= 15 ms` loop) + live **FIPS 203 `ML-KEM-1024`, FIPS 204 `ML-DSA-87`, and FIPS 205 `SLH-DSA-SHAKE-256s`** seals via **`@noble/post-quantum` (`1` single audited runtime dependency)**.

> **FIPS 140-3 CMVP & Non-SaMD Honesty Notice:** Pure JavaScript / Node.js libraries are **not** NIST CMVP FIPS 140-3 validated modules and do **not** constitute a regulated medical device (`21 U.S.C. § 360j(o)` / `EU MDR Art. 2(1)`).

## Install & Run

```bash
yarn add @syzygy-pqc/neuro-privacy-verify
node bin/neuro-privacy-verify.mjs --self-test
node bin/neuro-privacy-verify.mjs verify ./neuro-bundle.json --sarif --cbom
node --test test/neuro-privacy-verify.test.mjs
```

Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity) · [https://syzygy-pqc.eu/?neuro=demo](https://syzygy-pqc.eu/?neuro=demo) · `security@syzygy-pqc.eu`.

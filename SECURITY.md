# Security Policy — `@syzygy-pqc/neuro-privacy-verify`

- **Single Audited Runtime Dependency:** Depends strictly on `@noble/post-quantum@^0.8.0` for real FIPS 203 (`ML-KEM-1024`), FIPS 204 (`ML-DSA-87`), and FIPS 205 (`SLH-DSA-SHAKE-256s`) verification.
- **FIPS 140-3 CMVP & Non-SaMD Honesty Notice:** Pure JavaScript / Node.js libraries are **NOT** NIST CMVP FIPS 140-3 validated modules and do **NOT** constitute a regulated medical device (`21 U.S.C. § 360j(o)` / `EU MDR Art. 2(1)`) or formal legal counsel.
- **Fail-Closed Verification:** Exits with status code `2` on EU AI Act Art. 5 workplace/school emotion inference, 5-state US neurorights gaps, unscrubbed `EDF+` PII headers, P300/LDP privacy bypasses, cleartext `LSL` streams, or forged PQC seals.
- **Vulnerability Disclosure:** Report security findings via GitHub Security Advisories or `security@syzygy-pqc.eu` (**Syzygy Holdings B.V.**, Netherlands · Standalone EU Entity).

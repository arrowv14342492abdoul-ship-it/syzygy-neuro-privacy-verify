# Contributing to `@syzygy-pqc/neuro-privacy-verify`

1. Install dependencies with `yarn` or `npm install` (never bare third-party runners).
2. Keep runtime dependencies strictly pinned to `@noble/post-quantum@^0.8.0`.
3. Verify all 24 fail-closed rules (`NEURO-01..24`), real FIPS 203/204/205 seals, SARIF 2.1.0, CycloneDX 1.6 CBOM, and `dist/action.mjs` offline bundle with:
   ```bash
   npm test
   node bin/neuro-privacy-verify.mjs --self-test
   node dist/action.mjs
   ```
4. All contributions are licensed under Apache-2.0.

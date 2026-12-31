/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Canonical 24-Rule Registry (NEURO-01..24) for `@syzygy-pqc/neuro-privacy-verify@1.0.0`.
 */

export const NEURO_RULES = Object.freeze([
  // Profile: eu-ai (NEURO-01..06)
  { id: 'NEURO-01', profile: 'eu-ai', severity: 'CRITICAL', standard: 'EU AI Act (EU) 2024/1689 Art. 5(1)(a)', title: 'Prohibition on Subliminal / Covert Neuro-Manipulative Techniques (€35M / 7%)' },
  { id: 'NEURO-02', profile: 'eu-ai', severity: 'CRITICAL', standard: 'EU AI Act (EU) 2024/1689 Art. 5(1)(b)', title: 'Prohibition on Exploiting Cognitive / Neuro-Developmental Vulnerabilities' },
  { id: 'NEURO-03', profile: 'eu-ai', severity: 'CRITICAL', standard: 'EU AI Act Art. 5(1)(f) (Live Feb 2, 2025)', title: 'Absolute Veto on Workplace/School Emotion Inference Even With User Consent' },
  { id: 'NEURO-04', profile: 'eu-ai', severity: 'CRITICAL', standard: 'Chile Ley 21.383 (Girardi v. Emotiv)', title: 'Informed Neural Consent, Raw-Data Commercialization Prohibition & Deletion Right' },
  { id: 'NEURO-05', profile: 'eu-ai', severity: 'MEDIUM', standard: 'UNESCO SHS/BIO/REC-NEURO/2025', title: 'UNESCO Neurotechnology Recommendation Explicitly Tagged NON_BINDING_SOFT_LAW' },
  { id: 'NEURO-06', profile: 'eu-ai', severity: 'CRITICAL', standard: 'IEEE Std 2794-2026', title: 'IEEE 2794-2026 Neural Interface Reporting Standard Alignment (NOT 2024)' },

  // Profile: us-states (NEURO-07..12)
  { id: 'NEURO-07', profile: 'us-states', severity: 'CRITICAL', standard: 'Colorado HB 24-1058 (CPA)', title: 'Neural Data Sensitive-Category Opt-In Consent & Data Protection Assessment' },
  { id: 'NEURO-08', profile: 'us-states', severity: 'CRITICAL', standard: 'California SB 1223 (CCPA/CPRA)', title: 'Neural Data Sensitive Personal Information (SPI) Limit-Use & No-Sale Guard' },
  { id: 'NEURO-09', profile: 'us-states', severity: 'CRITICAL', standard: 'Montana SB 163', title: 'Per-Purpose Consent, Separate Third-Party Consent & Judicial Warrant Gate' },
  { id: 'NEURO-10', profile: 'us-states', severity: 'CRITICAL', standard: 'Connecticut SB 1295 (CTDPA)', title: 'Central Nervous System (CNS-Only) Statutory Neural Scope & Opt-In Consent' },
  { id: 'NEURO-11', profile: 'us-states', severity: 'CRITICAL', standard: 'Vermont Act 101 & VT S.71 (Eff. Jan 1, 2028)', title: 'Vermont Neural Data Protection & Accurate 2028-01-01 Effective Date Tagging' },
  { id: 'NEURO-12', profile: 'us-states', severity: 'MEDIUM', standard: 'US Senate S. 2925 & IL SB 2994', title: 'Unenacted Bills Explicitly Tagged UNENACTED_PROPOSED_BILL' },

  // Profile: biophysics (NEURO-13..18)
  { id: 'NEURO-13', profile: 'biophysics', severity: 'CRITICAL', standard: 'EEG Skull Conductivity Biophysics', title: 'Honest 1:15–1:80 Skull Attenuation Model (Veto Unscientific Mind-Reading Claims)' },
  { id: 'NEURO-14', profile: 'biophysics', severity: 'CRITICAL', standard: 'P300 ERP Side-Channel Defense', title: 'Active P300 (250–500 ms) Oddball Concealment / Jitter Side-Channel Blocker' },
  { id: 'NEURO-15', profile: 'biophysics', severity: 'CRITICAL', standard: 'Resting-State Alpha/Beta ε-LDP', title: 'Bounded Local Differential Privacy (0 < ε <= 2.0) Against EEG Re-Identification' },
  { id: 'NEURO-16', profile: 'biophysics', severity: 'CRITICAL', standard: 'ε-LDP Utility-SNR Physics', title: 'Verified SNR_LDP = σ_sig² / (σ_noise² + 2·(Δf/ε)²) >= 2.0 Usable Floor' },
  { id: 'NEURO-17', profile: 'biophysics', severity: 'CRITICAL', standard: 'EDF+ / BDF+ Clinical De-Identification', title: 'EDF+ Header PII (Patient ID, DOB, Recording ID) Scrubbed Prior to Export' },
  { id: 'NEURO-18', profile: 'biophysics', severity: 'CRITICAL', standard: 'Ephemeral Epoch Zeroization', title: 'Bounded Transient Neural Buffer (<= 300 s) & Cryptographic Erasure on Revocation' },

  // Profile: pqc-stream (NEURO-19..24)
  { id: 'NEURO-19', profile: 'pqc-stream', severity: 'CRITICAL', standard: 'LSL Post-Quantum Stream Wrapper', title: 'Encrypted LSL Transport (ML-KEM-1024 + AES-256-GCM + ML-DSA-87; Cleartext Vetoed)' },
  { id: 'NEURO-20', profile: 'pqc-stream', severity: 'CRITICAL', standard: 'Closed-Loop BCI Latency Budget', title: 'Two-Tier PQC Streaming Overhead <= 15 ms (Per-Sample Raw ML-DSA-87 Vetoed)' },
  { id: 'NEURO-21', profile: 'pqc-stream', severity: 'CRITICAL', standard: 'NIST FIPS 203', title: 'Live ML-KEM-1024 (1,568 B) LSL Session Encapsulation Verified' },
  { id: 'NEURO-22', profile: 'pqc-stream', severity: 'CRITICAL', standard: 'SHA-512 || SHA3-512', title: 'Canonical Dual-Hash Payload Digest Integrity Verified' },
  { id: 'NEURO-23', profile: 'pqc-stream', severity: 'CRITICAL', standard: 'NIST FIPS 204', title: 'Live ML-DSA-87 (4,627 B) Neurorights & EDF+ Audit Seal Verified' },
  { id: 'NEURO-24', profile: 'pqc-stream', severity: 'CRITICAL', standard: 'NIST FIPS 205', title: 'Live SLH-DSA-SHAKE-256s (29,792 B) Archival Consent Seal Verified' },
]);

export function listRulesByProfile(profile = 'all') {
  if (!profile || profile === 'all') return NEURO_RULES;
  return NEURO_RULES.filter((r) => r.profile === profile);
}

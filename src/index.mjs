/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Main ESM entry point for `@syzygy-pqc/neuro-privacy-verify@1.0.0` (Package #41).
 */

import { NEURO_RULES, listRulesByProfile } from './rules.mjs';
import { computeEpsilonLdpSnr, verifyNeuroBundle } from './engines.mjs';
import {
  ML_DSA_87_PK_BYTES,
  ML_DSA_87_SIG_BYTES,
  ML_KEM_1024_CT_BYTES,
  ML_KEM_1024_PK_BYTES,
  SLH_DSA_256S_PK_BYTES,
  SLH_DSA_256S_SIG_BYTES,
  canonicalizeJson,
  computeDualDigest,
  generateNeuroPqcKeySet,
  signNeuroBundle,
  stripAttestations,
  verifyMlDsa87Seal,
  verifyMlKem1024Capsule,
  verifySlhDsa256sSeal,
} from './pqc.mjs';
import { PRECOMPUTED_GOLDEN_SLH_SEAL } from './goldenSlhSeal.mjs';
import { formatNeuroSarif } from './sarif.mjs';
import { formatNeuroCycloneDxCbom } from './cbom.mjs';

export const PACKAGE_NAME = '@syzygy-pqc/neuro-privacy-verify';
export const PACKAGE_VERSION = '1.0.0';
export const PACKAGE_AUTHOR = 'Syzygy Holdings B.V. (Standalone EU Entity)';

export {
  ML_DSA_87_PK_BYTES,
  ML_DSA_87_SIG_BYTES,
  ML_KEM_1024_CT_BYTES,
  ML_KEM_1024_PK_BYTES,
  NEURO_RULES,
  PRECOMPUTED_GOLDEN_SLH_SEAL,
  SLH_DSA_256S_PK_BYTES,
  SLH_DSA_256S_SIG_BYTES,
  canonicalizeJson,
  computeDualDigest,
  computeEpsilonLdpSnr,
  formatNeuroCycloneDxCbom,
  formatNeuroSarif,
  generateNeuroPqcKeySet,
  listRulesByProfile,
  signNeuroBundle,
  stripAttestations,
  verifyMlDsa87Seal,
  verifyMlKem1024Capsule,
  verifyNeuroBundle,
  verifySlhDsa256sSeal,
};

export function createUnsignedGoldenNeuroBundle() {
  return {
    schemaVersion: 'syzygy.neuro.privacy.v1',
    operatorId: 'SYZYGY-BCI-LAB-EU-01',
    euAiAndGlobal: {
      subliminalManipulationBlocked: true,
      vulnerabilityExploitationBlocked: true,
      deploymentContext: 'assistive-motor-bci',
      emotionInferenceEnabled: false,
      strictMedicalOrSafetyException: false,
      chileLey21383: {
        explicitInformedConsent: true,
        rawCommercializationBlocked: true,
        revocationDeletionSupported: true,
      },
      unescoRec2025Status: 'NON_BINDING_SOFT_LAW',
      ieeeReportingStandard: 'IEEE 2794-2026',
      ieee2794MetadataComplete: true,
    },
    usStates: {
      coloradoHb241058: { sensitiveOptInConsent: true, dpaCompleted: true },
      californiaSb1223: { classifiedAsSpi: true, limitUseDisclosureEnabled: true, optInSaleShareRequired: true },
      montanaSb163: { perPurposeConsent: true, separateThirdPartyConsent: true, judicialWarrantRequired: true },
      connecticutSb1295: { statutoryScope: 'CNS_ONLY', optInConsent: true },
      vermontAct101S71: { effectiveDateIso: '2028-01-01', readinessProgramActive: true },
      usSenateS2925Status: 'UNENACTED_PROPOSED_BILL',
      illinoisSb2994Status: 'UNENACTED_PROPOSED_BILL',
    },
    biophysics: {
      skullAttenuationRatio: 40,
      claimsCovertMindReading: false,
      p300SideChannelBlockerActive: true,
      p300WindowSuppressionMs: 350,
      restingStateAlphaBetaLdpEnabled: true,
      ldpEpsilon: 1.2,
      signalStdUv: 18.0,
      noiseStdUv: 4.0,
      sensitivityDeltaF: 6.0,
      edfPlusHeader: {
        patientIdScrubbed: true,
        recordingIdScrubbed: true,
        birthdateRemoved: true,
        rawNamePresent: false,
      },
      transientBufferMaxSec: 120,
      revocationZeroizeVerified: true,
    },
    pqcStream: {
      lslCleartextDisabled: true,
      sessionKem: 'ML-KEM-1024',
      packetCipher: 'AES-256-GCM',
      manifestAuth: 'ML-DSA-87',
      cryptoOverheadMs: 3.2,
      rawMlDsaPerSample: false,
    },
  };
}

export function createGoldenNeuroBundle(options = {}) {
  const unsigned = createUnsignedGoldenNeuroBundle();
  const digest = computeDualDigest(unsigned);
  const precomputedSlhDsa = options.forceFreshSlhDsa
    ? null
    : PRECOMPUTED_GOLDEN_SLH_SEAL[digest.dualCombinerHex] || null;
  return signNeuroBundle(unsigned, { ...options, precomputedSlhDsa });
}

export function formatNeuroTextReport(report, targetName = 'golden-selftest.json') {
  const lines = [
    `${PACKAGE_NAME} v${PACKAGE_VERSION} — ${targetName}`,
    `Verdict : ${report.verdict} (${report.passedCount}/${report.totalRules} passed, ${report.warningCount} warnings, ${report.failedCount} failed)`,
    `Profile : ${report.profile} | Strict: ${report.strict} | CMVP: false | Non-SaMD: true`,
    `LDP SNR : ${report.ldpSnrMetrics.snrLinear} (${report.ldpSnrMetrics.snrDb} dB) | Digest: ${report.recomputedDigests.dualCombinerHex.slice(0, 32)}...`,
    '',
  ];
  for (const e of report.evaluations) {
    lines.push(`  [${e.status.padEnd(4)}] ${e.id} (${e.standard}) — ${e.detail}`);
  }
  return `${lines.join('\n')}\n`;
}

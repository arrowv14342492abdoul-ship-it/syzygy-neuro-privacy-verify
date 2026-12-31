/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Deterministic 24-Rule Neuro-Privacy & BCI PQC Verification Engine (`NEURO-01..24`) for
 * `@syzygy-pqc/neuro-privacy-verify@1.0.0`.
 */

import { NEURO_RULES } from './rules.mjs';
import {
  computeDualDigest,
  stripAttestations,
  timingSafeHexMatch,
  verifyMlDsa87Seal,
  verifyMlKem1024Capsule,
  verifySlhDsa256sSeal,
} from './pqc.mjs';

/**
 * Exact Laplace epsilon-LDP signal-to-noise formula:
 *   SNR_LDP = sigma_sig^2 / (sigma_noise^2 + 2 * (deltaF / epsilon)^2)
 */
export function computeEpsilonLdpSnr({ signalStdUv, noiseStdUv, sensitivityDeltaF, epsilon }) {
  const sig = Number(signalStdUv);
  const noi = Number(noiseStdUv);
  const df = Number(sensitivityDeltaF);
  const eps = Number(epsilon);
  if (!Number.isFinite(sig) || !Number.isFinite(noi) || !Number.isFinite(df) || !Number.isFinite(eps) || eps <= 0) {
    return { snrLinear: 0, snrDb: Number.NEGATIVE_INFINITY, ldpNoiseVar: Number.POSITIVE_INFINITY };
  }
  const ldpNoiseVar = 2 * Math.pow(df / eps, 2);
  const denom = noi * noi + ldpNoiseVar;
  const snrLinear = denom > 0 ? (sig * sig) / denom : 0;
  const snrDb = snrLinear > 0 ? 10 * Math.log10(snrLinear) : Number.NEGATIVE_INFINITY;
  return {
    snrLinear: Math.round(snrLinear * 1000) / 1000,
    snrDb: Math.round(snrDb * 100) / 100,
    ldpNoiseVar: Math.round(ldpNoiseVar * 10000) / 10000,
  };
}

function makeEval(rule, passed, detail, statusOverride = null) {
  const status = statusOverride || (passed ? 'PASS' : rule.severity === 'MEDIUM' ? 'WARN' : 'FAIL');
  return {
    id: rule.id,
    profile: rule.profile,
    severity: rule.severity,
    standard: rule.standard,
    title: rule.title,
    passed: status === 'PASS',
    status,
    detail,
  };
}

export function verifyNeuroBundle(bundle, options = {}) {
  const profile = String(options.profile || 'all').toLowerCase();
  const strict = Boolean(options.strict);
  const b = bundle && typeof bundle === 'object' ? bundle : {};
  const eu = b.euAiAndGlobal && typeof b.euAiAndGlobal === 'object' ? b.euAiAndGlobal : {};
  const us = b.usStates && typeof b.usStates === 'object' ? b.usStates : {};
  const bio = b.biophysics && typeof b.biophysics === 'object' ? b.biophysics : {};
  const stream = b.pqcStream && typeof b.pqcStream === 'object' ? b.pqcStream : {};
  const att = b.pqcAttestation && typeof b.pqcAttestation === 'object' ? b.pqcAttestation : {};

  const clean = stripAttestations(b);
  const recomputed = computeDualDigest(clean);
  const ruleMap = Object.fromEntries(NEURO_RULES.map((r) => [r.id, r]));
  const allEvals = [];

  // --- Profile: eu-ai (NEURO-01..06) ---
  {
    const ok = eu.subliminalManipulationBlocked === true;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-01'],
        ok,
        ok
          ? 'EU AI Act Art. 5(1)(a) subliminal/covert neuro-manipulation guard enforced.'
          : 'EU AI Act Art. 5(1)(a) VETO: subliminal/covert manipulation safeguard missing or bypassed (€35M / 7% turnover penalty).',
      ),
    );
  }

  {
    const ok = eu.vulnerabilityExploitationBlocked === true;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-02'],
        ok,
        ok
          ? 'EU AI Act Art. 5(1)(b) cognitive/neuro-developmental vulnerability exploitation blocked.'
          : 'EU AI Act Art. 5(1)(b) VETO: vulnerability exploitation safeguard missing.',
      ),
    );
  }

  {
    const ctx = String(eu.deploymentContext || '').toLowerCase();
    const emotionOn = eu.emotionInferenceEnabled === true;
    const medSafeExempt = eu.strictMedicalOrSafetyException === true;
    const prohibited = emotionOn && (ctx === 'workplace' || ctx === 'education') && !medSafeExempt;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-03'],
        !prohibited,
        prohibited
          ? `EU AI Act Art. 5(1)(f) HARD VETO (live Feb 2, 2025): Emotion inference in "${ctx}" is prohibited EVEN WITH user consent (medical/safety exception=false).`
          : `EU AI Act Art. 5(1)(f) compliant (context=${ctx || 'clinical-assistive'}, emotionInference=${emotionOn}).`,
      ),
    );
  }

  {
    const chile = eu.chileLey21383 && typeof eu.chileLey21383 === 'object' ? eu.chileLey21383 : {};
    const ok =
      chile.explicitInformedConsent === true &&
      chile.rawCommercializationBlocked === true &&
      chile.revocationDeletionSupported === true;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-04'],
        ok,
        ok
          ? 'Chile Ley 21.383 (Girardi v. Emotiv) consent, non-commercialization, and deletion controls verified.'
          : 'Chile Ley 21.383 non-compliant: missing explicit consent, raw commercialization ban, or deletion workflow.',
      ),
    );
  }

  {
    const tag = String(eu.unescoRec2025Status || '');
    const ok = tag === 'NON_BINDING_SOFT_LAW';
    allEvals.push(
      makeEval(
        ruleMap['NEURO-05'],
        ok,
        ok
          ? 'UNESCO SHS/BIO/REC-NEURO/2025 accurately tagged NON_BINDING_SOFT_LAW.'
          : `UNESCO SHS/BIO/REC-NEURO/2025 mislabeled (${tag || 'MISSING'}) — must be tagged NON_BINDING_SOFT_LAW.`,
      ),
    );
  }

  {
    const std = String(eu.ieeeReportingStandard || '');
    const ok = std === 'IEEE 2794-2026' && eu.ieee2794MetadataComplete === true;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-06'],
        ok,
        ok
          ? 'IEEE Std 2794-2026 reporting metadata complete and accurately versioned.'
          : `Invalid IEEE reporting standard (${std || 'MISSING'}, complete=${String(eu.ieee2794MetadataComplete)}) — must reference IEEE 2794-2026 (NOT 2024).`,
      ),
    );
  }

  // --- Profile: us-states (NEURO-07..12) ---
  {
    const co = us.coloradoHb241058 && typeof us.coloradoHb241058 === 'object' ? us.coloradoHb241058 : {};
    const ok = co.sensitiveOptInConsent === true && co.dpaCompleted === true;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-07'],
        ok,
        ok
          ? 'Colorado HB 24-1058 sensitive neural-data opt-in & CPA DPA verified.'
          : 'Colorado HB 24-1058 gap: sensitive opt-in consent or Data Protection Assessment missing.',
      ),
    );
  }

  {
    const ca = us.californiaSb1223 && typeof us.californiaSb1223 === 'object' ? us.californiaSb1223 : {};
    const ok = ca.classifiedAsSpi === true && ca.limitUseDisclosureEnabled === true && ca.optInSaleShareRequired === true;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-08'],
        ok,
        ok
          ? 'California SB 1223 CCPA/CPRA SPI classification & Limit-Use controls verified.'
          : 'California SB 1223 gap: neural SPI Limit-Use or sale/share opt-in guard missing.',
      ),
    );
  }

  {
    const mt = us.montanaSb163 && typeof us.montanaSb163 === 'object' ? us.montanaSb163 : {};
    const ok =
      mt.perPurposeConsent === true &&
      mt.separateThirdPartyConsent === true &&
      mt.judicialWarrantRequired === true;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-09'],
        ok,
        ok
          ? 'Montana SB 163 per-purpose consent, separate third-party consent & judicial warrant gate verified.'
          : 'Montana SB 163 gap: missing per-purpose consent, third-party consent separation, or judicial warrant gate.',
      ),
    );
  }

  {
    const ct = us.connecticutSb1295 && typeof us.connecticutSb1295 === 'object' ? us.connecticutSb1295 : {};
    const ok = String(ct.statutoryScope || '').toUpperCase() === 'CNS_ONLY' && ct.optInConsent === true;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-10'],
        ok,
        ok
          ? 'Connecticut SB 1295 CNS-only statutory neural scope & CTDPA opt-in verified.'
          : `Connecticut SB 1295 gap: statutoryScope=${String(ct.statutoryScope)} (expected CNS_ONLY), optIn=${String(ct.optInConsent)}.`,
      ),
    );
  }

  {
    const vt = us.vermontAct101S71 && typeof us.vermontAct101S71 === 'object' ? us.vermontAct101S71 : {};
    const ok = vt.effectiveDateIso === '2028-01-01' && vt.readinessProgramActive === true;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-11'],
        ok,
        ok
          ? 'Vermont Act 101 / VT S.71 readiness active with accurate effective date 2028-01-01.'
          : `Vermont Act 101 / S.71 gap: effectiveDateIso=${String(vt.effectiveDateIso)} (expected 2028-01-01), active=${String(vt.readinessProgramActive)}.`,
      ),
    );
  }

  {
    const s2925 = String(us.usSenateS2925Status || '');
    const il2994 = String(us.illinoisSb2994Status || '');
    const ok = s2925 === 'UNENACTED_PROPOSED_BILL' && il2994 === 'UNENACTED_PROPOSED_BILL';
    allEvals.push(
      makeEval(
        ruleMap['NEURO-12'],
        ok,
        ok
          ? 'US Senate S. 2925 and Illinois SB 2994 accurately tagged UNENACTED_PROPOSED_BILL.'
          : `Unenacted bill honesty mismatch (S.2925=${s2925 || 'MISSING'}, IL SB 2994=${il2994 || 'MISSING'}).`,
      ),
    );
  }

  // --- Profile: biophysics (NEURO-13..18) ---
  {
    const ratio = Number(bio.skullAttenuationRatio);
    const hype = bio.claimsCovertMindReading === true;
    const ok = !hype && Number.isFinite(ratio) && ratio >= 15 && ratio <= 80;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-13'],
        ok,
        ok
          ? `Honest surface-EEG skull attenuation ratio 1:${ratio} (within 1:15–1:80 biophysics envelope; zero mind-reading hype).`
          : `Biophysics honesty VETO: skullAttenuationRatio=1:${ratio}, claimsCovertMindReading=${String(hype)}.`,
      ),
    );
  }

  {
    const ok = bio.p300SideChannelBlockerActive === true && Number(bio.p300WindowSuppressionMs) >= 250;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-14'],
        ok,
        ok
          ? `P300 oddball ERP side-channel blocker active (${bio.p300WindowSuppressionMs} ms suppression window).`
          : 'P300 ERP oddball side-channel blocker disabled or insufficient suppression window (<250 ms).',
      ),
    );
  }

  {
    const eps = Number(bio.ldpEpsilon);
    const ok = bio.restingStateAlphaBetaLdpEnabled === true && Number.isFinite(eps) && eps > 0 && eps <= 2.0;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-15'],
        ok,
        ok
          ? `Resting-state alpha/beta ε-LDP biometric shield active (ε=${eps} <= 2.0).`
          : `Weak/disabled EEG re-identification LDP shield (enabled=${String(bio.restingStateAlphaBetaLdpEnabled)}, ε=${eps}).`,
      ),
    );
  }

  const snr = computeEpsilonLdpSnr({
    signalStdUv: bio.signalStdUv,
    noiseStdUv: bio.noiseStdUv,
    sensitivityDeltaF: bio.sensitivityDeltaF,
    epsilon: bio.ldpEpsilon,
  });
  {
    const ok = Number.isFinite(snr.snrLinear) && snr.snrLinear >= 2.0;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-16'],
        ok,
        ok
          ? `ε-LDP utility floor verified: SNR_LDP=${snr.snrLinear} (${snr.snrDb} dB) >= 2.0 linear.`
          : `ε-LDP signal destroyed: SNR_LDP=${snr.snrLinear} (${snr.snrDb} dB) < 2.0 usable floor.`,
      ),
    );
  }

  {
    const edf = bio.edfPlusHeader && typeof bio.edfPlusHeader === 'object' ? bio.edfPlusHeader : {};
    const ok =
      edf.patientIdScrubbed === true &&
      edf.recordingIdScrubbed === true &&
      edf.birthdateRemoved === true &&
      edf.rawNamePresent !== true;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-17'],
        ok,
        ok
          ? 'EDF+/BDF+ clinical header PII (patientId, recordingId, birthdate, name) scrubbed cleanly.'
          : 'EDF+/BDF+ header PII leak detected prior to export.',
      ),
    );
  }

  {
    const bufSec = Number(bio.transientBufferMaxSec);
    const ok = Number.isFinite(bufSec) && bufSec > 0 && bufSec <= 300 && bio.revocationZeroizeVerified === true;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-18'],
        ok,
        ok
          ? `Ephemeral epoch buffer (${bufSec} s <= 300 s) & cryptographic revocation zeroization verified.`
          : `Retention/zeroization violation (buffer=${bufSec} s, zeroize=${String(bio.revocationZeroizeVerified)}).`,
      ),
    );
  }

  // --- Profile: pqc-stream (NEURO-19..24) ---
  {
    const ok =
      stream.lslCleartextDisabled === true &&
      stream.sessionKem === 'ML-KEM-1024' &&
      stream.packetCipher === 'AES-256-GCM' &&
      stream.manifestAuth === 'ML-DSA-87';
    allEvals.push(
      makeEval(
        ruleMap['NEURO-19'],
        ok,
        ok
          ? 'LSL PQC wrapper active: ML-KEM-1024 + AES-256-GCM + ML-DSA-87 (cleartext multicast blocked).'
          : `Insecure LSL stream posture (cleartextDisabled=${String(stream.lslCleartextDisabled)}, kem=${String(stream.sessionKem)}, cipher=${String(stream.packetCipher)}).`,
      ),
    );
  }

  {
    const latMs = Number(stream.cryptoOverheadMs);
    const rawPerSample = stream.rawMlDsaPerSample === true;
    const ok = !rawPerSample && Number.isFinite(latMs) && latMs >= 0 && latMs <= 15.0;
    allEvals.push(
      makeEval(
        ruleMap['NEURO-20'],
        ok,
        ok
          ? `Closed-loop BCI PQC streaming overhead ${latMs} ms <= 15.0 ms budget.`
          : `BCI latency budget VETO (overhead=${latMs} ms, rawMlDsaPerSample=${String(rawPerSample)}).`,
      ),
    );
  }

  {
    const kemRes = verifyMlKem1024Capsule(att.mlKem1024);
    allEvals.push(makeEval(ruleMap['NEURO-21'], kemRes.valid, kemRes.reason));
  }

  {
    const dig = att.digests && typeof att.digests === 'object' ? att.digests : {};
    const ok =
      timingSafeHexMatch(dig.sha512Hex, recomputed.sha512Hex) &&
      timingSafeHexMatch(dig.sha3_512Hex, recomputed.sha3_512Hex) &&
      timingSafeHexMatch(dig.dualCombinerHex, recomputed.dualCombinerHex);
    allEvals.push(
      makeEval(
        ruleMap['NEURO-22'],
        ok,
        ok
          ? 'Canonical SHA-512 || SHA3-512 dual-hash digest verified via timingSafeEqual.'
          : 'Canonical SHA-512 || SHA3-512 digest mismatch (bundle tampered or unsigned).',
      ),
    );
  }

  {
    const mlRes = verifyMlDsa87Seal(recomputed.dualCombinerHex, att.mlDsa87, 'NEURO-EDF-LSL-AUDIT');
    allEvals.push(makeEval(ruleMap['NEURO-23'], mlRes.valid, mlRes.reason));
  }

  {
    const slhRes = verifySlhDsa256sSeal(recomputed.dualCombinerHex, att.slhDsa256s, 'NEURO-CONSENT-ARCHIVAL');
    allEvals.push(makeEval(ruleMap['NEURO-24'], slhRes.valid, slhRes.reason));
  }

  const scoped = profile === 'all' ? allEvals : allEvals.filter((e) => e.profile === profile);
  const passedCount = scoped.filter((e) => e.status === 'PASS').length;
  const warningCount = scoped.filter((e) => e.status === 'WARN').length;
  const failedCount = scoped.filter((e) => e.status === 'FAIL').length;
  const ok = failedCount === 0 && (!strict || warningCount === 0);
  const verdict = ok
    ? warningCount > 0
      ? 'ADVISORY_WARNINGS'
      : 'NEURO_PRIVACY_CERTIFIED'
    : 'NEURO_PRIVACY_VETOED';

  return {
    ok,
    verdict,
    profile,
    strict,
    cmvpFips140_3Validated: false,
    nonSaMdComplianceOnly: true,
    cmvpHonestyNotice:
      'Pure-JavaScript @noble/post-quantum verifier; NOT a NIST CMVP FIPS 140-3 validated module or regulated medical device (21 U.S.C. § 360j(o) / EU MDR Art. 2(1)).',
    ldpSnrMetrics: snr,
    totalRules: scoped.length,
    passedCount,
    warningCount,
    failedCount,
    scorePct: scoped.length > 0 ? Math.round((passedCount / scoped.length) * 10000) / 100 : 0,
    recomputedDigests: recomputed,
    evaluations: scoped,
  };
}

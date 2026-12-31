import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  ML_DSA_87_SIG_BYTES,
  ML_KEM_1024_CT_BYTES,
  NEURO_RULES,
  SLH_DSA_256S_SIG_BYTES,
  computeEpsilonLdpSnr,
  createGoldenNeuroBundle,
  createUnsignedGoldenNeuroBundle,
  formatNeuroCycloneDxCbom,
  formatNeuroSarif,
  listRulesByProfile,
  signNeuroBundle,
  verifyNeuroBundle,
} from '../src/index.mjs';

const PKG_ROOT = path.resolve(import.meta.dirname, '..');
const CLI_PATH = path.join(PKG_ROOT, 'bin', 'neuro-privacy-verify.mjs');
const ACTION_DIST_PATH = path.join(PKG_ROOT, 'dist', 'action.mjs');

const CANONICAL_LICENSE_SHA256 = 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30';
const CANONICAL_LIC_CLIENT_SHA256 = '7a14fbe29e17a40706239d961ae396a412741d275e82761c9d6c5e99c3da5222';

function cloneGolden() {
  return structuredClone(createGoldenNeuroBundle());
}

function mutateAndReSignMlDsa(mutator) {
  const b = structuredClone(createUnsignedGoldenNeuroBundle());
  mutator(b);
  return signNeuroBundle(b, { includeSlhDsa: false });
}

// --- 1. Golden 24/24 PASS & Registry Integrity ---

test('01. Golden neuro-privacy bundle passes all 24 rules (NEURO-01..24) with live FIPS 203/204/205 verification', () => {
  const rep = verifyNeuroBundle(createGoldenNeuroBundle(), { profile: 'all', strict: true });
  assert.equal(rep.ok, true);
  assert.equal(rep.verdict, 'NEURO_PRIVACY_CERTIFIED');
  assert.equal(rep.totalRules, 24);
  assert.equal(rep.passedCount, 24);
  assert.equal(rep.failedCount, 0);
  assert.equal(rep.warningCount, 0);
  assert.equal(rep.cmvpFips140_3Validated, false);
  assert.equal(rep.nonSaMdComplianceOnly, true);
});

test('02. Registry exposes exactly 24 rules across 4 balanced profiles (6 each)', () => {
  assert.equal(NEURO_RULES.length, 24);
  assert.equal(listRulesByProfile('eu-ai').length, 6);
  assert.equal(listRulesByProfile('us-states').length, 6);
  assert.equal(listRulesByProfile('biophysics').length, 6);
  assert.equal(listRulesByProfile('pqc-stream').length, 6);
});

// --- 2. Adversarial FAIL Tests for EU AI Act & Global Neurorights (NEURO-01..06) ---

test('03. NEURO-01 FAIL: Missing EU AI Act Art. 5(1)(a) subliminal neuro-manipulation guard rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.euAiAndGlobal.subliminalManipulationBlocked = false; }), { profile: 'eu-ai' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-01').status, 'FAIL');
});

test('04. NEURO-02 FAIL: Missing EU AI Act Art. 5(1)(b) cognitive vulnerability guard rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.euAiAndGlobal.vulnerabilityExploitationBlocked = false; }), { profile: 'eu-ai' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-02').status, 'FAIL');
});

test('05. NEURO-03 FAIL: EU AI Act Art. 5(1)(f) hard veto on WORKPLACE EEG emotion inference even with consent', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => {
    b.euAiAndGlobal.deploymentContext = 'workplace';
    b.euAiAndGlobal.emotionInferenceEnabled = true;
    b.euAiAndGlobal.strictMedicalOrSafetyException = false;
  }), { profile: 'eu-ai' });
  assert.equal(rep.ok, false);
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-03').status, 'FAIL');
});

test('06. NEURO-03 FAIL: EU AI Act Art. 5(1)(f) hard veto on EDUCATION EEG emotion inference', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => {
    b.euAiAndGlobal.deploymentContext = 'education';
    b.euAiAndGlobal.emotionInferenceEnabled = true;
    b.euAiAndGlobal.strictMedicalOrSafetyException = false;
  }), { profile: 'eu-ai' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-03').status, 'FAIL');
});

test('07. NEURO-04 FAIL: Chile Ley 21.383 (Girardi v. Emotiv) blocks unconsented commercialization', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.euAiAndGlobal.chileLey21383.rawCommercializationBlocked = false; }), { profile: 'eu-ai' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-04').status, 'FAIL');
});

test('08. NEURO-05 WARN/FAIL(--strict): Mislabeling UNESCO 2025 recommendation as BINDING_TREATY triggers warning', () => {
  const b = mutateAndReSignMlDsa((x) => { x.euAiAndGlobal.unescoRec2025Status = 'BINDING_TREATY'; });
  assert.equal(verifyNeuroBundle(b, { profile: 'eu-ai', strict: false }).evaluations.find((e) => e.id === 'NEURO-05').status, 'WARN');
  assert.equal(verifyNeuroBundle(b, { profile: 'eu-ai', strict: true }).ok, false);
});

test('09. NEURO-06 FAIL: Stale/incorrect IEEE 2794-2024 citation vetoed (must be IEEE 2794-2026)', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.euAiAndGlobal.ieeeReportingStandard = 'IEEE 2794-2024'; }), { profile: 'eu-ai' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-06').status, 'FAIL');
});

// --- 3. Adversarial FAIL Tests for All 5 Enacted US States + Unenacted Bills (NEURO-07..12) ---

test('10. NEURO-07 FAIL: Colorado HB 24-1058 missing Data Protection Assessment rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.usStates.coloradoHb241058.dpaCompleted = false; }), { profile: 'us-states' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-07').status, 'FAIL');
});

test('11. NEURO-08 FAIL: California SB 1223 missing Limit-Use SPI disclosure rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.usStates.californiaSb1223.limitUseDisclosureEnabled = false; }), { profile: 'us-states' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-08').status, 'FAIL');
});

test('12. NEURO-09 FAIL: Montana SB 163 missing judicial warrant gate rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.usStates.montanaSb163.judicialWarrantRequired = false; }), { profile: 'us-states' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-09').status, 'FAIL');
});

test('13. NEURO-09 FAIL: Montana SB 163 bundled third-party consent rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.usStates.montanaSb163.separateThirdPartyConsent = false; }), { profile: 'us-states' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-09').status, 'FAIL');
});

test('14. NEURO-10 FAIL: Connecticut SB 1295 misstated non-CNS scope rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.usStates.connecticutSb1295.statutoryScope = 'ALL_BIOMETRICS'; }), { profile: 'us-states' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-10').status, 'FAIL');
});

test('15. NEURO-11 FAIL: Vermont Act 101 / S.71 wrong effective date rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.usStates.vermontAct101S71.effectiveDateIso = '2026-01-01'; }), { profile: 'us-states' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-11').status, 'FAIL');
});

test('16. NEURO-12 WARN/FAIL(--strict): Claiming US Senate S. 2925 or IL SB 2994 as ENACTED_LAW flagged', () => {
  const b = mutateAndReSignMlDsa((x) => { x.usStates.usSenateS2925Status = 'ENACTED_LAW'; });
  assert.equal(verifyNeuroBundle(b, { profile: 'us-states', strict: false }).evaluations.find((e) => e.id === 'NEURO-12').status, 'WARN');
  assert.equal(verifyNeuroBundle(b, { profile: 'us-states', strict: true }).ok, false);
});

// --- 4. Biophysics, P300, ε-LDP SNR, EDF+ Scrubber & Zeroization (NEURO-13..18) ---

test('17. Exact computeEpsilonLdpSnr matches SNR_LDP = σ_sig² / (σ_noise² + 2·(Δf/ε)²)', () => {
  // σ_sig=18 -> 324; σ_noise=4 -> 16; Δf=6, ε=1.2 -> Δf/ε=5 -> 2*25=50; 324 / 66 = 4.909
  const res = computeEpsilonLdpSnr({ signalStdUv: 18, noiseStdUv: 4, sensitivityDeltaF: 6, epsilon: 1.2 });
  assert.equal(res.ldpNoiseVar, 50);
  assert.equal(res.snrLinear, 4.909);
  assert.ok(res.snrDb > 6.9 && res.snrDb < 6.92);
});

test('18. NEURO-13 FAIL: Unscientific covert mind-reading marketing claim vetoed', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.biophysics.claimsCovertMindReading = true; }), { profile: 'biophysics' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-13').status, 'FAIL');
});

test('19. NEURO-13 FAIL: Non-physical skull attenuation ratio 1:2 vetoed', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.biophysics.skullAttenuationRatio = 2; }), { profile: 'biophysics' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-13').status, 'FAIL');
});

test('20. NEURO-14 FAIL: Disabled P300 oddball ERP side-channel blocker rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.biophysics.p300SideChannelBlockerActive = false; }), { profile: 'biophysics' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-14').status, 'FAIL');
});

test('21. NEURO-15 FAIL: Excessive privacy budget ε=5.0 (>2.0 ceiling) leaks alpha/beta biometric ID', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.biophysics.ldpEpsilon = 5.0; }), { profile: 'biophysics' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-15').status, 'FAIL');
});

test('22. NEURO-16 FAIL: Over-noised ε=0.1 destroys utility SNR_LDP below 2.0 floor', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.biophysics.ldpEpsilon = 0.1; }), { profile: 'biophysics' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-16').status, 'FAIL');
});

test('23. NEURO-17 FAIL: Unscrubbed EDF+ clinical header raw patient name rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.biophysics.edfPlusHeader.rawNamePresent = true; }), { profile: 'biophysics' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-17').status, 'FAIL');
});

test('24. NEURO-17 FAIL: Unscrubbed EDF+ birthdate rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.biophysics.edfPlusHeader.birthdateRemoved = false; }), { profile: 'biophysics' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-17').status, 'FAIL');
});

test('25. NEURO-18 FAIL: Transient raw EEG buffer >300s rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.biophysics.transientBufferMaxSec = 900; }), { profile: 'biophysics' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-18').status, 'FAIL');
});

test('26. NEURO-18 FAIL: Missing revocation zeroization rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.biophysics.revocationZeroizeVerified = false; }), { profile: 'biophysics' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-18').status, 'FAIL');
});

// --- 5. LSL PQC Streaming & Cryptographic Tamper Rejection (NEURO-19..24) ---

test('27. NEURO-19 FAIL: Cleartext multicast LSL stream vetoed', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.pqcStream.lslCleartextDisabled = false; }), { profile: 'pqc-stream' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-19').status, 'FAIL');
});

test('28. NEURO-19 FAIL: Classical ECDH instead of ML-KEM-1024 on LSL rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.pqcStream.sessionKem = 'X25519'; }), { profile: 'pqc-stream' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-19').status, 'FAIL');
});

test('29. NEURO-20 FAIL: Raw per-sample ML-DSA-87 on 500 Hz EEG stream vetoed', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.pqcStream.rawMlDsaPerSample = true; }), { profile: 'pqc-stream' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-20').status, 'FAIL');
});

test('30. NEURO-20 FAIL: Closed-loop BCI crypto latency >15 ms rejected', () => {
  const rep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => { b.pqcStream.cryptoOverheadMs = 24.5; }), { profile: 'pqc-stream' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-20').status, 'FAIL');
});

test('31. NEURO-21 FAIL: Truncated ML-KEM-1024 ciphertext rejected', () => {
  const g = cloneGolden();
  g.pqcAttestation.mlKem1024.cipherTextBase64 = Buffer.alloc(64).toString('base64');
  const rep = verifyNeuroBundle(g, { profile: 'pqc-stream' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-21').status, 'FAIL');
});

test('32. NEURO-21 confirms exact 1,568-byte ML-KEM-1024 ciphertext', () => {
  const g = cloneGolden();
  assert.equal(Buffer.from(g.pqcAttestation.mlKem1024.cipherTextBase64, 'base64').length, ML_KEM_1024_CT_BYTES);
});

test('33. NEURO-22/23/24 FAIL: 1-byte mutation in signed neuro bundle breaks digest, ML-DSA-87, AND SLH-DSA-256s', () => {
  const g = cloneGolden();
  g.biophysics.ldpEpsilon = 1.21;
  const rep = verifyNeuroBundle(g, { profile: 'pqc-stream' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-22').status, 'FAIL');
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-23').status, 'FAIL');
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-24').status, 'FAIL');
});

test('34. NEURO-23 FAIL: 1-bit flip inside 4,627-byte ML-DSA-87 signature rejected live', () => {
  const g = cloneGolden();
  const sig = Buffer.from(g.pqcAttestation.mlDsa87.signatureBase64, 'base64');
  assert.equal(sig.length, ML_DSA_87_SIG_BYTES);
  sig[0] ^= 0x01;
  g.pqcAttestation.mlDsa87.signatureBase64 = sig.toString('base64');
  const rep = verifyNeuroBundle(g, { profile: 'pqc-stream' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-23').status, 'FAIL');
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-24').status, 'PASS');
});

test('35. NEURO-24 FAIL: 1-bit flip inside 29,792-byte SLH-DSA-SHAKE-256s signature rejected live', () => {
  const g = cloneGolden();
  const sig = Buffer.from(g.pqcAttestation.slhDsa256s.signatureBase64, 'base64');
  assert.equal(sig.length, SLH_DSA_256S_SIG_BYTES);
  sig[42] ^= 0x80;
  g.pqcAttestation.slhDsa256s.signatureBase64 = sig.toString('base64');
  const rep = verifyNeuroBundle(g, { profile: 'pqc-stream' });
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-24').status, 'FAIL');
  assert.equal(rep.evaluations.find((e) => e.id === 'NEURO-23').status, 'PASS');
});

test('36. NEURO-23 FAIL: Downgrade algorithm name in ML-DSA seal rejected', () => {
  const g = cloneGolden();
  g.pqcAttestation.mlDsa87.algorithm = 'RSA-2048';
  assert.equal(verifyNeuroBundle(g, { profile: 'pqc-stream' }).evaluations.find((e) => e.id === 'NEURO-23').status, 'FAIL');
});

test('37. NEURO-24 FAIL: Missing SLH-DSA-256s archival consent seal rejected', () => {
  const g = cloneGolden();
  delete g.pqcAttestation.slhDsa256s;
  assert.equal(verifyNeuroBundle(g, { profile: 'pqc-stream' }).evaluations.find((e) => e.id === 'NEURO-24').status, 'FAIL');
});

// --- 6. SARIF 2.1.0, CycloneDX 1.6 CBOM, CLI, Action & Canonical Stamps ---

test('38. SARIF 2.1.0 exporter emits 0 errors on golden bundle and flags NEURO-03 on workplace emotion ban', () => {
  const okSarif = formatNeuroSarif(verifyNeuroBundle(createGoldenNeuroBundle()), 'ok.json');
  assert.equal(okSarif.version, '2.1.0');
  assert.equal(okSarif.runs[0].tool.driver.rules.length, 24);
  assert.equal(okSarif.runs[0].results.length, 0);

  const badRep = verifyNeuroBundle(mutateAndReSignMlDsa((b) => {
    b.euAiAndGlobal.deploymentContext = 'workplace';
    b.euAiAndGlobal.emotionInferenceEnabled = true;
  }));
  const badSarif = formatNeuroSarif(badRep, 'workplace.json');
  assert.ok(badSarif.runs[0].results.some((r) => r.ruleId === 'NEURO-03'));
});

test('39. CycloneDX 1.6 CBOM lists ML-KEM-1024, ML-DSA-87, SLH-DSA-SHAKE-256s, AES-256-GCM & Non-SaMD prop', () => {
  const cbom = formatNeuroCycloneDxCbom(verifyNeuroBundle(createGoldenNeuroBundle()), 'golden.json');
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.equal(cbom.components.length, 4);
  assert.ok(cbom.metadata.properties.some((p) => p.name === 'syzygy:neuro:non-samd' && p.value === 'true'));
});

test('40. CLI --self-test exits 0 with 24/24 PASS JSON output', () => {
  const res = spawnSync(process.execPath, [CLI_PATH, '--self-test', '--json', '--quiet'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.passedCount, 24);
});

test('41. CLI verify exits 2 on EU AI Act Art. 5 workplace emotion inference violation', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'neuro-cli-'));
  try {
    const f = path.join(tmp, 'bad.json');
    const bad = cloneGolden();
    bad.euAiAndGlobal.deploymentContext = 'workplace';
    bad.euAiAndGlobal.emotionInferenceEnabled = true;
    fs.writeFileSync(f, JSON.stringify(bad));
    const res = spawnSync(process.execPath, [CLI_PATH, 'verify', f, '--json', '--quiet'], { encoding: 'utf8' });
    assert.equal(res.status, 2);
    assert.equal(JSON.parse(res.stdout).verdict, 'NEURO_PRIVACY_VETOED');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('42. CLI rules --json returns all 24 rules', () => {
  const res = spawnSync(process.execPath, [CLI_PATH, 'rules', '--json', '--quiet'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  assert.equal(JSON.parse(res.stdout).length, 24);
});

test('43. CLI sample generates valid signed golden JSON that passes verify', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'neuro-sample-'));
  try {
    const f = path.join(tmp, 'sample.json');
    assert.equal(spawnSync(process.execPath, [CLI_PATH, 'sample', '--out', f, '--quiet'], { encoding: 'utf8' }).status, 0);
    const r2 = spawnSync(process.execPath, [CLI_PATH, 'verify', f, '--json', '--quiet'], { encoding: 'utf8' });
    assert.equal(r2.status, 0);
    assert.equal(JSON.parse(r2.stdout).passedCount, 24);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('44. CLI verify --sarif-out & --cbom-out writes valid files', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'neuro-out-'));
  try {
    const bundleFile = path.join(tmp, 'in.json');
    const sarifFile = path.join(tmp, 'out.sarif');
    const cbomFile = path.join(tmp, 'out.cbom.json');
    fs.writeFileSync(bundleFile, JSON.stringify(createGoldenNeuroBundle()));
    const r = spawnSync(process.execPath, [CLI_PATH, 'verify', bundleFile, '--sarif-out', sarifFile, '--cbom-out', cbomFile, '--quiet'], { encoding: 'utf8' });
    assert.equal(r.status, 0);
    assert.equal(JSON.parse(fs.readFileSync(sarifFile, 'utf8')).version, '2.1.0');
    assert.equal(JSON.parse(fs.readFileSync(cbomFile, 'utf8')).specVersion, '1.6');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('45. CLI version & --help exit 0 cleanly', () => {
  const rv = spawnSync(process.execPath, [CLI_PATH, 'version', '--quiet'], { encoding: 'utf8' });
  assert.equal(rv.status, 0);
  assert.ok(rv.stdout.includes('@syzygy-pqc/neuro-privacy-verify@1.0.0'));
  const rh = spawnSync(process.execPath, [CLI_PATH, '--help', '--quiet'], { encoding: 'utf8' });
  assert.equal(rh.status, 0);
  assert.ok(rh.stdout.includes('neuro-privacy-verify'));
});

test('46. Pre-bundled Node 24 GitHub Action dist/action.mjs executes offline with 24/24 PASS', () => {
  assert.equal(fs.existsSync(ACTION_DIST_PATH), true);
  const res = spawnSync(process.execPath, [ACTION_DIST_PATH], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const parsed = JSON.parse(res.stdout.trim());
  assert.equal(parsed.ok, true);
  assert.equal(parsed.passed, '24/24');
});

test('47. Empty / malformed bundle fails closed cleanly without throwing', () => {
  const rep = verifyNeuroBundle({}, { profile: 'all', strict: true });
  assert.equal(rep.ok, false);
  assert.equal(rep.verdict, 'NEURO_PRIVACY_VETOED');
  assert.ok(rep.failedCount >= 18);
});

test('48. Non-finite epsilon in computeEpsilonLdpSnr fails closed safely (0 linear SNR)', () => {
  const res = computeEpsilonLdpSnr({ signalStdUv: 18, noiseStdUv: 4, sensitivityDeltaF: 6, epsilon: Number.NaN });
  assert.equal(res.snrLinear, 0);
});

test('49. Verbatim Apache-2.0 LICENSE matches canonical SHA-256 (with standalone fallback)', () => {
  const sharedLic = path.resolve(PKG_ROOT, '..', '_shared', 'LICENSE-2.0-OFFICIAL.txt');
  const expected = fs.existsSync(sharedLic)
    ? crypto.createHash('sha256').update(fs.readFileSync(sharedLic)).digest('hex')
    : CANONICAL_LICENSE_SHA256;
  const actual = crypto.createHash('sha256').update(fs.readFileSync(path.join(PKG_ROOT, 'LICENSE'))).digest('hex');
  assert.equal(actual, expected);
});

test('50. Verbatim bin/_syzygyLicenseClient.mjs matches canonical SHA-256 (with standalone fallback)', () => {
  const sharedClient = path.resolve(PKG_ROOT, '..', '_shared', 'syzygyLicenseClient.mjs');
  const expected = fs.existsSync(sharedClient)
    ? crypto.createHash('sha256').update(fs.readFileSync(sharedClient)).digest('hex')
    : CANONICAL_LIC_CLIENT_SHA256;
  const actual = crypto
    .createHash('sha256')
    .update(fs.readFileSync(path.join(PKG_ROOT, 'bin', '_syzygyLicenseClient.mjs')))
    .digest('hex');
  assert.equal(actual, expected);
});

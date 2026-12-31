import { createRequire as __syzReq } from 'node:module'; const require = __syzReq(import.meta.url);

// packages/syzygy-neuro-privacy-verify/src/actionEntry.mjs
import fs2 from "node:fs";
import path from "node:path";

// packages/syzygy-neuro-privacy-verify/bin/_syzygyLicenseClient.mjs
import crypto from "node:crypto";
import fs from "node:fs";
var CANON_ORIGIN = "https://syzygy-pqc.eu";
var LICENSE_ARTIFACT_CLASS = "SYZYGY-CUSTOMER-LICENSE-V1";
var CRL_ARTIFACT_CLASS = "SYZYGY-LICENSE-CRL-V1";
var ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
var ML_DSA_87_SIGNATURE_BYTES = 4627;
var ML_DSA_87_SPKI_DER_PREFIX_HEX = "30820a32300b060960864801650304031303820a2100";
var DEFAULT_SYZYGY_PINNED_SPKI_PEM = [
  "-----BEGIN PUBLIC KEY-----",
  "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",
  "krEvs0pTS/AAbrZsXlPsyQvMgD9tiQ==",
  "-----END PUBLIC KEY-----",
  ""
].join("\n");
function pemToDerBuffer(spkiPem) {
  const clean2 = String(spkiPem || "").replace(/-----BEGIN PUBLIC KEY-----/g, "").replace(/-----END PUBLIC KEY-----/g, "").replace(/\s+/g, "");
  if (!clean2 || !/^[A-Za-z0-9+/=]+$/.test(clean2)) return null;
  const der = Buffer.from(clean2, "base64");
  return der.length > 0 ? der : null;
}
function spkiPemToRawMlDsa87Bytes(spkiPem) {
  const der = pemToDerBuffer(spkiPem);
  if (!der || der.length !== 22 + ML_DSA_87_PUBLIC_KEY_BYTES) return null;
  const prefixHex = der.subarray(0, 22).toString("hex");
  if (prefixHex !== ML_DSA_87_SPKI_DER_PREFIX_HEX) return null;
  return new Uint8Array(der.subarray(22));
}
function spkiPemToRawMlDsa87Hex(spkiPem) {
  const raw = spkiPemToRawMlDsa87Bytes(spkiPem);
  return raw ? Buffer.from(raw).toString("hex") : null;
}
var DEFAULT_SYZYGY_PINNED_RAW_HEX = spkiPemToRawMlDsa87Hex(DEFAULT_SYZYGY_PINNED_SPKI_PEM);
function canonicalizeValue(v) {
  if (Array.isArray(v)) return v.map(canonicalizeValue);
  if (v && typeof v === "object") {
    const out = {};
    for (const k of Object.keys(v).sort()) {
      if (v[k] !== void 0) out[k] = canonicalizeValue(v[k]);
    }
    return out;
  }
  return v;
}
function stableCanonicalize(v) {
  return JSON.stringify(canonicalizeValue(v));
}
function timingSafeBufferEqual(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}
function timingSafeStringEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  return ba.length === 0 ? true : crypto.timingSafeEqual(ba, bb);
}
function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const na = a.trim().toLowerCase();
  const nb = b.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(na) || na.length !== nb.length || na.length % 2 !== 0) return false;
  return crypto.timingSafeEqual(Buffer.from(na, "hex"), Buffer.from(nb, "hex"));
}
function buildDualSigV2Transcript(payloadStr, { kid, artifactClass, tier = "LATTICE-ONLY" }) {
  const payloadBuf = Buffer.isBuffer(payloadStr) ? payloadStr : Buffer.from(String(payloadStr), "utf8");
  const domain = `DUAL-SIG-V2:${artifactClass}`;
  const sha512Hex = crypto.createHash("sha512").update(`SYZYGY-V2-SHA2:${domain}:`, "utf8").update(payloadBuf).digest("hex");
  const sha3_512Hex = crypto.createHash("sha3-512").update(`SYZYGY-V2-SHA3:${domain}:`, "utf8").update(payloadBuf).digest("hex");
  const combinedHex = `${sha512Hex}${sha3_512Hex}`;
  const transcript = Buffer.concat([
    Buffer.from(`SYZYGY-DUAL-PQC-V2|${tier}|${kid}|${artifactClass}|${combinedHex}|`, "utf8"),
    payloadBuf
  ]);
  return { domain, sha512Hex, sha3_512Hex, combinedHex, transcript };
}
function resolveEffectivePin(opts = {}) {
  const defaultDer = pemToDerBuffer(DEFAULT_SYZYGY_PINNED_SPKI_PEM);
  if (!opts.pinnedSpkiPem) {
    return { ok: true, pem: DEFAULT_SYZYGY_PINNED_SPKI_PEM, der: defaultDer, raw: spkiPemToRawMlDsa87Bytes(DEFAULT_SYZYGY_PINNED_SPKI_PEM) };
  }
  const customDer = pemToDerBuffer(opts.pinnedSpkiPem);
  if (!customDer) return { ok: false, reason: "INVALID_PINNED_SPKI_PEM" };
  const matchesDefault = timingSafeBufferEqual(customDer, defaultDer);
  if (!matchesDefault && opts.allowCustomPin !== true) {
    return { ok: false, reason: "CUSTOM_PIN_REQUIRES_ALLOW_CUSTOM_PIN" };
  }
  const raw = spkiPemToRawMlDsa87Bytes(opts.pinnedSpkiPem);
  if (!raw) return { ok: false, reason: "INVALID_ML_DSA_87_SPKI_HEADER" };
  return { ok: true, pem: opts.pinnedSpkiPem, der: customDer, raw };
}
function verifyMlDsa87Signature(transcriptBuf, sigBytes, pin, opts = {}) {
  if (!Buffer.isBuffer(sigBytes) || sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES) {
    return { verified: false, mode: "REJECTED", reason: "INVALID_ML_DSA_87_SIGNATURE_LENGTH" };
  }
  if (typeof opts.verifyMlDsa87 === "function") {
    try {
      const ok = Boolean(opts.verifyMlDsa87(new Uint8Array(transcriptBuf), new Uint8Array(sigBytes), new Uint8Array(pin.raw)));
      return ok ? { verified: true, mode: "CALLBACK_ML_DSA_87", reason: null } : { verified: false, mode: "CALLBACK_ML_DSA_87", reason: "ML_DSA_87_SIGNATURE_INVALID" };
    } catch {
      return { verified: false, mode: "CALLBACK_ML_DSA_87", reason: "ML_DSA_87_CALLBACK_ERROR" };
    }
  }
  try {
    const keyObj = crypto.createPublicKey(pin.pem);
    const ok = crypto.verify(null, transcriptBuf, keyObj, sigBytes);
    return ok ? { verified: true, mode: "NATIVE_OPENSSL_ML_DSA_87", reason: null } : { verified: false, mode: "NATIVE_OPENSSL_ML_DSA_87", reason: "ML_DSA_87_SIGNATURE_INVALID" };
  } catch (err) {
    const code = err && typeof err === "object" ? String(err.code || "") : "";
    const msg = err instanceof Error ? err.message : String(err);
    if (code === "ERR_INVALID_ARG_VALUE" || /unsupported|unknown|unrecognized|not supported|error:0308010c/i.test(msg)) {
      return { verified: false, mode: "FAIL_CLOSED_UNSUPPORTED_RUNTIME", reason: "ML_DSA_87_NATIVE_UNSUPPORTED_PROVIDE_VERIFY_CALLBACK" };
    }
    return { verified: false, mode: "FAIL_CLOSED_RUNTIME_ERROR", reason: "ML_DSA_87_VERIFY_RUNTIME_ERROR" };
  }
}
function matchesAllowedOrgBoundary(ciOrgRaw, allowedOrgDomains) {
  const ciOrg = String(ciOrgRaw || "").trim().toLowerCase();
  if (!ciOrg || !Array.isArray(allowedOrgDomains) || allowedOrgDomains.length === 0) return true;
  for (const rawEntry of allowedOrgDomains) {
    const entry = String(rawEntry || "").trim().toLowerCase().replace(/^@/, "");
    if (!entry) continue;
    const label = entry.includes(".") ? entry.split(".")[0] : entry;
    if (ciOrg === entry || ciOrg === label || ciOrg.endsWith(`.${entry}`)) {
      return true;
    }
  }
  return false;
}
function parseJsonOrBase64(raw) {
  const s = String(raw || "").trim();
  if (!s) return null;
  if (s.startsWith("{")) return JSON.parse(s);
  if (fs.existsSync(s)) return JSON.parse(fs.readFileSync(s, "utf8"));
  const decoded = Buffer.from(s, "base64").toString("utf8").trim();
  return decoded.startsWith("{") ? JSON.parse(decoded) : null;
}
function resolveSyzygyLicense(argv = process.argv.slice(2), env = process.env) {
  const readFlag = (name) => {
    const idx = argv.indexOf(name);
    if (idx !== -1 && argv[idx + 1]) return argv[idx + 1];
    const eq = argv.find((a) => a.startsWith(`${name}=`));
    return eq ? eq.slice(name.length + 1) : null;
  };
  const licSource = readFlag("--license") || env.SYZYGY_LICENSE || null;
  const crlSource = readFlag("--crl") || env.SYZYGY_CRL || null;
  try {
    const certificate = licSource ? parseJsonOrBase64(licSource) : null;
    if (licSource && !certificate) {
      return { present: true, certificate: null, crl: null, parseError: "UNREADABLE_OR_INVALID_LICENSE_SOURCE" };
    }
    const crl = crlSource ? parseJsonOrBase64(crlSource) : null;
    if (crlSource && !crl) {
      return { present: Boolean(licSource), certificate, crl: null, parseError: "UNREADABLE_OR_INVALID_CRL_SOURCE" };
    }
    return {
      present: Boolean(licSource),
      certificate,
      crl,
      parseError: null
    };
  } catch (err) {
    return { present: Boolean(licSource), certificate: null, crl: null, parseError: err instanceof Error ? err.message : String(err) };
  }
}
function verifySyzygyCrlOffline(crlObj, opts = {}) {
  const reasons = [];
  const nowMs = opts.nowMs ?? Date.now();
  if (!crlObj || typeof crlObj !== "object") {
    return { valid: false, reasons: ["MISSING_CRL"], revokedIds: /* @__PURE__ */ new Set() };
  }
  if (crlObj.format !== "syzygy-crl-v1") reasons.push(`UNSUPPORTED_CRL_FORMAT:${String(crlObj.format || "")}`);
  const nextUpdateMs = Date.parse(crlObj.nextUpdateIso);
  if (!Number.isFinite(nextUpdateMs) || nextUpdateMs <= nowMs) reasons.push(`CRL_EXPIRED:${String(crlObj.nextUpdateIso || "")}`);
  if (!Array.isArray(crlObj.revoked)) reasons.push("MALFORMED_CRL_REVOKED_LIST");
  if (typeof crlObj.kid !== "string" || !crlObj.kid.trim()) reasons.push("MISSING_CRL_KID");
  if (typeof crlObj.sigB64 !== "string" || !crlObj.sigB64.trim()) reasons.push("MISSING_CRL_SIGNATURE");
  const pin = resolveEffectivePin(opts);
  if (!pin.ok) reasons.push(pin.reason);
  let cryptoMode = "REJECTED";
  if (reasons.length === 0) {
    const canonicalCrlBody = JSON.stringify({
      format: crlObj.format,
      issuedAtIso: crlObj.issuedAtIso,
      nextUpdateIso: crlObj.nextUpdateIso,
      count: crlObj.count,
      revoked: crlObj.revoked
    });
    const { transcript } = buildDualSigV2Transcript(canonicalCrlBody, {
      kid: crlObj.kid,
      artifactClass: CRL_ARTIFACT_CLASS,
      tier: "LATTICE-ONLY"
    });
    const sigBytes = Buffer.from(crlObj.sigB64, "base64");
    const sigRes = verifyMlDsa87Signature(transcript, sigBytes, pin, opts);
    cryptoMode = sigRes.mode;
    if (!sigRes.verified) reasons.push(`CRL_${sigRes.reason || "SIGNATURE_INVALID"}`);
  }
  const revokedIds = new Set(
    reasons.length === 0 && Array.isArray(crlObj.revoked) ? crlObj.revoked.filter((r) => r && typeof r.id === "string").map((r) => r.id) : []
  );
  return { valid: reasons.length === 0, cryptoMode, reasons, revokedIds };
}
function verifySyzygyLicenseOffline(certObj, opts = {}) {
  const reasons = [];
  const warnings = [];
  const nowMs = opts.nowMs ?? Date.now();
  if (!certObj || typeof certObj !== "object") {
    return { valid: false, tier: "FREE", cryptoMode: "REJECTED", reasons: ["MISSING_LICENSE"], warnings };
  }
  const fmt = certObj.format;
  if (fmt !== "syzygy-lic-v1" && fmt !== "syzygy-lic-v2") {
    reasons.push(`UNSUPPORTED_FORMAT:${String(fmt || "")}`);
  }
  const claims = certObj.claims;
  if (!claims || typeof claims !== "object" || !claims.licenseId || !claims.expiresAtIso) {
    return { valid: false, tier: "FREE", cryptoMode: "REJECTED", reasons: [...reasons, "MISSING_CLAIMS"], warnings };
  }
  const expMs = Date.parse(claims.expiresAtIso);
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    reasons.push(`LICENSE_EXPIRED:${String(claims.expiresAtIso)}`);
  }
  const expectedCanonical = stableCanonicalize(claims);
  if (typeof certObj.canonicalPayload === "string" && !timingSafeStringEqual(certObj.canonicalPayload, expectedCanonical)) {
    reasons.push("CANONICAL_PAYLOAD_CLAIMS_MISMATCH");
  }
  const pin = resolveEffectivePin(opts);
  if (!pin.ok) reasons.push(pin.reason);
  const sigObj = certObj.signature;
  const sigHex = typeof sigObj?.mlDsa87?.signatureHex === "string" ? sigObj.mlDsa87.signatureHex.trim() : "";
  if (!sigObj || typeof sigObj !== "object" || !sigHex) {
    reasons.push("MISSING_ML_DSA_87_SIGNATURE");
  }
  if (pin.ok) {
    for (const embeddedPem of [certObj.verification?.publicKeyPem, sigObj?.mlDsa87?.publicKeyPem]) {
      if (typeof embeddedPem === "string" && embeddedPem.trim()) {
        const embDer = pemToDerBuffer(embeddedPem);
        if (!embDer || !timingSafeBufferEqual(embDer, pin.der)) {
          reasons.push("EMBEDDED_PUBKEY_PIN_MISMATCH");
        }
      }
    }
  }
  const kid = String(sigObj?.kid || certObj.verification?.kid || "").trim();
  const artifactClass = String(sigObj?.artifactClass || LICENSE_ARTIFACT_CLASS);
  const sigTier = String(sigObj?.tier || "LATTICE-ONLY");
  if (!kid) reasons.push("MISSING_SIGNATURE_KID");
  const { sha512Hex, sha3_512Hex, combinedHex, transcript } = buildDualSigV2Transcript(expectedCanonical, {
    kid,
    artifactClass,
    tier: sigTier
  });
  const dualDigest = sigObj?.dualDigest;
  if (!dualDigest || typeof dualDigest !== "object" || !dualDigest.sha512Hex || !dualDigest.sha3_512Hex) {
    reasons.push("MISSING_DUAL_DIGEST");
  } else {
    if (!timingSafeHexEqual(dualDigest.sha512Hex, sha512Hex)) reasons.push("SHA512_PAYLOAD_DIGEST_MISMATCH");
    if (!timingSafeHexEqual(dualDigest.sha3_512Hex, sha3_512Hex)) reasons.push("SHA3_512_PAYLOAD_DIGEST_MISMATCH");
    if (dualDigest.combinedHex && !timingSafeHexEqual(dualDigest.combinedHex, combinedHex)) {
      reasons.push("COMBINED_DIGEST_MISMATCH");
    }
  }
  let cryptoMode = "REJECTED";
  if (pin.ok && sigHex && kid) {
    if (!/^[0-9a-f]+$/i.test(sigHex) || sigHex.length !== ML_DSA_87_SIGNATURE_BYTES * 2) {
      reasons.push("INVALID_ML_DSA_87_SIGNATURE_HEX");
    } else {
      const sigRes = verifyMlDsa87Signature(transcript, Buffer.from(sigHex, "hex"), pin, opts);
      cryptoMode = sigRes.mode;
      if (!sigRes.verified) reasons.push(sigRes.reason || "ML_DSA_87_SIGNATURE_INVALID");
    }
  }
  if (opts.crlObj !== void 0 && opts.crlObj !== null) {
    const crlVerdict = verifySyzygyCrlOffline(opts.crlObj, opts);
    if (!crlVerdict.valid) {
      reasons.push(...crlVerdict.reasons);
    } else if (crlVerdict.revokedIds.has(claims.licenseId)) {
      const entry = opts.crlObj.revoked.find((r) => r && r.id === claims.licenseId);
      reasons.push(`LICENSE_REVOKED:${entry?.code || "REVOKED"}`);
    }
  }
  const ciOrg = String(opts.env?.GITHUB_REPOSITORY_OWNER || opts.env?.CI_PROJECT_NAMESPACE || "").trim().toLowerCase();
  let orgMatched = true;
  if (ciOrg && Array.isArray(claims.allowedOrgDomains) && claims.allowedOrgDomains.length > 0) {
    orgMatched = matchesAllowedOrgBoundary(ciOrg, claims.allowedOrgDomains);
    if (!orgMatched) {
      const strictOrg = opts.enforceOrgMatch === true || claims.seatPolicy?.mode === "STRICT_CI_ENV";
      if (strictOrg) {
        reasons.push(`CI_ORG_DOMAIN_MISMATCH:${ciOrg}`);
      } else {
        warnings.push(`SOFT_SEAT_ORG_NOTICE:CI org '${ciOrg}' outside licensed org boundary`);
      }
    }
  }
  const valid = reasons.length === 0;
  const tier = valid ? claims.tier || "PRO" : "FREE";
  return {
    valid,
    format: fmt,
    cryptoMode,
    tier,
    licenseId: claims.licenseId,
    orgName: claims.customerName || claims.customerEmail || "Licensed Organization",
    expiresAtIso: claims.expiresAtIso,
    features: valid && Array.isArray(claims.features) ? claims.features : [],
    divisionScope: claims.divisionScope || null,
    orgMatched,
    reasons,
    warnings
  };
}
function formatCiAttestationBadge(verdict) {
  if (!verdict || !verdict.valid) return null;
  const until = String(verdict.expiresAtIso || "").slice(0, 10);
  return `SYZYGY ML-DSA-87 Attested [${verdict.tier}] for ${verdict.orgName} \xB7 Valid thru ${until} \xB7 Verify: ${CANON_ORIGIN}/api/pay/verify-license`;
}

// packages/syzygy-neuro-privacy-verify/src/rules.mjs
var NEURO_RULES = Object.freeze([
  // Profile: eu-ai (NEURO-01..06)
  { id: "NEURO-01", profile: "eu-ai", severity: "CRITICAL", standard: "EU AI Act (EU) 2024/1689 Art. 5(1)(a)", title: "Prohibition on Subliminal / Covert Neuro-Manipulative Techniques (\u20AC35M / 7%)" },
  { id: "NEURO-02", profile: "eu-ai", severity: "CRITICAL", standard: "EU AI Act (EU) 2024/1689 Art. 5(1)(b)", title: "Prohibition on Exploiting Cognitive / Neuro-Developmental Vulnerabilities" },
  { id: "NEURO-03", profile: "eu-ai", severity: "CRITICAL", standard: "EU AI Act Art. 5(1)(f) (Live Feb 2, 2025)", title: "Absolute Veto on Workplace/School Emotion Inference Even With User Consent" },
  { id: "NEURO-04", profile: "eu-ai", severity: "CRITICAL", standard: "Chile Ley 21.383 (Girardi v. Emotiv)", title: "Informed Neural Consent, Raw-Data Commercialization Prohibition & Deletion Right" },
  { id: "NEURO-05", profile: "eu-ai", severity: "MEDIUM", standard: "UNESCO SHS/BIO/REC-NEURO/2025", title: "UNESCO Neurotechnology Recommendation Explicitly Tagged NON_BINDING_SOFT_LAW" },
  { id: "NEURO-06", profile: "eu-ai", severity: "CRITICAL", standard: "IEEE Std 2794-2026", title: "IEEE 2794-2026 Neural Interface Reporting Standard Alignment (NOT 2024)" },
  // Profile: us-states (NEURO-07..12)
  { id: "NEURO-07", profile: "us-states", severity: "CRITICAL", standard: "Colorado HB 24-1058 (CPA)", title: "Neural Data Sensitive-Category Opt-In Consent & Data Protection Assessment" },
  { id: "NEURO-08", profile: "us-states", severity: "CRITICAL", standard: "California SB 1223 (CCPA/CPRA)", title: "Neural Data Sensitive Personal Information (SPI) Limit-Use & No-Sale Guard" },
  { id: "NEURO-09", profile: "us-states", severity: "CRITICAL", standard: "Montana SB 163", title: "Per-Purpose Consent, Separate Third-Party Consent & Judicial Warrant Gate" },
  { id: "NEURO-10", profile: "us-states", severity: "CRITICAL", standard: "Connecticut SB 1295 (CTDPA)", title: "Central Nervous System (CNS-Only) Statutory Neural Scope & Opt-In Consent" },
  { id: "NEURO-11", profile: "us-states", severity: "CRITICAL", standard: "Vermont Act 101 & VT S.71 (Eff. Jan 1, 2028)", title: "Vermont Neural Data Protection & Accurate 2028-01-01 Effective Date Tagging" },
  { id: "NEURO-12", profile: "us-states", severity: "MEDIUM", standard: "US Senate S. 2925 & IL SB 2994", title: "Unenacted Bills Explicitly Tagged UNENACTED_PROPOSED_BILL" },
  // Profile: biophysics (NEURO-13..18)
  { id: "NEURO-13", profile: "biophysics", severity: "CRITICAL", standard: "EEG Skull Conductivity Biophysics", title: "Honest 1:15\u20131:80 Skull Attenuation Model (Veto Unscientific Mind-Reading Claims)" },
  { id: "NEURO-14", profile: "biophysics", severity: "CRITICAL", standard: "P300 ERP Side-Channel Defense", title: "Active P300 (250\u2013500 ms) Oddball Concealment / Jitter Side-Channel Blocker" },
  { id: "NEURO-15", profile: "biophysics", severity: "CRITICAL", standard: "Resting-State Alpha/Beta \u03B5-LDP", title: "Bounded Local Differential Privacy (0 < \u03B5 <= 2.0) Against EEG Re-Identification" },
  { id: "NEURO-16", profile: "biophysics", severity: "CRITICAL", standard: "\u03B5-LDP Utility-SNR Physics", title: "Verified SNR_LDP = \u03C3_sig\xB2 / (\u03C3_noise\xB2 + 2\xB7(\u0394f/\u03B5)\xB2) >= 2.0 Usable Floor" },
  { id: "NEURO-17", profile: "biophysics", severity: "CRITICAL", standard: "EDF+ / BDF+ Clinical De-Identification", title: "EDF+ Header PII (Patient ID, DOB, Recording ID) Scrubbed Prior to Export" },
  { id: "NEURO-18", profile: "biophysics", severity: "CRITICAL", standard: "Ephemeral Epoch Zeroization", title: "Bounded Transient Neural Buffer (<= 300 s) & Cryptographic Erasure on Revocation" },
  // Profile: pqc-stream (NEURO-19..24)
  { id: "NEURO-19", profile: "pqc-stream", severity: "CRITICAL", standard: "LSL Post-Quantum Stream Wrapper", title: "Encrypted LSL Transport (ML-KEM-1024 + AES-256-GCM + ML-DSA-87; Cleartext Vetoed)" },
  { id: "NEURO-20", profile: "pqc-stream", severity: "CRITICAL", standard: "Closed-Loop BCI Latency Budget", title: "Two-Tier PQC Streaming Overhead <= 15 ms (Per-Sample Raw ML-DSA-87 Vetoed)" },
  { id: "NEURO-21", profile: "pqc-stream", severity: "CRITICAL", standard: "NIST FIPS 203", title: "Live ML-KEM-1024 (1,568 B) LSL Session Encapsulation Verified" },
  { id: "NEURO-22", profile: "pqc-stream", severity: "CRITICAL", standard: "SHA-512 || SHA3-512", title: "Canonical Dual-Hash Payload Digest Integrity Verified" },
  { id: "NEURO-23", profile: "pqc-stream", severity: "CRITICAL", standard: "NIST FIPS 204", title: "Live ML-DSA-87 (4,627 B) Neurorights & EDF+ Audit Seal Verified" },
  { id: "NEURO-24", profile: "pqc-stream", severity: "CRITICAL", standard: "NIST FIPS 205", title: "Live SLH-DSA-SHAKE-256s (29,792 B) Archival Consent Seal Verified" }
]);

// packages/syzygy-neuro-privacy-verify/src/pqc.mjs
import crypto2 from "node:crypto";

// node_modules/@noble/hashes/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
var atitle = (title) => title ? `"${title}" ` : "";
var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function anumber(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function _checkOutputLength(length, title = "outputLen") {
  anumber(length, title);
  if (length >= 2 ** 29)
    throw new RangeError(atitle(title) + "expected fewer than 2^29 bytes");
  return length;
}
function abool(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abytes(value, length, title = "") {
  if (isBytes(value) && (length === void 0 || value.length === length))
    return value;
  if (length !== void 0)
    anumber(length, "length");
  const bytes = isBytes(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
}
function ahash(h) {
  if (typeof h !== "function" || typeof h.create !== "function")
    throw new TypeError("expected hash wrapped by utils.createHasher");
  if (Object.prototype.hasOwnProperty.call(h, "tupleMode") && h.tupleMode)
    throw new TypeError("expected a byte-stream hash");
  anumber(h.outputLen);
  anumber(h.blockLen);
  if (h.outputLen < 1 || h.blockLen < 1)
    throw new Error("hash blockLen / outputLen must be >= 1");
}
var aobject = (value, label) => {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(atitle(label === "object" ? "" : label) + "expected object, got type=" + typeof value);
};
var aopts = (value, label) => {
  aobject(value, label);
  if (ArrayBuffer.isView(value))
    throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
  if (hasOwn(value, "__proto__"))
    throw new TypeError(`"${label}.__proto__" is not allowed`);
};
function aexists(instance, checkFinished = true) {
  if (checkFinished !== true && checkFinished !== false)
    throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
  if (instance.destroyed)
    throw new Error("hash was destroyed");
  if (checkFinished && instance.finished)
    throw new Error("digest() was already called");
}
function aoutput(out, instance) {
  abytes(out, void 0, "output");
  const min = instance.outputLen;
  if (!(out.length >= min)) {
    throw new RangeError('"output" expected length >= ' + min);
  }
}
function _i32(arr) {
  return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function byteSwap(word) {
  return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
}
function byteSwap32(arr) {
  for (let i = 0; i < arr.length; i++) {
    arr[i] = byteSwap(arr[i]);
  }
  return arr;
}
var swap32IfBE = isLE ? (u) => u : byteSwap32;
var hasHexBuiltin = /* @__PURE__ */ (() => (
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
))();
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function bytesToHex(bytes) {
  abytes(bytes);
  if (hasHexBuiltin)
    return bytes.toHex();
  const batch = [];
  let hex = "";
  for (const byte of bytes) {
    batch.push(hexes[byte]);
    if (batch.length === 4096) {
      hex += batch.join("");
      batch.length = 0;
    }
  }
  return hex + batch.join("");
}
function concatBytes(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
function checkOpts(defaults, opts, title = "opts", keys = []) {
  aopts(defaults, "defaults");
  if (opts !== void 0)
    aopts(opts, title);
  const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
  if (opts === void 0)
    return merged;
  const proto = Object.getPrototypeOf(opts);
  if ((proto === Object.prototype || proto === null) && Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
    return merged;
  for (const k of keys.concat(Object.keys(defaults))) {
    if (hasOwn(opts, k)) {
      if (!Object.prototype.propertyIsEnumerable.call(opts, k))
        merged[k] = opts[k];
    } else if (k in opts) {
      for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
        if (!hasOwn(p, k))
          continue;
        if (p === Object.prototype)
          break;
        throw new TypeError(`"${k}" option must be an own property`);
      }
    }
  }
  return merged;
}
function _hashOnce(hash, message) {
  try {
    _checkOutputLength(hash.outputLen);
    return hash.update(message).digest();
  } catch (error) {
    hash.destroy();
    throw error;
  }
}
function _digestOutput(hash) {
  let out;
  try {
    out = new Uint8Array(_checkOutputLength(hash.outputLen));
    hash.digestInto(out);
    return out;
  } catch (error) {
    if (out)
      clean(out);
    hash.destroy();
    throw error;
  }
}
function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
  const U8_PROTOTYPE = Uint8Array.prototype;
  const GET_PROTOTYPE = Object.getPrototypeOf;
  const IS_VIEW = ArrayBuffer.isView;
  const HAS_OWN = Object.prototype.hasOwnProperty;
  const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
  const oneShot = (msg, opts) => (
    // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
    // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
    // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
    onlyDefaultOpts && opts !== void 0 || !IS_VIEW(msg) || GET_PROTOTYPE(msg) !== U8_PROTOTYPE || GET_TAG.call(msg) !== "Uint8Array" || HAS_OWN.call(msg, "length") || HAS_OWN.call(msg, "buffer") || HAS_OWN.call(msg, "byteOffset") || HAS_OWN.call(msg, "byteLength") || msg.length > maxLen ? stateful(msg, opts) : direct(msg, msg.length)
  );
  return Object.freeze(Object.assign(oneShot, stateful));
}
function _initHasher(hashC, hashCons, info) {
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts) => hashCons(opts);
  if (info)
    Object.assign(hashC, info);
  return Object.freeze(hashC);
}
function _createHasher(hashCons, info) {
  const hashC = (msg, opts) => {
    const h = hashCons(opts);
    try {
      return h.update(msg).digest();
    } catch (error) {
      h.destroy();
      throw error;
    }
  };
  return _initHasher(hashC, hashCons, info);
}
function _createXOFHasher(hashCons, info) {
  const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
  return _initHasher(hashC, hashCons, info);
}
function randomBytes(bytesLength = 32) {
  anumber(bytesLength, "bytesLength");
  const cr = typeof globalThis === "object" ? globalThis.crypto : null;
  if (typeof cr?.getRandomValues !== "function")
    throw new Error("crypto.getRandomValues must be defined");
  if (bytesLength > 65536)
    throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
  return cr.getRandomValues(new Uint8Array(bytesLength));
}
var oidNist = (suffix) => ({
  // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
  // Larger suffix values would need base-128 OID encoding and a different length byte.
  oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
});

// node_modules/@noble/hashes/sha3.js
var SHA3_IOTA = /* @__PURE__ */ (() => {
  const t = new Int32Array(48);
  for (let round = 0, R = 1; round < 24; round++) {
    for (let j = 0; j < 7; j++) {
      R = (R << 1 ^ (R >> 7) * 113) & 255;
      if (R & 2) {
        if (j === 0)
          t[round] ^= 1;
        else
          t[round + 24] ^= 1 << (1 << j - 1) - 1;
      }
    }
  }
  return t;
})();
var SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
var rotl = (x, s) => x << s | x >>> 32 - s;
function keccakP1600BI(s, rounds) {
  const t = SHA3_SCRATCH;
  let v;
  let c0, c1, c2, c3, c4;
  let c5, c6, c7, c8, c9;
  let d0, d1, d2, d3, d4;
  let d5, d6, d7, d8, d9;
  let e0, e1, e2, e3, e4;
  c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
  c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
  c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
  c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
  c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
  c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
  c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
  c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
  c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
  c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
  const start = 24 - rounds;
  for (let round = start & ~1; round < 24; round++) {
    if (round < start)
      t.set(s);
    else {
      const a = s, b = t;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
    round++;
    {
      const a = t, b = s;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
  }
}
function unshuffle32(x) {
  let t = (x ^ x >>> 1) & 572662306;
  x ^= t ^ t << 1;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 8) & 65280;
  return x ^ t ^ t << 8;
}
function shuffle32(x) {
  let t = (x ^ x >>> 8) & 65280;
  x ^= t ^ t << 8;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 1) & 572662306;
  return x ^ t ^ t << 1;
}
function toBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const lo = unshuffle32(s[i]);
    const hi = unshuffle32(s[i + 1]);
    s[i] = lo & 65535 | hi << 16;
    s[i + 1] = lo >>> 16 | hi & 4294901760;
  }
}
function fromBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const ev = s[i];
    const od = s[i + 1];
    s[i] = shuffle32(ev & 65535 | od << 16);
    s[i + 1] = shuffle32(ev >>> 16 | od & 4294901760);
  }
}
function flipLC(s) {
  s[2] = ~s[2];
  s[3] = ~s[3];
  s[14] = ~s[14];
  s[15] = ~s[15];
  s[16] = ~s[16];
  s[17] = ~s[17];
  s[28] = ~s[28];
  s[29] = ~s[29];
  s[34] = ~s[34];
  s[35] = ~s[35];
  s[44] = ~s[44];
  s[45] = ~s[45];
}
function wipeScratch() {
  for (let i = 0; i < 50; i++)
    SHA3_SCRATCH[i] = 0;
}
function keccakP1600(s, rounds) {
  toBI(s, 50);
  flipLC(s);
  keccakP1600BI(s, rounds);
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
  toBI(s, 50);
  flipLC(s);
  for (let b = 0; b < blocks; b++, offset += rateWords) {
    for (let i = 0; i < rateWords; i += 2) {
      const lo = unshuffle32(data[offset + i]);
      const hi = unshuffle32(data[offset + i + 1]);
      s[i] ^= lo & 65535 | hi << 16;
      s[i + 1] ^= lo >>> 16 | hi & 4294901760;
    }
    keccakP1600BI(s, rounds);
  }
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
var setBytes = Uint8Array.prototype.set;
var checkRounds = (rounds) => {
  anumber(rounds, "rounds");
  if (rounds < 1 || rounds > 24)
    throw new Error('"rounds" expected integer 1..24');
};
function keccakP(s, rounds = 24) {
  if (!(s instanceof Uint32Array))
    throw new TypeError('"s" expected Uint32Array(50), got type=' + typeof s);
  if (s.length !== 50)
    throw new RangeError('"s" expected Uint32Array(50), got length=' + s.length);
  checkRounds(rounds);
  keccakP1600(_i32(s), rounds);
}
var Keccak = class _Keccak {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
  stateI32;
  stateI32Src;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF;
  enableXOF = false;
  rounds;
  // NOTE: we accept arguments in bytes instead of bits here.
  constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
    anumber(blockLen, "blockLen");
    anumber(suffix, "suffix");
    anumber(rounds, "rounds");
    abool(enableXOF, "enableXOF");
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    this.enableXOF = enableXOF;
    this.canXOF = enableXOF;
    this.rounds = rounds;
    anumber(outputLen, "outputLen");
    if (!(0 < blockLen && blockLen < 200))
      throw new Error('"blockLen" must be 1..199');
    const buffer = new ArrayBuffer(200);
    this.state = new Uint8Array(buffer);
    this.state32 = this.stateI32Src = new Uint32Array(buffer);
    this.stateI32 = new Int32Array(buffer);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    const { state32, rounds } = this;
    if (this.stateI32Src !== state32) {
      this.stateI32 = _i32(state32);
      this.stateI32Src = state32;
    }
    checkRounds(rounds);
    swap32IfBE(state32);
    keccakP1600(this.stateI32, rounds);
    swap32IfBE(state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { blockLen, state, state32 } = this;
    const len = data.length;
    const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
    const blockLen32 = blockLen >>> 2;
    const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : void 0;
    const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === _Keccak.prototype.keccak;
    for (let pos = 0; pos < len; ) {
      if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
        if (this.stateI32Src !== state32) {
          this.stateI32 = _i32(state32);
          this.stateI32Src = state32;
        }
        const stateI32 = this.stateI32;
        const blocks = Math.floor((len - pos) / blockLen);
        if (canBatchBI && blocks >= 2) {
          checkRounds(this.rounds);
          absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
          pos += blocks * blockLen;
          this.posOut = 0;
          continue;
        }
        for (let i = 0, o = pos / 4; i < blockLen32; i++)
          stateI32[i] ^= dataI32[o + i];
        pos += blockLen;
        this.pos = blockLen;
        this.keccak();
        continue;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished)
      return;
    this.finished = true;
    const { state, suffix, pos, blockLen } = this;
    state[pos] ^= suffix;
    if ((suffix & 128) !== 0 && pos === blockLen - 1)
      this.keccak();
    state[blockLen - 1] ^= 128;
    this.keccak();
  }
  writeInto(out, length) {
    aexists(this, false);
    abytes(out);
    this.finish();
    const bufferOut = this.state;
    const { blockLen } = this;
    for (let pos = 0, len = length ?? out.length; pos < len; ) {
      if (this.posOut >= blockLen)
        this.keccak();
      const take = Math.min(blockLen - this.posOut, len - pos);
      setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
      this.posOut += take;
      pos += take;
    }
    return out;
  }
  xofInto(out) {
    if (!this.enableXOF)
      throw new Error("XOF is not enabled");
    return this.writeInto(out);
  }
  xof(bytes) {
    return this.xofInto(new Uint8Array(_checkOutputLength(bytes, "bytes")));
  }
  digestInto(out) {
    aoutput(out, this);
    if (this.finished)
      throw new Error("digest() was already called");
    this.writeInto(out, this.outputLen);
    this.destroy();
  }
  digest() {
    aexists(this);
    return _digestOutput(this);
  }
  destroy() {
    this.destroyed = true;
    this.state.fill(0);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
    to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.rounds = rounds;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.enableXOF = enableXOF;
    to.canXOF = this.canXOF;
    to.destroyed = this.destroyed;
    return to;
  }
};
function keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32) {
  for (let i = 0; i < len; i++)
    state[i] = input[i];
  state[len] ^= suffix;
  const inWords = (len >>> 3) + 1 << 1;
  const lastInTail = len >= blockLen - 8;
  if (lastInTail)
    state[blockLen - 1] ^= 128;
  swap32IfBE(state32);
  toBI(stateI32, inWords);
  if (!lastInTail)
    stateI32[(blockLen >>> 2) - 1] = -2147483648;
  flipLC(stateI32);
  keccakP1600BI(stateI32, 24);
  flipLC(stateI32);
  fromBI(stateI32, outputLen + 7 >>> 3 << 1);
  swap32IfBE(state32);
  wipeScratch();
  const out = new Uint8Array(outputLen);
  for (let i = 0; i < outputLen; i++)
    out[i] = state[i];
  return out;
}
var KeccakFixed = class _KeccakFixed {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  stateI32;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF = false;
  constructor(blockLen, suffix, outputLen) {
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    const buffer = new ArrayBuffer(200);
    this.state = new Uint8Array(buffer);
    this.state32 = new Uint32Array(buffer);
    this.stateI32 = new Int32Array(buffer);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    const { state32 } = this;
    swap32IfBE(state32);
    keccakP1600(this.stateI32, 24);
    swap32IfBE(state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { blockLen, state, stateI32 } = this;
    const len = data.length;
    const blockLen32 = blockLen >>> 2;
    const dataI32 = data.byteOffset % 4 === 0 && len >= blockLen ? _i32(data) : void 0;
    for (let pos = 0; pos < len; ) {
      if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
        const blocks = Math.floor((len - pos) / blockLen);
        if (isLE && blocks >= 2) {
          absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, 24);
          pos += blocks * blockLen;
          this.posOut = 0;
          continue;
        }
        for (let i = 0, o = pos / 4; i < blockLen32; i++)
          stateI32[i] ^= dataI32[o + i];
        pos += blockLen;
        this.keccak();
        continue;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { state, suffix, pos, blockLen, outputLen } = this;
    state[pos] ^= suffix;
    state[blockLen - 1] ^= 128;
    this.keccak();
    for (let i = 0; i < outputLen; i++)
      out[i] = state[i];
    this.destroy();
  }
  digest() {
    aexists(this);
    const out = new Uint8Array(this.outputLen);
    this.digestInto(out);
    return out;
  }
  destroy() {
    this.destroyed = true;
    this.state.fill(0);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen } = this;
    to ||= new _KeccakFixed(blockLen, suffix, outputLen);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.destroyed = this.destroyed;
    return to;
  }
};
var genKeccak = (suffix, blockLen, outputLen, info) => {
  const stateful = _createHasher(() => new KeccakFixed(blockLen, suffix, outputLen), info);
  const buf = new ArrayBuffer(200);
  const sharedState = new Uint8Array(buf);
  const sharedState32 = new Uint32Array(buf);
  const sharedStateI32 = new Int32Array(buf);
  let busy = false;
  const hashOneShot = (input, len) => {
    const shared = !busy;
    const b = shared ? buf : new ArrayBuffer(200);
    const state = shared ? sharedState : new Uint8Array(b);
    const state32 = shared ? sharedState32 : new Uint32Array(b);
    const stateI32 = shared ? sharedStateI32 : new Int32Array(b);
    if (shared)
      busy = true;
    try {
      return keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32);
    } finally {
      for (let i = 0; i < 50; i++)
        stateI32[i] = 0;
      if (shared)
        busy = false;
    }
  };
  return _wrapShortHash(stateful, blockLen - 1, hashOneShot);
};
var sha3_256 = /* @__PURE__ */ genKeccak(
  6,
  136,
  32,
  /* @__PURE__ */ oidNist(8)
);
var genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
  opts = checkOpts({}, opts, "opts", ["dkLen"]);
  return new Keccak(blockLen, suffix, opts.dkLen === void 0 ? outputLen : opts.dkLen, true);
}, info);
var shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));

// node_modules/@noble/post-quantum/utils.js
var abytesDoc = abytes;
var randomBytes2 = randomBytes;
function aobject2(value, title = "object") {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
  return value;
}
function equalBytes(a, b) {
  a = abytes(a);
  b = abytes(b);
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes(bytes) {
  return new Uint8Array(abytes(bytes));
}
function validateOpts(opts) {
  if (isBytes(opts))
    throw new TypeError('"opts" expected object, got Uint8Array');
  if (ArrayBuffer.isView(opts))
    throw new TypeError('"opts" expected object, got ArrayBuffer view');
  aobject2(opts, "opts");
}
var hasOwn2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function getOwnOption(opts, key) {
  if (hasOwn2(opts, key))
    return opts[key];
  if (!(key in opts))
    return void 0;
  for (let p = Object.getPrototypeOf(opts); p !== null; p = Object.getPrototypeOf(p)) {
    if (!hasOwn2(p, key))
      continue;
    if (p === Object.prototype)
      return void 0;
    throw new TypeError(`"${key}" option must be an own property`);
  }
  return void 0;
}
var VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context"
]);
var SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context",
  "extraEntropy"
]);
function checkOptKeys(opts, allowed) {
  validateOpts(opts);
  for (const k of Object.keys(opts)) {
    if (allowed.includes(k))
      continue;
    if (opts[k] === void 0)
      continue;
    throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(", "));
  }
  const normalized = /* @__PURE__ */ Object.create(null);
  for (const k of allowed) {
    const v = getOwnOption(opts, k);
    if (v !== void 0)
      normalized[k] = v;
  }
  return Object.freeze(normalized);
}
function validateVerOpts(opts, allowed = VER_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  return normalized;
}
function validateSigOpts(opts, allowed = SIG_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  if (normalized.extraEntropy !== false && normalized.extraEntropy !== void 0)
    abytes(normalized.extraEntropy, void 0, "opts.extraEntropy");
  return normalized;
}
function cleanBytes(...list) {
  for (const t of list) {
    if (Array.isArray(t))
      for (const b of t)
        b.fill(0);
    else
      t.fill(0);
  }
}
function getMask(bits) {
  anumber(bits, "bits");
  if (bits > 32)
    throw new RangeError('"bits" expected <= 32, got ' + bits);
  return bits === 32 ? 4294967295 : ~(-1 << bits) >>> 0;
}
var EMPTY = /* @__PURE__ */ Uint8Array.of();
function getMessage(msg, ctx = EMPTY) {
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg);
}
var oidNistP = /* @__PURE__ */ Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2]);
var XOF_OID_OUTPUT_LEN = /* @__PURE__ */ (() => ({
  "060960864801650304020b": 32,
  // id-shake128, SHAKE128(M, 256)
  "060960864801650304020c": 64
  // id-shake256, SHAKE256(M, 512)
}))();
function checkHash(hash, requiredStrength = 0) {
  if (typeof hash !== "function" || typeof hash.create !== "function")
    throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
  ahash(hash);
  anumber(requiredStrength, "requiredStrength");
  const oid = hash.oid;
  abytes(oid, void 0, "hash.oid");
  if (!equalBytes(oid.subarray(0, 10), oidNistP))
    throw new Error('"hash.oid" is invalid: expected NIST hash');
  const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex(oid)];
  if (xofLen !== void 0 && hash.outputLen !== xofLen) {
    throw new Error("Pre-hash XOF output length must be " + xofLen + " bytes for this OID, got: " + hash.outputLen);
  }
  const collisionResistance = hash.outputLen * 8 / 2;
  if (requiredStrength > collisionResistance) {
    throw new Error("Pre-hash security strength too low: " + collisionResistance + ", required: " + requiredStrength);
  }
}
function getMessagePrehash(hash, msg, ctx = EMPTY) {
  checkHash(hash);
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  const { outputLen, oid } = hash;
  const hashed = abytes(hash(msg), outputLen, "hash(msg)");
  return concatBytes(new Uint8Array([1, ctx.length]), ctx, oid, hashed);
}

// node_modules/@noble/post-quantum/ml-kem.js
var N = 256;
var Q = 3329;
var Q_HALF = 1664;
var F = 3303;
var ROOT_OF_UNITY = 17;
var QINV = -3327;
var F_MONT = 512;
var PARAMS = /* @__PURE__ */ (() => Object.freeze({
  512: Object.freeze({ N, Q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
  768: Object.freeze({ N, Q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
  1024: Object.freeze({ N, Q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 })
}))();
var NTT_TABLES = /* @__PURE__ */ (() => {
  const cmodQ = (x) => {
    const r = (x % Q + Q) % Q;
    return r > Q_HALF ? r - Q : r;
  };
  const pows = new Uint16Array(128);
  let p = 1;
  for (let i = 0; i < 128; i++) {
    pows[i] = p;
    p = p * ROOT_OF_UNITY % Q;
  }
  const zetasMont = new Int16Array(128);
  let z1 = 0;
  for (let i = 0; i < 128; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 7; b++, x >>= 1)
      brv = brv << 1 | x & 1;
    const z = pows[brv];
    if (i === 1)
      z1 = z;
    zetasMont[i] = cmodQ(z * 65536);
  }
  const gammasMont = new Int16Array(128);
  for (let i = 0; i < 128; i++) {
    const zm = zetasMont[64 + (i >> 1)];
    gammasMont[i] = i & 1 ? -zm : zm;
  }
  const z1fMont = cmodQ(z1 * F * 65536);
  return { zetasMont, gammasMont, z1fMont };
})();
function nttForward(a, off) {
  const { zetasMont } = NTT_TABLES;
  let k = 0;
  for (let len = 128; len >= 8; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N; start += step) {
      const z0 = zetasMont[++k], k1 = k << 1;
      const z1 = zetasMont[k1], z2 = zetasMont[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const p2 = Math.imul(x2, z0);
        const t2 = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
        const p3 = Math.imul(x3, z0);
        const t3 = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
        const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
        const q1 = Math.imul(y1, z1);
        const u1 = q1 - Math.imul(Math.imul(q1, QINV) << 16 >> 16, Q) >> 16;
        const q3 = Math.imul(y3, z2);
        const u3 = q3 - Math.imul(Math.imul(q3, QINV) << 16 >> 16, Q) >> 16;
        a[j] = y0 + u1 | 0;
        a[j1] = y0 - u1 | 0;
        a[j2] = y2 + u3 | 0;
        a[j3] = y2 - u3 | 0;
      }
    }
    k += N / len;
  }
  for (let start = 0; start < N; start += 4) {
    const z = zetasMont[++k], j = off + start;
    const x0 = a[j], x2 = a[j + 2], p0 = Math.imul(x2, z);
    const t0 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    a[j] = x0 + t0 | 0;
    a[j + 2] = x0 - t0 | 0;
    const x1 = a[j + 1], x3 = a[j + 3], p1 = Math.imul(x3, z);
    const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    a[j + 1] = x1 + t1 | 0;
    a[j + 3] = x1 - t1 | 0;
  }
}
function nttInverse(a, off) {
  const { zetasMont, z1fMont } = NTT_TABLES;
  let k = 127;
  for (let start = 0; start < N; start += 4) {
    const z = zetasMont[k--], j = off + start;
    const x0 = a[j], x2 = a[j + 2], d0 = x2 - x0 | 0, p0 = Math.imul(d0, z);
    a[j] = x0 + x2 | 0;
    a[j + 2] = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    const x1 = a[j + 1], x3 = a[j + 3], d1 = x3 - x1 | 0, p1 = Math.imul(d1, z);
    a[j + 1] = x1 + x3 | 0;
    a[j + 3] = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
  }
  for (let len = 4; len <= 16; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL2 = zetasMont[kL], zR2 = zetasMont[kR], zP = zetasMont[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL2);
        const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
        const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR2);
        const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
        a[j] = y0 + y2 | 0;
        const d2 = y2 - y0 | 0, p2 = Math.imul(d2, zP);
        a[j2] = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
        a[j1] = y1 + y3 | 0;
        const d3 = y3 - y1 | 0, p3 = Math.imul(d3, zP);
        a[j3] = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
      }
    }
  }
  const zL = zetasMont[3], zR = zetasMont[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL);
    const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR);
    const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    const s0 = y0 + y2 | 0, pS0 = Math.imul(s0, F_MONT);
    a[j] = pS0 - Math.imul(Math.imul(pS0, QINV) << 16 >> 16, Q) >> 16;
    const d2 = y2 - y0 | 0, pD2 = Math.imul(d2, z1fMont);
    a[j2] = pD2 - Math.imul(Math.imul(pD2, QINV) << 16 >> 16, Q) >> 16;
    const s1 = y1 + y3 | 0, pS1 = Math.imul(s1, F_MONT);
    a[j1] = pS1 - Math.imul(Math.imul(pS1, QINV) << 16 >> 16, Q) >> 16;
    const d3 = y3 - y1 | 0, pD3 = Math.imul(d3, z1fMont);
    a[j3] = pD3 - Math.imul(Math.imul(pD3, QINV) << 16 >> 16, Q) >> 16;
  }
}
function pack12(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 3;
    const t0 = p[j], t1 = p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 4;
    out[o + 2] = t1 >> 4;
  }
}
function unpack12(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const d0 = (b0 | (b1 & 15) << 8) - Q, d1 = (b1 >> 4 | b2 << 4) - Q;
    out[j] = d0 + (d0 >> 31 & Q);
    out[j + 1] = d1 + (d1 >> 31 & Q);
  }
}
function unpack12Checked(out, outOff, src, srcOff, fn) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 | (b1 & 15) << 8, t1 = b1 >> 4 | b2 << 4;
    if (t0 >= Q || t1 >= Q)
      throw new Error(`ML-KEM.${fn}: wrong publicKey modulus`);
    out[j] = t0;
    out[j + 1] = t1;
  }
}
function compressPack1(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i;
    const t0 = (p[j] - 833 ^ p[j] - 2497) >>> 31, t1 = (p[j + 1] - 833 ^ p[j + 1] - 2497) >>> 31, t2 = (p[j + 2] - 833 ^ p[j + 2] - 2497) >>> 31, t3 = (p[j + 3] - 833 ^ p[j + 3] - 2497) >>> 31, t4 = (p[j + 4] - 833 ^ p[j + 4] - 2497) >>> 31, t5 = (p[j + 5] - 833 ^ p[j + 5] - 2497) >>> 31, t6 = (p[j + 6] - 833 ^ p[j + 6] - 2497) >>> 31, t7 = (p[j + 7] - 833 ^ p[j + 7] - 2497) >>> 31;
    out[o] = t0 | t1 << 1 | t2 << 2 | t3 << 3 | t4 << 4 | t5 << 5 | t6 << 6 | t7 << 7;
  }
}
function unpackDecompress1(out, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = srcOff + i;
    const b0 = src[o];
    out[j] = -(b0 & 1) & 1665;
    out[j + 1] = -(b0 >> 1 & 1) & 1665;
    out[j + 2] = -(b0 >> 2 & 1) & 1665;
    out[j + 3] = -(b0 >> 3 & 1) & 1665;
    out[j + 4] = -(b0 >> 4 & 1) & 1665;
    out[j + 5] = -(b0 >> 5 & 1) & 1665;
    out[j + 6] = -(b0 >> 6 & 1) & 1665;
    out[j + 7] = -(b0 >> 7) & 1665;
  }
}
function compressPack5(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 5;
    const t0 = Math.imul(p[j], 2520) + 131068 >>> 18 & 31, t1 = Math.imul(p[j + 1], 2520) + 131068 >>> 18 & 31, t2 = Math.imul(p[j + 2], 2520) + 131068 >>> 18 & 31, t3 = Math.imul(p[j + 3], 2520) + 131068 >>> 18 & 31, t4 = Math.imul(p[j + 4], 2520) + 131068 >>> 18 & 31, t5 = Math.imul(p[j + 5], 2520) + 131068 >>> 18 & 31, t6 = Math.imul(p[j + 6], 2520) + 131068 >>> 18 & 31, t7 = Math.imul(p[j + 7], 2520) + 131068 >>> 18 & 31;
    out[o] = t0 | t1 << 5;
    out[o + 1] = t1 >> 3 | t2 << 2 | t3 << 7;
    out[o + 2] = t3 >> 1 | t4 << 4;
    out[o + 3] = t4 >> 4 | t5 << 1 | t6 << 6;
    out[o + 4] = t6 >> 2 | t7 << 3;
  }
}
function unpackDecompress5(out, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = Math.imul(b0 & 31, Q) + 16 >>> 5;
    out[j + 1] = Math.imul(b0 >> 5 | (b1 & 3) << 3, Q) + 16 >>> 5;
    out[j + 2] = Math.imul(b1 >> 2 & 31, Q) + 16 >>> 5;
    out[j + 3] = Math.imul(b1 >> 7 | (b2 & 15) << 1, Q) + 16 >>> 5;
    out[j + 4] = Math.imul(b2 >> 4 | (b3 & 1) << 4, Q) + 16 >>> 5;
    out[j + 5] = Math.imul(b3 >> 1 & 31, Q) + 16 >>> 5;
    out[j + 6] = Math.imul(b3 >> 6 | (b4 & 7) << 2, Q) + 16 >>> 5;
    out[j + 7] = Math.imul(b4 >> 3, Q) + 16 >>> 5;
  }
}
function compress11(x) {
  const u = (x << 11) + 1664, q = Math.imul(u >> 8, 20158) >> 18;
  return q + (3328 - (u - Math.imul(q, Q)) >>> 31) & 2047;
}
function compressPack11(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 11;
    const t0 = compress11(p[j]), t1 = compress11(p[j + 1]), t2 = compress11(p[j + 2]), t3 = compress11(p[j + 3]), t4 = compress11(p[j + 4]), t5 = compress11(p[j + 5]), t6 = compress11(p[j + 6]), t7 = compress11(p[j + 7]);
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 3;
    out[o + 2] = t1 >> 5 | t2 << 6;
    out[o + 3] = t2 >> 2;
    out[o + 4] = t2 >> 10 | t3 << 1;
    out[o + 5] = t3 >> 7 | t4 << 4;
    out[o + 6] = t4 >> 4 | t5 << 7;
    out[o + 7] = t5 >> 1;
    out[o + 8] = t5 >> 9 | t6 << 2;
    out[o + 9] = t6 >> 6 | t7 << 5;
    out[o + 10] = t7 >> 3;
  }
}
function unpackDecompress11(out, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = srcOff + i * 11;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10];
    out[j] = Math.imul(b0 | (b1 & 7) << 8, Q) + 1024 >>> 11;
    out[j + 1] = Math.imul(b1 >> 3 | (b2 & 63) << 5, Q) + 1024 >>> 11;
    out[j + 2] = Math.imul(b2 >> 6 | b3 << 2 | (b4 & 1) << 10, Q) + 1024 >>> 11;
    out[j + 3] = Math.imul(b4 >> 1 | (b5 & 15) << 7, Q) + 1024 >>> 11;
    out[j + 4] = Math.imul(b5 >> 4 | (b6 & 127) << 4, Q) + 1024 >>> 11;
    out[j + 5] = Math.imul(b6 >> 7 | b7 << 1 | (b8 & 3) << 9, Q) + 1024 >>> 11;
    out[j + 6] = Math.imul(b8 >> 2 | (b9 & 31) << 6, Q) + 1024 >>> 11;
    out[j + 7] = Math.imul(b9 >> 5 | b10 << 3, Q) + 1024 >>> 11;
  }
}
function barrettCanon(v) {
  const q = Math.imul(v, 20159) + 33554432 >> 26;
  const r = v - Math.imul(q, Q) | 0;
  return r + (r >> 31 & Q) | 0;
}
function barrettLarge(v) {
  const q1 = Math.imul(v >> 14, 20159) + 2048 >> 12;
  const r1 = v - Math.imul(q1, Q) | 0;
  const q2 = Math.imul(r1, 20159) + 33554432 >> 26;
  return r1 - Math.imul(q2, Q) | 0;
}
function canonModQ(v) {
  const r = barrettLarge(v);
  return r + (r >> 31 & Q) | 0;
}
function baseMulAccum(acc, a, aOff, b, bOff) {
  const { gammasMont } = NTT_TABLES;
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    const a0 = a[aOff + i2];
    const a1 = a[aOff + i2 + 1];
    const b0 = b[bOff + i2];
    const b1 = b[bOff + i2 + 1];
    const p1 = Math.imul(a1, b1);
    const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(t1, gammasMont[i]) | 0;
    acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
  }
}
function precomputeBaseMulG(vec, outG, K) {
  const { gammasMont } = NTT_TABLES;
  for (let j = 0; j < K; j++) {
    const vOff = j * N;
    const gOff = j * 128;
    for (let i = 0; i < 128; i++) {
      const p = Math.imul(vec[vOff + (i << 1) + 1], gammasMont[i]);
      outG[gOff + i] = p - Math.imul(Math.imul(p, QINV) << 16 >> 16, Q) >> 16;
    }
  }
}
function baseMulAccumG(acc, a, b, bOff, bG, bGOff) {
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    const a0 = a[i2];
    const a1 = a[i2 + 1];
    const b0 = b[bOff + i2];
    const b1 = b[bOff + i2 + 1];
    acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(a1, bG[bGOff + i]) | 0;
    acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
  }
}
function baseMulDotG(out, a, aBase, b, bG, K) {
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    let c0 = 0;
    let c1 = 0;
    for (let j = 0; j < K; j++) {
      const aj = aBase + j * N + i2;
      const bj = j * N + i2;
      const a0 = a[aj];
      const a1 = a[aj + 1];
      const b0 = b[bj];
      const b1 = b[bj + 1];
      c0 = c0 + Math.imul(a0, b0) + Math.imul(a1, bG[j * 128 + i]) | 0;
      c1 = c1 + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
    }
    out[i2] = barrettLarge(c0);
    out[i2 + 1] = barrettLarge(c1);
  }
}
function reducePolyForINTT(acc) {
  for (let i = 0; i < N; i++)
    acc[i] = barrettLarge(acc[i]);
}
function newSponge() {
  const b = new Uint8Array(200);
  return { b, w: new Uint32Array(b.buffer) };
}
function permute(s) {
  swap32IfBE(s.w);
  keccakP(s.w);
  swap32IfBE(s.w);
}
function hashG33(s, seed, k, out) {
  const { b } = s;
  b.fill(0);
  b.set(seed, 0);
  b[32] = k;
  b[33] = 6;
  b[71] = 128;
  permute(s);
  out.set(b.subarray(0, 64));
}
function hashG64(s, m, h, out) {
  const { b } = s;
  b.fill(0);
  b.set(m, 0);
  b.set(h, 32);
  b[64] = 6;
  b[71] = 128;
  permute(s);
  out.set(b.subarray(0, 64));
}
function sampleNTT(s, out, off, rho, x, y) {
  const { b } = s;
  b.fill(0);
  b.set(rho, 0);
  b[32] = x;
  b[33] = y;
  b[34] = 31;
  b[167] = 128;
  let j = 0;
  while (j < N) {
    permute(s);
    let i = 0;
    for (; i < 168 && j < N - 1; i += 3) {
      const b0 = b[i];
      const b1 = b[i + 1];
      const b2 = b[i + 2];
      const d1 = b0 | (b1 & 15) << 8;
      const d2 = b1 >> 4 | b2 << 4;
      out[off + j] = d1;
      j += d1 - Q >>> 31;
      out[off + j] = d2;
      j += d2 - Q >>> 31;
    }
    for (; i < 168 && j < N; i += 3) {
      const b0 = b[i];
      const b1 = b[i + 1];
      const b2 = b[i + 2];
      const d1 = b0 | (b1 & 15) << 8;
      if (d1 < Q) {
        out[off + j++] = d1;
        break;
      }
      const d2 = b1 >> 4 | b2 << 4;
      if (d2 < Q)
        out[off + j++] = d2;
    }
  }
}
function cbd2(out, off, buf) {
  for (let i = 0; i < 32; i++) {
    const o = i << 2, j = off + (i << 3);
    const t = buf[o] | buf[o + 1] << 8 | buf[o + 2] << 16 | buf[o + 3] << 24;
    const d = (t & 1431655765) + (t >>> 1 & 1431655765);
    out[j] = (d & 3) - (d >>> 2 & 3);
    out[j + 1] = (d >>> 4 & 3) - (d >>> 6 & 3);
    out[j + 2] = (d >>> 8 & 3) - (d >>> 10 & 3);
    out[j + 3] = (d >>> 12 & 3) - (d >>> 14 & 3);
    out[j + 4] = (d >>> 16 & 3) - (d >>> 18 & 3);
    out[j + 5] = (d >>> 20 & 3) - (d >>> 22 & 3);
    out[j + 6] = (d >>> 24 & 3) - (d >>> 26 & 3);
    out[j + 7] = (d >>> 28 & 3) - (d >>> 30 & 3);
  }
}
function sampleCBD2(s, out, off, seed, nonce) {
  const { b } = s;
  b.fill(0);
  b.set(seed, 0);
  b[32] = nonce;
  b[33] = 31;
  b[135] = 128;
  permute(s);
  cbd2(out, off, b);
}
function selectKey(cipherText, cipherText2, Khat, Kbar) {
  let diff = 0;
  for (let i = 0; i < cipherText.length; i++)
    diff |= cipherText[i] ^ cipherText2[i];
  const mask = diff - 1 >> 31 & 255;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++)
    out[i] = Kbar[i] ^ mask & (Khat[i] ^ Kbar[i]);
  return out;
}
function createKyber(params, coders) {
  const { K, ETA1, du, dv } = params;
  const { cPackU, uDecompU, cPackV, uDecompV, cbd1 } = coders;
  const dkPkeLen = 384 * K;
  const pkLen = dkPkeLen + 32;
  const skLen = 2 * dkPkeLen + 96;
  const duBytes = 32 * du;
  const dvBytes = 32 * dv;
  const ctLen = K * duBytes + dvBytes;
  const msgLen = 32;
  const seedLen = 64;
  const encryptCore = (tHat, A, rho, msg, seed, sponge) => {
    const rHat = new Int32Array(K * N);
    const rHatG = new Int32Array(K * 128);
    const tmp = new Int32Array(N);
    const polyE = new Int32Array(N);
    const polyA = A === null ? new Int32Array(N) : null;
    const buf192 = ETA1 === 3 ? new Uint8Array(192) : void 0;
    try {
      for (let i = 0; i < K; i++) {
        cbd1(sponge, rHat, i * N, seed, i, buf192);
        nttForward(rHat, i * N);
      }
      precomputeBaseMulG(rHat, rHatG, K);
      const cipherText = new Uint8Array(ctLen);
      for (let i = 0; i < K; i++) {
        if (A !== null) {
          baseMulDotG(tmp, A, i * K * N, rHat, rHatG, K);
        } else {
          tmp.fill(0);
          for (let j = 0; j < K; j++) {
            sampleNTT(sponge, polyA, 0, rho, i, j);
            baseMulAccumG(tmp, polyA, rHat, j * N, rHatG, j * 128);
          }
          reducePolyForINTT(tmp);
        }
        nttInverse(tmp, 0);
        sampleCBD2(sponge, polyE, 0, seed, K + i);
        for (let m = 0; m < N; m++)
          tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
        cPackU(cipherText, i * duBytes, tmp);
      }
      baseMulDotG(tmp, tHat, 0, rHat, rHatG, K);
      nttInverse(tmp, 0);
      sampleCBD2(sponge, polyE, 0, seed, 2 * K);
      for (let m = 0; m < N; m++)
        tmp[m] = tmp[m] + polyE[m] | 0;
      unpackDecompress1(polyE, msg, 0);
      for (let m = 0; m < N; m++)
        tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
      cPackV(cipherText, K * duBytes, tmp);
      return cipherText;
    } finally {
      rHat.fill(0);
      rHatG.fill(0);
      tmp.fill(0);
      polyE.fill(0);
      if (polyA !== null)
        polyA.fill(0);
      if (buf192 !== void 0)
        buf192.fill(0);
    }
  };
  const decryptCore = (cipherText, privateKey) => {
    const tmp = new Int32Array(N);
    const polyU = new Int32Array(N);
    const polyS = new Int32Array(N);
    try {
      for (let i = 0; i < K; i++) {
        uDecompU(polyU, cipherText, i * duBytes);
        nttForward(polyU, 0);
        unpack12(polyS, 0, privateKey, i * 384);
        baseMulAccum(tmp, polyS, 0, polyU, 0);
      }
      reducePolyForINTT(tmp);
      nttInverse(tmp, 0);
      uDecompV(polyU, cipherText, K * duBytes);
      for (let m = 0; m < N; m++)
        polyU[m] = barrettCanon(polyU[m] - tmp[m] | 0);
      const msg = new Uint8Array(msgLen);
      compressPack1(msg, 0, polyU);
      return msg;
    } finally {
      tmp.fill(0);
      polyU.fill(0);
      polyS.fill(0);
    }
  };
  const kemLengths = Object.freeze({
    secretKey: skLen,
    publicKey: pkLen,
    cipherText: ctLen,
    seed: seedLen,
    msg: msgLen,
    msgRand: msgLen
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-kem" }),
    lengths: kemLengths,
    keygen: (seed) => {
      const ownSeed = seed === void 0;
      const s = ownSeed ? randomBytes2(seedLen) : seed;
      const sponge = newSponge();
      const seedHash = new Uint8Array(64);
      const sHat = new Int32Array(K * N);
      const sHatG = new Int32Array(K * 128);
      const polyE = new Int32Array(N);
      const polyA = new Int32Array(N);
      const acc = new Int32Array(N);
      const buf192 = ETA1 === 3 ? new Uint8Array(192) : void 0;
      let publicKeyHash;
      try {
        abytesDoc(s, seedLen, "seed");
        hashG33(sponge, s.subarray(0, 32), K, seedHash);
        const rho = seedHash.subarray(0, 32);
        const sigma = seedHash.subarray(32, 64);
        const publicKey = new Uint8Array(pkLen);
        const secretKey = new Uint8Array(skLen);
        for (let i = 0; i < K; i++) {
          cbd1(sponge, sHat, i * N, sigma, i, buf192);
          nttForward(sHat, i * N);
          const base = i * N;
          for (let m = 0; m < N; m++)
            sHat[base + m] = barrettCanon(sHat[base + m]);
          pack12(secretKey, i * 384, sHat, base);
        }
        precomputeBaseMulG(sHat, sHatG, K);
        for (let i = 0; i < K; i++) {
          cbd1(sponge, polyE, 0, sigma, K + i, buf192);
          nttForward(polyE, 0);
          acc.fill(0);
          for (let j = 0; j < K; j++) {
            sampleNTT(sponge, polyA, 0, rho, j, i);
            baseMulAccumG(acc, polyA, sHat, j * N, sHatG, j * 128);
          }
          for (let m = 0; m < N; m++)
            acc[m] = canonModQ(acc[m] + polyE[m] | 0);
          pack12(publicKey, i * 384, acc, 0);
        }
        publicKey.set(rho, dkPkeLen);
        publicKeyHash = sha3_256(publicKey);
        secretKey.set(publicKey, dkPkeLen);
        secretKey.set(publicKeyHash, dkPkeLen + pkLen);
        secretKey.set(s.subarray(32, 64), skLen - 32);
        return { publicKey, secretKey };
      } finally {
        sponge.b.fill(0);
        seedHash.fill(0);
        sHat.fill(0);
        sHatG.fill(0);
        polyE.fill(0);
        polyA.fill(0);
        acc.fill(0);
        if (buf192 !== void 0)
          buf192.fill(0);
        if (publicKeyHash !== void 0)
          publicKeyHash.fill(0);
        if (ownSeed)
          s.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, skLen, "secretKey");
      return Uint8Array.from(secretKey.subarray(dkPkeLen, dkPkeLen + pkLen));
    },
    encapsulate: (publicKey, msg) => {
      const ownMsg = msg === void 0;
      const m = ownMsg ? randomBytes2(msgLen) : msg;
      const sponge = newSponge();
      const kr = new Uint8Array(64);
      const tHat = new Int32Array(K * N);
      try {
        publicKey = copyBytes(abytesDoc(publicKey, pkLen, "publicKey"));
        abytesDoc(m, msgLen, "message");
        for (let i = 0; i < K; i++)
          unpack12Checked(tHat, i * N, publicKey, i * 384, "encapsulate");
        hashG64(sponge, m, sha3_256(publicKey), kr);
        const cipherText = encryptCore(tHat, null, publicKey.subarray(dkPkeLen), m, kr.subarray(32, 64), sponge);
        return {
          cipherText,
          sharedSecret: copyBytes(kr.subarray(0, 32))
        };
      } finally {
        sponge.b.fill(0);
        kr.fill(0);
        tHat.fill(0);
        if (ownMsg)
          m.fill(0);
      }
    },
    decapsulate: (cipherText, secretKey) => {
      abytesDoc(secretKey, skLen, "secretKey");
      cipherText = copyBytes(abytesDoc(cipherText, ctLen, "cipherText"));
      const ek = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
      const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
      if (!equalBytes(sha3_256(ek), storedHash))
        throw new Error("invalid secretKey: hash check failed");
      const z = secretKey.subarray(skLen - 32, skLen);
      const sponge = newSponge();
      const kr = new Uint8Array(64);
      const tHat = new Int32Array(K * N);
      let msg;
      let cipherText2;
      let Kbar;
      try {
        msg = decryptCore(cipherText, secretKey);
        hashG64(sponge, msg, storedHash, kr);
        for (let i = 0; i < K; i++)
          unpack12(tHat, i * N, ek, i * 384);
        cipherText2 = encryptCore(tHat, null, ek.subarray(dkPkeLen), msg, kr.subarray(32, 64), sponge);
        Kbar = shake256.create({ dkLen: 32 }).update(z).update(cipherText).digest();
        return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
      } finally {
        sponge.b.fill(0);
        kr.fill(0);
        tHat.fill(0);
        if (msg !== void 0)
          msg.fill(0);
        if (cipherText2 !== void 0)
          cipherText2.fill(0);
        if (Kbar !== void 0)
          Kbar.fill(0);
      }
    },
    /**
     * Experimental prototype: pre-expand a public key so repeated encapsulate/decapsulate
     * against the same key skip re-validation, H(ek), t̂ decoding and the K² SampleNTT
     * XOF expansions of Â. Only public data is cached; see {@link KEMPrepared}.
     */
    prepare: (publicKey) => {
      abytesDoc(publicKey, pkLen, "publicKey");
      const ek = copyBytes(publicKey);
      const tHat = new Int32Array(K * N);
      for (let i = 0; i < K; i++)
        unpack12Checked(tHat, i * N, ek, i * 384, "prepare");
      const publicKeyHash = sha3_256(ek);
      const A = new Int32Array(K * K * N);
      const rho = ek.subarray(dkPkeLen);
      const prepSponge = newSponge();
      try {
        for (let i = 0; i < K; i++)
          for (let j = 0; j < K; j++)
            sampleNTT(prepSponge, A, (i * K + j) * N, rho, i, j);
      } finally {
        prepSponge.b.fill(0);
      }
      let cleaned = false;
      return Object.freeze({
        publicKey: ek,
        encapsulate: (msg) => {
          if (cleaned)
            throw new Error("ML-KEM.encapsulate: prepared key used after clean()");
          const ownMsg = msg === void 0;
          const m = ownMsg ? randomBytes2(msgLen) : msg;
          const sponge = newSponge();
          const kr = new Uint8Array(64);
          try {
            abytesDoc(m, msgLen, "message");
            hashG64(sponge, m, publicKeyHash, kr);
            const cipherText = encryptCore(tHat, A, null, m, kr.subarray(32, 64), sponge);
            return {
              cipherText,
              sharedSecret: copyBytes(kr.subarray(0, 32))
            };
          } finally {
            sponge.b.fill(0);
            kr.fill(0);
            if (ownMsg)
              m.fill(0);
          }
        },
        decapsulate: (cipherText, secretKey) => {
          if (cleaned)
            throw new Error("ML-KEM.decapsulate: prepared key used after clean()");
          abytesDoc(secretKey, skLen, "secretKey");
          cipherText = copyBytes(abytesDoc(cipherText, ctLen, "cipherText"));
          const ekEmbedded = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
          const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
          if (!equalBytes(ekEmbedded, ek) || !equalBytes(storedHash, publicKeyHash))
            throw new Error("ML-KEM.decapsulate: secretKey does not match prepared publicKey");
          const z = secretKey.subarray(skLen - 32, skLen);
          const sponge = newSponge();
          const kr = new Uint8Array(64);
          let msg;
          let cipherText2;
          let Kbar;
          try {
            msg = decryptCore(cipherText, secretKey);
            hashG64(sponge, msg, publicKeyHash, kr);
            cipherText2 = encryptCore(tHat, A, null, msg, kr.subarray(32, 64), sponge);
            Kbar = shake256.create({ dkLen: 32 }).update(z).update(cipherText).digest();
            return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
          } finally {
            sponge.b.fill(0);
            kr.fill(0);
            if (msg !== void 0)
              msg.fill(0);
            if (cipherText2 !== void 0)
              cipherText2.fill(0);
            if (Kbar !== void 0)
              Kbar.fill(0);
          }
        },
        clean: () => {
          if (!cleaned) {
            tHat.fill(0);
            A.fill(0);
            cleaned = true;
          }
        }
      });
    }
  });
}
var ml_kem1024 = /* @__PURE__ */ (() => createKyber(PARAMS[1024], {
  cPackU: compressPack11,
  uDecompU: unpackDecompress11,
  cPackV: compressPack5,
  uDecompV: unpackDecompress5,
  cbd1: sampleCBD2
}))();

// node_modules/@noble/post-quantum/ml-dsa.js
var INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "extraEntropy",
  "externalMu"
]);
var INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(["externalMu"]);
function validateInternalOpts(opts, allowed) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.externalMu !== void 0)
    abool(normalized.externalMu, "opts.externalMu");
  return normalized;
}
var N2 = 256;
var Q2 = 8380417;
var Q_HALF2 = 4190208;
var ROOT_OF_UNITY2 = 1753;
var F2 = 8347681;
var F_S = -32736;
var D = 13;
var T0_BIAS = 4096;
var GAMMA1_17 = 131072;
var GAMMA1_19 = 524288;
var GAMMA2_1 = Math.floor((Q2 - 1) / 88) | 0;
var GAMMA2_2 = Math.floor((Q2 - 1) / 32) | 0;
var PARAMS2 = /* @__PURE__ */ (() => Object.freeze({
  2: Object.freeze({
    K: 4,
    L: 4,
    D,
    GAMMA1: 2 ** 17,
    GAMMA2: GAMMA2_1,
    TAU: 39,
    ETA: 2,
    OMEGA: 80
  }),
  3: Object.freeze({
    K: 6,
    L: 5,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 49,
    ETA: 4,
    OMEGA: 55
  }),
  5: Object.freeze({
    K: 8,
    L: 7,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 60,
    ETA: 2,
    OMEGA: 75
  })
}))();
var NTT_TABLES2 = /* @__PURE__ */ (() => {
  const pows = new Int32Array(N2);
  pows[0] = 1;
  for (let i = 1; i < N2; i++)
    pows[i] = pows[i - 1] * ROOT_OF_UNITY2 % Q2;
  const zetasS = new Int32Array(N2);
  const zetasF = new Float64Array(N2);
  for (let i = 0; i < N2; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 8; b++, x >>= 1)
      brv = brv << 1 | x & 1;
    const z = pows[brv];
    const zs = z > Q_HALF2 ? z - Q2 : z;
    zetasS[i] = zs;
    zetasF[i] = zs / Q2;
  }
  const z1Raw = pows[128];
  const z1fRaw = z1Raw * F2 % Q2;
  const z1fS = z1fRaw > Q_HALF2 ? z1fRaw - Q2 : z1fRaw;
  return { zetasS, zetasF, z1fS, z1fF: z1fS / Q2, invQ: 1 / Q2, fF: F_S / Q2 };
})();
function nttForward2(a, off) {
  const { zetasS, zetasF } = NTT_TABLES2;
  let k = 0;
  for (let len = 128; len >= 2; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N2; start += step) {
      const z0 = zetasS[++k], z0F = zetasF[k], k1 = k << 1;
      const z1 = zetasS[k1], z1F = zetasF[k1], z2 = zetasS[k1 + 1], z2F = zetasF[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const t2 = Math.imul(x2, z0) - Math.imul(x2 * z0F | 0, Q2) | 0;
        const t3 = Math.imul(x3, z0) - Math.imul(x3 * z0F | 0, Q2) | 0;
        const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
        const u1 = Math.imul(y1, z1) - Math.imul(y1 * z1F | 0, Q2) | 0;
        const u3 = Math.imul(y3, z2) - Math.imul(y3 * z2F | 0, Q2) | 0;
        a[j] = y0 + u1 | 0;
        a[j1] = y0 - u1 | 0;
        a[j2] = y2 + u3 | 0;
        a[j3] = y2 - u3 | 0;
      }
    }
    k += N2 / len;
  }
}
function nttInverse2(a, off) {
  const { zetasS, zetasF, z1fS, z1fF, fF } = NTT_TABLES2;
  for (let len = 1; len < 64; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N2; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL2 = zetasS[kL], zLF2 = zetasF[kL], zR2 = zetasS[kR], zRF2 = zetasF[kR];
      const zP = zetasS[kp], zPF = zetasF[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
        const y1 = Math.imul(d0, zL2) - Math.imul(d0 * zLF2 | 0, Q2) | 0;
        const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
        const y3 = Math.imul(d1, zR2) - Math.imul(d1 * zRF2 | 0, Q2) | 0;
        a[j] = y0 + y2 | 0;
        const d2 = y2 - y0 | 0;
        a[j2] = Math.imul(d2, zP) - Math.imul(d2 * zPF | 0, Q2) | 0;
        a[j1] = y1 + y3 | 0;
        const d3 = y3 - y1 | 0;
        a[j3] = Math.imul(d3, zP) - Math.imul(d3 * zPF | 0, Q2) | 0;
      }
    }
  }
  const zL = zetasS[3], zLF = zetasF[3], zR = zetasS[2], zRF = zetasF[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
    const y1 = Math.imul(d0, zL) - Math.imul(d0 * zLF | 0, Q2) | 0;
    const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
    const y3 = Math.imul(d1, zR) - Math.imul(d1 * zRF | 0, Q2) | 0;
    const s0 = y0 + y2 | 0, d2 = y2 - y0 | 0;
    a[j] = Math.imul(s0, F_S) - Math.imul(s0 * fF | 0, Q2) | 0;
    a[j2] = Math.imul(d2, z1fS) - Math.imul(d2 * z1fF | 0, Q2) | 0;
    const s1 = y1 + y3 | 0, d3 = y3 - y1 | 0;
    a[j1] = Math.imul(s1, F_S) - Math.imul(s1 * fF | 0, Q2) | 0;
    a[j3] = Math.imul(d3, z1fS) - Math.imul(d3 * z1fF | 0, Q2) | 0;
  }
}
function mulNTTInto(dst, a, aOff, b) {
  const { invQ } = NTT_TABLES2;
  for (let i = 0; i < N2; i++) {
    const ai = a[aOff + i];
    const bi = b[i];
    const q = ai * bi * invQ | 0;
    dst[i] = Math.imul(ai, bi) - Math.imul(q, Q2) | 0;
  }
}
function polyChknormCentered(p, off, B) {
  let bad = 0;
  for (let i = off; i < off + N2; i++) {
    const v = p[i];
    const m = v >> 31;
    const abs = (v ^ m) - m;
    bad |= B - 1 - abs >> 31;
  }
  return bad !== 0;
}
function polyCenter(p) {
  for (let c = 0; c < N2; c++) {
    let t = p[c];
    t = t + (t >> 31 & Q2) | 0;
    p[c] = t - (Q_HALF2 - t >> 31 & Q2) | 0;
  }
}
function power2RoundInto(t1, t0, t, s2, s2Off) {
  for (let c = 0; c < N2; c++) {
    let v = t[c] + s2[s2Off + c] | 0;
    v = v + (v >> 31 & Q2) | 0;
    v = v + (v >> 31 & Q2) | 0;
    v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
    const r1 = v + 4095 >> D;
    t1[c] = r1;
    t0[c] = v - (r1 << D);
  }
}
function packT1(out, outOff, p) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = outOff + i * 5;
    const t0 = p[j], t1 = p[j + 1], t2 = p[j + 2], t3 = p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 2;
    out[o + 2] = t1 >> 6 | t2 << 4;
    out[o + 3] = t2 >> 4 | t3 << 6;
    out[o + 4] = t3 >> 2;
  }
}
function unpackT1(out, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = b0 | (b1 & 3) << 8;
    out[j + 1] = b1 >> 2 | (b2 & 15) << 6;
    out[j + 2] = b2 >> 4 | (b3 & 63) << 4;
    out[j + 3] = b3 >> 6 | b4 << 2;
  }
}
function packT0(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 13;
    const t0 = T0_BIAS - p[j], t1 = T0_BIAS - p[j + 1], t2 = T0_BIAS - p[j + 2], t3 = T0_BIAS - p[j + 3], t4 = T0_BIAS - p[j + 4], t5 = T0_BIAS - p[j + 5], t6 = T0_BIAS - p[j + 6], t7 = T0_BIAS - p[j + 7];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 5;
    out[o + 2] = t1 >> 3;
    out[o + 3] = t1 >> 11 | t2 << 2;
    out[o + 4] = t2 >> 6 | t3 << 7;
    out[o + 5] = t3 >> 1;
    out[o + 6] = t3 >> 9 | t4 << 4;
    out[o + 7] = t4 >> 4;
    out[o + 8] = t4 >> 12 | t5 << 1;
    out[o + 9] = t5 >> 7 | t6 << 6;
    out[o + 10] = t6 >> 2;
    out[o + 11] = t6 >> 10 | t7 << 3;
    out[o + 12] = t7 >> 5;
  }
}
function unpackT0(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 13;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10], b11 = src[o + 11], b12 = src[o + 12];
    out[j] = T0_BIAS - (b0 | (b1 & 31) << 8);
    out[j + 1] = T0_BIAS - (b1 >> 5 | b2 << 3 | (b3 & 3) << 11);
    out[j + 2] = T0_BIAS - (b3 >> 2 | (b4 & 127) << 6);
    out[j + 3] = T0_BIAS - (b4 >> 7 | b5 << 1 | (b6 & 15) << 9);
    out[j + 4] = T0_BIAS - (b6 >> 4 | b7 << 4 | (b8 & 1) << 12);
    out[j + 5] = T0_BIAS - (b8 >> 1 | (b9 & 63) << 7);
    out[j + 6] = T0_BIAS - (b9 >> 6 | b10 << 2 | (b11 & 7) << 10);
    out[j + 7] = T0_BIAS - (b11 >> 3 | b12 << 5);
  }
}
function packEta2(out, outOff, p, pOff) {
  for (let i = 0; i < 32; i++) {
    const j = pOff + (i << 3), o = outOff + i * 3;
    const t0 = 2 - p[j], t1 = 2 - p[j + 1], t2 = 2 - p[j + 2], t3 = 2 - p[j + 3], t4 = 2 - p[j + 4], t5 = 2 - p[j + 5], t6 = 2 - p[j + 6], t7 = 2 - p[j + 7];
    out[o] = t0 | t1 << 3 | t2 << 6;
    out[o + 1] = t2 >> 2 | t3 << 1 | t4 << 4 | t5 << 7;
    out[o + 2] = t5 >> 1 | t6 << 2 | t7 << 5;
  }
}
function unpackEta2(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 & 7, t1 = b0 >> 3 & 7, t2 = b0 >> 6 | (b1 & 1) << 2, t3 = b1 >> 1 & 7, t4 = b1 >> 4 & 7, t5 = b1 >> 7 | (b2 & 3) << 1, t6 = b2 >> 2 & 7, t7 = b2 >> 5;
    if ((t0 | t1 | t2 | t3 | t4 | t5 | t6 | t7) > 4 && (t0 > 4 || t1 > 4 || t2 > 4 || t3 > 4 || t4 > 4 || t5 > 4 || t6 > 4 || t7 > 4))
      throw new Error("malformed key s1/s2 outside of ETA range [-2, 2]");
    out[j] = 2 - t0;
    out[j + 1] = 2 - t1;
    out[j + 2] = 2 - t2;
    out[j + 3] = 2 - t3;
    out[j + 4] = 2 - t4;
    out[j + 5] = 2 - t5;
    out[j + 6] = 2 - t6;
    out[j + 7] = 2 - t7;
  }
}
function packEta4(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i;
    const t0 = 4 - p[j], t1 = 4 - p[j + 1];
    out[o] = t0 | t1 << 4;
  }
}
function unpackEta4(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i;
    const b0 = src[o];
    const t0 = b0 & 15, t1 = b0 >> 4;
    if (t0 > 8 || t1 > 8)
      throw new Error("malformed key s1/s2 outside of ETA range [-4, 4]");
    out[j] = 4 - t0;
    out[j + 1] = 4 - t1;
  }
}
function packZ18(out, outOff, p, pOff) {
  for (let i = 0; i < 64; i++) {
    const j = pOff + (i << 2), o = outOff + i * 9;
    const t0 = GAMMA1_17 - p[j], t1 = GAMMA1_17 - p[j + 1], t2 = GAMMA1_17 - p[j + 2], t3 = GAMMA1_17 - p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 2;
    out[o + 3] = t1 >> 6;
    out[o + 4] = t1 >> 14 | t2 << 4;
    out[o + 5] = t2 >> 4;
    out[o + 6] = t2 >> 12 | t3 << 6;
    out[o + 7] = t3 >> 2;
    out[o + 8] = t3 >> 10;
  }
}
function unpackZ18(out, outOff, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = outOff + (i << 2), o = srcOff + i * 9;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8];
    out[j] = GAMMA1_17 - (b0 | b1 << 8 | (b2 & 3) << 16);
    out[j + 1] = GAMMA1_17 - (b2 >> 2 | b3 << 6 | (b4 & 15) << 14);
    out[j + 2] = GAMMA1_17 - (b4 >> 4 | b5 << 4 | (b6 & 63) << 12);
    out[j + 3] = GAMMA1_17 - (b6 >> 6 | b7 << 2 | b8 << 10);
  }
}
function packZ20(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 5;
    const t0 = GAMMA1_19 - p[j], t1 = GAMMA1_19 - p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 4;
    out[o + 3] = t1 >> 4;
    out[o + 4] = t1 >> 12;
  }
}
function unpackZ20(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = GAMMA1_19 - (b0 | b1 << 8 | (b2 & 15) << 16);
    out[j + 1] = GAMMA1_19 - (b2 >> 4 | b3 << 4 | b4 << 12);
  }
}
function newSponge2() {
  const buf = new ArrayBuffer(200);
  return { st: new Uint8Array(buf), st32: new Uint32Array(buf) };
}
function permute2(st32) {
  swap32IfBE(st32);
  keccakP(st32);
  swap32IfBE(st32);
}
function shake256Absorb(sp, in1, in2, in3) {
  const { st, st32 } = sp;
  st32.fill(0);
  let pos = 0;
  const absorb = (buf) => {
    const len = buf.length;
    let i = 0;
    if (pos === 0 && (buf.byteOffset & 3) === 0 && len >= 136) {
      const b32 = new Uint32Array(buf.buffer, buf.byteOffset, len >> 2);
      let w = 0;
      while (len - i >= 136) {
        for (let k = 0; k < 34; k++)
          st32[k] ^= b32[w + k];
        permute2(st32);
        w += 34;
        i += 136;
      }
    }
    while (i < len) {
      st[pos++] ^= buf[i++];
      if (pos === 136) {
        permute2(st32);
        pos = 0;
      }
    }
  };
  absorb(in1);
  if (in2)
    absorb(in2);
  if (in3)
    absorb(in3);
  st[pos] ^= 31;
  st[135] ^= 128;
  permute2(st32);
}
function shake256Fixed(sp, in1, in2, in3, out) {
  shake256Absorb(sp, in1, in2, in3);
  const { st, st32 } = sp;
  let pos = 0;
  const len = out.length;
  while (pos < len) {
    if (pos > 0)
      permute2(st32);
    const take = Math.min(136, len - pos);
    out.set(st.subarray(0, take), pos);
    pos += take;
  }
}
function expandPolyA(sp, rho, j, i, out, outOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rho, 0);
  st[32] = j;
  st[33] = i;
  st[34] = 31;
  st[167] = 128;
  let cnt = 0;
  while (cnt < N2) {
    permute2(st32);
    for (let p = 0; p < 168 && cnt < N2; p += 3) {
      const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
      if (t < Q2)
        out[outOff + cnt++] = t;
    }
  }
}
function expandPolyAMAC(sp, rho, j, i, acc, sHat, sOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rho, 0);
  st[32] = j;
  st[33] = i;
  st[34] = 31;
  st[167] = 128;
  let cnt = 0;
  while (cnt < N2) {
    permute2(st32);
    for (let p = 0; p < 168 && cnt < N2; p += 3) {
      const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
      if (t < Q2) {
        acc[cnt] += t * sHat[sOff + cnt];
        cnt++;
      }
    }
  }
}
function expandEta(sp, rhoPrime, nonce, eta, out, outOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rhoPrime, 0);
  st[64] = nonce & 255;
  st[65] = nonce >> 8 & 255;
  st[66] = 31;
  st[135] = 128;
  let cnt = 0;
  if (eta === 2) {
    while (cnt < N2) {
      permute2(st32);
      for (let p = 0; p < 136 && cnt < N2; p++) {
        const b = st[p];
        const t0 = b & 15;
        const t1 = b >> 4;
        if (t0 < 15)
          out[outOff + cnt++] = 2 - (t0 - (205 * t0 >> 10) * 5);
        if (t1 < 15 && cnt < N2)
          out[outOff + cnt++] = 2 - (t1 - (205 * t1 >> 10) * 5);
      }
    }
  } else {
    while (cnt < N2) {
      permute2(st32);
      for (let p = 0; p < 136 && cnt < N2; p++) {
        const b = st[p];
        const t0 = b & 15;
        const t1 = b >> 4;
        if (t0 < 9)
          out[outOff + cnt++] = 4 - t0;
        if (t1 < 9 && cnt < N2)
          out[outOff + cnt++] = 4 - t1;
      }
    }
  }
}
function sampleInBall(sp, seed, tau, out) {
  out.fill(0);
  shake256Absorb(sp, seed, null, null);
  const { st, st32 } = sp;
  let signsLo = (st[0] | st[1] << 8 | st[2] << 16 | st[3] << 24) >>> 0;
  let signsHi = (st[4] | st[5] << 8 | st[6] << 16 | st[7] << 24) >>> 0;
  let pos = 8;
  const start = N2 - tau;
  for (let i = start; i < N2; i++) {
    let b;
    do {
      if (pos >= 136) {
        permute2(st32);
        pos = 0;
      }
      b = st[pos++];
    } while (b > i);
    out[i] = out[b];
    const bit = i - start < 32 ? signsLo & 1 : signsHi & 1;
    if (i - start < 32)
      signsLo >>>= 1;
    else
      signsHi >>>= 1;
    out[b] = 1 - (bit << 1);
  }
}
function getRounding(GAMMA2) {
  const isGamma2_2 = GAMMA2 === GAMMA2_2;
  const ALPHA = 2 * GAMMA2;
  const highBitsAndPackW1 = (w, wOff, w1, w1Out, w1PackOff) => {
    if (isGamma2_2) {
      for (let c = 0; c < N2; c += 2) {
        let v0 = w[wOff + c];
        v0 = v0 + (v0 >> 31 & Q2) | 0;
        v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
        w[wOff + c] = v0;
        const h0 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c] = h0;
        let v1 = w[wOff + c + 1];
        v1 = v1 + (v1 >> 31 & Q2) | 0;
        v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
        w[wOff + c + 1] = v1;
        const h1 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c + 1] = h1;
        w1Out[w1PackOff++] = h0 | h1 << 4;
      }
    } else {
      for (let c = 0; c < N2; c += 4) {
        let v0 = w[wOff + c];
        v0 = v0 + (v0 >> 31 & Q2) | 0;
        v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
        w[wOff + c] = v0;
        let h0 = Math.imul(v0 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h0 ^= 43 - h0 >> 31 & h0;
        w1[wOff + c] = h0;
        let v1 = w[wOff + c + 1];
        v1 = v1 + (v1 >> 31 & Q2) | 0;
        v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
        w[wOff + c + 1] = v1;
        let h1 = Math.imul(v1 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h1 ^= 43 - h1 >> 31 & h1;
        w1[wOff + c + 1] = h1;
        let v2 = w[wOff + c + 2];
        v2 = v2 + (v2 >> 31 & Q2) | 0;
        v2 = v2 - (Q2 - 1 - v2 >> 31 & Q2) | 0;
        w[wOff + c + 2] = v2;
        let h2 = Math.imul(v2 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h2 ^= 43 - h2 >> 31 & h2;
        w1[wOff + c + 2] = h2;
        let v3 = w[wOff + c + 3];
        v3 = v3 + (v3 >> 31 & Q2) | 0;
        v3 = v3 - (Q2 - 1 - v3 >> 31 & Q2) | 0;
        w[wOff + c + 3] = v3;
        let h3 = Math.imul(v3 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h3 ^= 43 - h3 >> 31 & h3;
        w1[wOff + c + 3] = h3;
        w1Out[w1PackOff++] = h0 | h1 << 6;
        w1Out[w1PackOff++] = h1 >> 2 | h2 << 4;
        w1Out[w1PackOff++] = h2 >> 4 | h3 << 2;
      }
    }
  };
  const lowBitsSub = (r0All, rOff, w, cs2) => {
    if (isGamma2_2) {
      for (let c = 0; c < N2; c++) {
        let t = cs2[c];
        t = t + (t >> 31 & Q2) | 0;
        t = t - (Q_HALF2 - t >> 31 & Q2) | 0;
        let v = w[rOff + c] - t | 0;
        v = v + (v >> 31 & Q2) | 0;
        v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
        const a1 = Math.imul(v + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        let a0 = v - Math.imul(a1, ALPHA) | 0;
        a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
        r0All[rOff + c] = a0;
      }
    } else {
      for (let c = 0; c < N2; c++) {
        let t = cs2[c];
        t = t + (t >> 31 & Q2) | 0;
        t = t - (Q_HALF2 - t >> 31 & Q2) | 0;
        let v = w[rOff + c] - t | 0;
        v = v + (v >> 31 & Q2) | 0;
        v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
        let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
        a1 ^= 43 - a1 >> 31 & a1;
        let a0 = v - Math.imul(a1, ALPHA) | 0;
        a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
        r0All[rOff + c] = a0;
      }
    }
  };
  const useHintAndPackW1 = (wApprox, hRow, w1Out, w1PackOff) => {
    if (isGamma2_2) {
      for (let c = 0; c < N2; c += 2) {
        let v0 = wApprox[c];
        v0 = v0 + (v0 >> 31 & Q2) | 0;
        v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
        let a10 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c]) {
          let a00 = v0 - Math.imul(a10, ALPHA) | 0;
          a00 = a00 - (Q_HALF2 - a00 >> 31 & Q2) | 0;
          a10 = a00 > 0 ? a10 + 1 & 15 : a10 - 1 & 15;
        }
        let v1 = wApprox[c + 1];
        v1 = v1 + (v1 >> 31 & Q2) | 0;
        v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
        let a11 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c + 1]) {
          let a01 = v1 - Math.imul(a11, ALPHA) | 0;
          a01 = a01 - (Q_HALF2 - a01 >> 31 & Q2) | 0;
          a11 = a01 > 0 ? a11 + 1 & 15 : a11 - 1 & 15;
        }
        w1Out[w1PackOff++] = a10 | a11 << 4;
      }
    } else {
      const useOne = (idx) => {
        let v = wApprox[idx];
        v = v + (v >> 31 & Q2) | 0;
        v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
        let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
        a1 ^= 43 - a1 >> 31 & a1;
        if (hRow[idx]) {
          let a0 = v - Math.imul(a1, ALPHA) | 0;
          a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
          a1 = a0 > 0 ? a1 === 43 ? 0 : a1 + 1 : a1 === 0 ? 43 : a1 - 1;
        }
        return a1;
      };
      for (let c = 0; c < N2; c += 4) {
        const a0 = useOne(c);
        const a1 = useOne(c + 1);
        const a2 = useOne(c + 2);
        const a3 = useOne(c + 3);
        w1Out[w1PackOff++] = a0 | a1 << 6;
        w1Out[w1PackOff++] = a1 >> 2 | a2 << 4;
        w1Out[w1PackOff++] = a2 >> 4 | a3 << 2;
      }
    }
  };
  return { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 };
}
function getDilithium(opts_) {
  const opts = opts_;
  const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts;
  const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, securityLevel } = opts;
  if (![2, 4].includes(ETA))
    throw new Error("Wrong ETA");
  if (![GAMMA1_17, GAMMA1_19].includes(GAMMA1))
    throw new Error("Wrong GAMMA1");
  if (![GAMMA2_1, GAMMA2_2].includes(GAMMA2))
    throw new Error("Wrong GAMMA2");
  const BETA = TAU * ETA;
  const isGamma2_2 = GAMMA2 === GAMMA2_2;
  const INV_Q = 1 / Q2;
  const { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 } = getRounding(GAMMA2);
  const ETA_POLY_BYTES = ETA === 2 ? 96 : 128;
  const Z_POLY_BYTES = GAMMA1 === GAMMA1_17 ? 576 : 640;
  const W1_POLY_BYTES = isGamma2_2 ? 128 : 192;
  const PK_LEN = 32 + K * 320;
  const SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416;
  const SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;
  const packEta = ETA === 2 ? packEta2 : packEta4;
  const unpackEta = ETA === 2 ? unpackEta2 : unpackEta4;
  const packZ = GAMMA1 === GAMMA1_17 ? packZ18 : packZ20;
  const unpackZ = GAMMA1 === GAMMA1_17 ? unpackZ18 : unpackZ20;
  const matRowMul = (w, wOff, A, aRow, z) => {
    const a0 = aRow;
    const a1 = aRow + 256;
    const a2 = aRow + 512;
    const a3 = aRow + 768;
    if (L === 7) {
      const a4 = aRow + 1024;
      const a5 = aRow + 1280;
      const a6 = aRow + 1536;
      for (let c = 0; c < N2; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c] + A[a5 + c] * z[1280 + c] + A[a6 + c] * z[1536 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
      }
    } else if (L === 5) {
      const a4 = aRow + 1024;
      for (let c = 0; c < N2; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
      }
    } else {
      for (let c = 0; c < N2; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
      }
    }
  };
  const expandMask = (sp, rhoPrime, kappa, maskBuf, out, outOff) => {
    const { st, st32 } = sp;
    st32.fill(0);
    st.set(rhoPrime, 0);
    st[64] = kappa & 255;
    st[65] = kappa >> 8 & 255;
    st[66] = 31;
    st[135] = 128;
    let off = 0;
    for (let b = 0; b < 4; b++) {
      permute2(st32);
      maskBuf.set(st.subarray(0, 136), off);
      off += 136;
    }
    permute2(st32);
    maskBuf.set(st.subarray(0, Z_POLY_BYTES - 544), off);
    unpackZ(out, outOff, maskBuf, 0);
  };
  const signRandBytes = 32;
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-ml-dsa" }),
    lengths: Object.freeze({
      secretKey: SK_LEN,
      publicKey: PK_LEN,
      seed: 32,
      signature: SIG_LEN,
      signRand: signRandBytes
    }),
    keygen: (seed) => {
      const seedDst = new Uint8Array(32 + 2);
      const randSeed = seed === void 0;
      if (randSeed)
        seed = randomBytes2(32);
      abytesDoc(seed, 32, "seed");
      seedDst.set(seed);
      if (randSeed)
        cleanBytes(seed);
      seedDst[32] = K;
      seedDst[33] = L;
      const sp = newSponge2();
      const seedExpanded = new Uint8Array(128);
      const s1 = new Int32Array(L * N2);
      const s2 = new Int32Array(K * N2);
      const s1Hat = new Int32Array(L * N2);
      const acc = new Float64Array(N2);
      const t = new Int32Array(N2);
      const t0 = new Int32Array(N2);
      const t1 = new Int32Array(N2);
      try {
        shake256Fixed(sp, seedDst, null, null, seedExpanded);
        const rho = seedExpanded.subarray(0, 32);
        const rhoPrime = seedExpanded.subarray(32, 96);
        const K_ = seedExpanded.subarray(96, 128);
        for (let i = 0; i < L; i++)
          expandEta(sp, rhoPrime, i, ETA, s1, i * N2);
        for (let i = 0; i < K; i++)
          expandEta(sp, rhoPrime, L + i, ETA, s2, i * N2);
        s1Hat.set(s1);
        for (let i = 0; i < L; i++)
          nttForward2(s1Hat, i * N2);
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(rho, 0);
        secretKey.set(K_, 32);
        let skOff = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s1, i * N2);
        for (let i = 0; i < K; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s2, i * N2);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320, skOff += 416) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N2);
          for (let c = 0; c < N2; c++) {
            const s = acc[c];
            t[c] = s - (s * INV_Q | 0) * Q2 | 0;
          }
          nttInverse2(t, 0);
          power2RoundInto(t1, t0, t, s2, i * N2);
          packT1(publicKey, pkOff, t1);
          packT0(secretKey, skOff, t0);
        }
        shake256Fixed(sp, publicKey, null, null, secretKey.subarray(64, 64 + TR_BYTES));
        return { publicKey, secretKey };
      } finally {
        cleanBytes(sp.st, seedDst, seedExpanded, s1, s2, s1Hat, t, t0, t1);
        acc.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      const rho = secretKey.subarray(0, 32);
      const sp = newSponge2();
      const s1Hat = new Int32Array(L * N2);
      const s2 = new Int32Array(K * N2);
      const acc = new Float64Array(N2);
      const tmp = new Int32Array(N2);
      const t1 = new Int32Array(N2);
      try {
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N2, secretKey, off);
          nttForward2(s1Hat, i * N2);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2, i * N2, secretKey, off);
        }
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N2);
          for (let c = 0; c < N2; c++) {
            const s = acc[c];
            tmp[c] = s - (s * INV_Q | 0) * Q2 | 0;
          }
          nttInverse2(tmp, 0);
          power2RoundInto(t1, tmp, tmp, s2, i * N2);
          packT1(publicKey, pkOff, t1);
        }
        return publicKey;
      } finally {
        cleanBytes(sp.st, s1Hat, s2, tmp, t1);
        acc.fill(0);
      }
    },
    // NOTE: random is optional.
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      opts2 = validateInternalOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      const { extraEntropy: random, externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      const ownRnd = random === false || random === void 0;
      const rnd = random === false ? new Uint8Array(32) : random === void 0 ? randomBytes2(signRandBytes) : random;
      abytesDoc(rnd, 32, "extraEntropy");
      const s1Hat = new Int32Array(L * N2);
      const s2Hat = new Int32Array(K * N2);
      const t0Hat = new Int32Array(K * N2);
      try {
        abytesDoc(secretKey, SK_LEN, "secretKey");
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N2, secretKey, off);
          nttForward2(s1Hat, i * N2);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2Hat, i * N2, secretKey, off);
          nttForward2(s2Hat, i * N2);
        }
        for (let i = 0; i < K; i++, off += 416) {
          unpackT0(t0Hat, i * N2, secretKey, off);
          nttForward2(t0Hat, i * N2);
        }
      } catch (error) {
        cleanBytes(s1Hat, s2Hat, t0Hat);
        if (ownRnd)
          cleanBytes(rnd);
        throw error;
      }
      const rho = secretKey.subarray(0, 32);
      const _K = secretKey.subarray(32, 64);
      const tr = secretKey.subarray(64, 64 + TR_BYTES);
      const sp = newSponge2();
      const A = new Int32Array(K * L * N2);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      const rhoprime = new Uint8Array(CRH_BYTES);
      const maskBuf = new Uint8Array(Z_POLY_BYTES);
      const y = new Int32Array(L * N2);
      const zNtt = new Int32Array(L * N2);
      const w = new Int32Array(K * N2);
      const w1 = new Uint8Array(K * N2);
      const cTildeIn = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      const cTilde = new Uint8Array(C_TILDE_BYTES);
      const cHat = new Int32Array(N2);
      const zOut = new Int32Array(L * N2);
      const tmp = new Int32Array(N2);
      const r0All = new Int32Array(K * N2);
      const hintBuf = new Uint8Array(OMEGA + K);
      try {
        for (let i = 0; i < K; i++) {
          for (let j = 0; j < L; j++)
            expandPolyA(sp, rho, j, i, A, (i * L + j) * N2);
        }
        if (!externalMu)
          shake256Fixed(sp, tr, msg, null, mu);
        shake256Fixed(sp, _K, rnd, mu, rhoprime);
        if (ownRnd)
          cleanBytes(rnd);
        cTildeIn.set(mu, 0);
        main_loop: for (let kappa = 0; ; ) {
          for (let i = 0; i < L; i++, kappa++) {
            expandMask(sp, rhoprime, kappa, maskBuf, y, i * N2);
          }
          zNtt.set(y);
          for (let i = 0; i < L; i++)
            nttForward2(zNtt, i * N2);
          for (let i = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
            const wOff = i * N2;
            matRowMul(w, wOff, A, i * L * N2, zNtt);
            nttInverse2(w, wOff);
            highBitsAndPackW1(w, wOff, w1, cTildeIn, w1PackOff);
          }
          shake256Fixed(sp, cTildeIn, null, null, cTilde);
          sampleInBall(sp, cTilde, TAU, cHat);
          nttForward2(cHat, 0);
          for (let i = 0; i < L; i++) {
            const zOff = i * N2;
            mulNTTInto(tmp, s1Hat, zOff, cHat);
            nttInverse2(tmp, 0);
            polyCenter(tmp);
            for (let c = 0; c < N2; c++)
              zOut[zOff + c] = tmp[c] + y[zOff + c] | 0;
            if (polyChknormCentered(zOut, zOff, GAMMA1 - BETA))
              continue main_loop;
          }
          for (let i = 0; i < K; i++) {
            const rOff = i * N2;
            mulNTTInto(tmp, s2Hat, rOff, cHat);
            nttInverse2(tmp, 0);
            lowBitsSub(r0All, rOff, w, tmp);
            if (polyChknormCentered(r0All, rOff, GAMMA2 - BETA))
              continue main_loop;
          }
          let cnt = 0;
          hintBuf.fill(0);
          for (let i = 0; i < K; i++) {
            const hOff = i * N2;
            mulNTTInto(tmp, t0Hat, hOff, cHat);
            nttInverse2(tmp, 0);
            polyCenter(tmp);
            if (polyChknormCentered(tmp, 0, GAMMA2))
              continue main_loop;
            for (let c = 0; c < N2; c++) {
              const zSigned = r0All[hOff + c] + tmp[c] | 0;
              if (zSigned > GAMMA2 || zSigned < -GAMMA2 || zSigned === -GAMMA2 && w1[hOff + c] !== 0) {
                if (cnt >= OMEGA)
                  continue main_loop;
                hintBuf[cnt++] = c;
              }
            }
            hintBuf[OMEGA + i] = cnt;
          }
          const res = new Uint8Array(SIG_LEN);
          res.set(cTilde, 0);
          let sigOff = C_TILDE_BYTES;
          for (let i = 0; i < L; i++, sigOff += Z_POLY_BYTES)
            packZ(res, sigOff, zOut, i * N2);
          res.set(hintBuf, sigOff);
          return res;
        }
      } finally {
        cleanBytes(sp.st, A, s1Hat, s2Hat, t0Hat, rhoprime, maskBuf, y, zNtt, w, w1, cTildeIn, cTilde, cHat, zOut, tmp, r0All, hintBuf);
        if (ownRnd)
          cleanBytes(rnd);
        if (!externalMu)
          cleanBytes(mu);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateInternalOpts(opts2, INTERNAL_VER_OPT_KEYS);
      const { externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const sigCopy = copyBytes(sig);
      const cTilde = sigCopy.subarray(0, C_TILDE_BYTES);
      const hintOff = C_TILDE_BYTES + L * Z_POLY_BYTES;
      let prevK = 0;
      for (let i = 0; i < K; i++) {
        const ki = sigCopy[hintOff + OMEGA + i];
        if (ki < prevK || ki > OMEGA)
          return false;
        for (let j = prevK + 1; j < ki; j++) {
          if (sigCopy[hintOff + j] <= sigCopy[hintOff + j - 1])
            return false;
        }
        prevK = ki;
      }
      for (let j = prevK; j < OMEGA; j++)
        if (sigCopy[hintOff + j] !== 0)
          return false;
      const z = new Int32Array(L * N2);
      for (let i = 0; i < L; i++) {
        unpackZ(z, i * N2, sigCopy, C_TILDE_BYTES + i * Z_POLY_BYTES);
        if (polyChknormCentered(z, i * N2, GAMMA1 - BETA))
          return false;
        nttForward2(z, i * N2);
      }
      const sp = newSponge2();
      const rho = publicKey.subarray(0, 32);
      const tr = new Uint8Array(TR_BYTES);
      shake256Fixed(sp, publicKey, null, null, tr);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      if (!externalMu)
        shake256Fixed(sp, tr, msg, null, mu);
      const cHat = new Int32Array(N2);
      sampleInBall(sp, cTilde, TAU, cHat);
      nttForward2(cHat, 0);
      const c2In = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      c2In.set(mu, 0);
      const acc = new Float64Array(N2);
      const wApprox = new Int32Array(N2);
      const t1Poly = new Int32Array(N2);
      const hRow = new Uint8Array(N2);
      for (let i = 0, hStart = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
        unpackT1(t1Poly, publicKey, 32 + i * 320);
        for (let c = 0; c < N2; c++)
          t1Poly[c] <<= D;
        nttForward2(t1Poly, 0);
        acc.fill(0);
        for (let j = 0; j < L; j++)
          expandPolyAMAC(sp, rho, j, i, acc, z, j * N2);
        for (let c = 0; c < N2; c++) {
          const ti = t1Poly[c];
          const ci = cHat[c];
          const ct = Math.imul(ti, ci) - Math.imul(ti * ci * INV_Q | 0, Q2) | 0;
          const sum = acc[c] - ct;
          wApprox[c] = sum - (sum * INV_Q | 0) * Q2 | 0;
        }
        nttInverse2(wApprox, 0);
        const hEnd = sigCopy[hintOff + OMEGA + i];
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 1;
        useHintAndPackW1(wApprox, hRow, c2In, w1PackOff);
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 0;
        hStart = hEnd;
      }
      const c2 = new Uint8Array(C_TILDE_BYTES);
      shake256Fixed(sp, c2In, null, null, c2);
      return equalBytes(cTilde, c2);
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-dsa" }),
    internal,
    securityLevel,
    keygen: internal.keygen,
    lengths: internal.lengths,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, {
        extraEntropy: opts2.extraEntropy,
        externalMu: false
      });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      abytesDoc(sig, void 0, "signature");
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey, { externalMu: false });
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashml-dsa" }),
        securityLevel,
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, {
            extraEntropy: opts2.extraEntropy,
            externalMu: false
          });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          abytesDoc(sig, void 0, "signature");
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey, {
            externalMu: false
          });
        }
      });
    }
  });
}
var ml_dsa87 = /* @__PURE__ */ (() => getDilithium({
  ...PARAMS2[5],
  CRH_BYTES: 64,
  TR_BYTES: 64,
  C_TILDE_BYTES: 64,
  securityLevel: 256
}))();

// node_modules/@noble/post-quantum/slh-dsa.js
var INTERNAL_SIG_OPT_KEYS2 = /* @__PURE__ */ Object.freeze(["extraEntropy"]);
var INTERNAL_VER_OPT_KEYS2 = /* @__PURE__ */ Object.freeze([]);
var PARAMS3 = /* @__PURE__ */ (() => Object.freeze({
  "128f": Object.freeze({ W: 16, N: 16, H: 66, D: 22, K: 33, A: 6, securityLevel: 128 }),
  "128s": Object.freeze({ W: 16, N: 16, H: 63, D: 7, K: 14, A: 12, securityLevel: 128 }),
  "192f": Object.freeze({ W: 16, N: 24, H: 66, D: 22, K: 33, A: 8, securityLevel: 192 }),
  "192s": Object.freeze({ W: 16, N: 24, H: 63, D: 7, K: 17, A: 14, securityLevel: 192 }),
  "256f": Object.freeze({ W: 16, N: 32, H: 68, D: 17, K: 35, A: 9, securityLevel: 256 }),
  "256s": Object.freeze({ W: 16, N: 32, H: 64, D: 8, K: 22, A: 14, securityLevel: 256 })
}))();
var AddressType = {
  WOTS: 0,
  WOTSPK: 1,
  HASHTREE: 2,
  FORSTREE: 3,
  FORSPK: 4,
  WOTSPRF: 5,
  FORSPRF: 6
};
var base2b = (outLen, b) => {
  const mask = getMask(b);
  return (bytes) => {
    const baseB = new Uint32Array(outLen);
    for (let out = 0, pos = 0, bits = 0, total = 0; out < outLen; out++) {
      while (bits < b) {
        total = total << 8 | bytes[pos++];
        bits += 8;
      }
      bits -= b;
      baseB[out] = total >>> bits & mask;
    }
    return baseB;
  };
};
var _1n = /* @__PURE__ */ BigInt(1);
var _8n = /* @__PURE__ */ BigInt(8);
var _0xffn = /* @__PURE__ */ BigInt(255);
function getMaskBig(bits) {
  return (_1n << BigInt(bits)) - _1n;
}
function bytesToBigIntBE(bytes, off, len) {
  let n = BigInt(0);
  for (let i = 0; i < len; i++)
    n = n << _8n | BigInt(bytes[off + i]);
  return n;
}
function copyN(dst, dstOff, src, srcOff, n) {
  for (let i = 0; i < n; i++)
    dst[dstOff + i] = src[srcOff + i];
}
function gen(opts, hashOpts_) {
  const hashOpts = hashOpts_;
  const { N: N3, W, H, D: D2, K, A, securityLevel } = opts;
  const getContext = hashOpts.getContext(opts);
  if (W !== 16)
    throw new Error("Unsupported Winternitz parameter");
  const WOTS_LOGW = 4;
  const WOTS_LEN1 = 8 * N3 / WOTS_LOGW;
  const WOTS_LEN2 = 3;
  const TREE_HEIGHT = Math.floor(H / D2);
  const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;
  const WOTS_BYTES = WOTS_LEN * N3;
  const AUTH_BYTES = TREE_HEIGHT * N3;
  const FORS_TREE_BYTES = (A + 1) * N3;
  const FORS_BYTES = K * FORS_TREE_BYTES;
  const HT_LAYER_BYTES = WOTS_BYTES + AUTH_BYTES;
  const SIG_LEN = N3 + FORS_BYTES + D2 * HT_LAYER_BYTES;
  const PK_LEN = 2 * N3;
  const SK_LEN = 4 * N3;
  const SEED_LEN = 3 * N3;
  const isComp = hashOpts.isCompressed;
  const ADDR_BYTES = isComp ? 22 : 32;
  const OFFSET_LAYER = isComp ? 0 : 3;
  const OFFSET_TREE = isComp ? 1 : 8;
  const OFFSET_TYPE = isComp ? 9 : 19;
  const OFFSET_KP_ADDR2 = isComp ? 12 : 22;
  const OFFSET_KP_ADDR1 = isComp ? 13 : 23;
  const OFFSET_CHAIN_ADDR = isComp ? 17 : 27;
  const OFFSET_TREE_INDEX = isComp ? 18 : 28;
  const OFFSET_HASH_ADDR = isComp ? 21 : 31;
  const SUBTREE_LEN = OFFSET_TREE + 8;
  const WIDE_KP = TREE_HEIGHT > 8;
  const setTree = (addr, tree) => {
    let t = tree;
    for (let i = 7; i >= 0; i--, t >>= _8n)
      addr[OFFSET_TREE + i] = Number(t & _0xffn);
  };
  const setIndex = (addr, index) => {
    addr[OFFSET_TREE_INDEX] = index >>> 24;
    addr[OFFSET_TREE_INDEX + 1] = index >>> 16;
    addr[OFFSET_TREE_INDEX + 2] = index >>> 8;
    addr[OFFSET_TREE_INDEX + 3] = index;
  };
  const setKeypair = (addr, kp) => {
    addr[OFFSET_KP_ADDR1] = kp;
    if (WIDE_KP)
      addr[OFFSET_KP_ADDR2] = kp >>> 8;
  };
  const copySubtree = (dst, src) => {
    for (let i = 0; i < SUBTREE_LEN; i++)
      dst[i] = src[i];
  };
  const copyKeypairAddr = (dst, src) => {
    copySubtree(dst, src);
    dst[OFFSET_KP_ADDR1] = src[OFFSET_KP_ADDR1];
    if (WIDE_KP)
      dst[OFFSET_KP_ADDR2] = src[OFFSET_KP_ADDR2];
  };
  const chainLengthsInto = (msg, out) => {
    let csum = 0;
    for (let i = 0, p = 0; i < N3; i++) {
      const b = msg[i];
      const hi = b >>> 4;
      const lo = b & 15;
      out[p++] = hi;
      out[p++] = lo;
      csum += 30 - hi - lo;
    }
    out[WOTS_LEN1] = csum >>> 8 & 15;
    out[WOTS_LEN1 + 1] = csum >>> 4 & 15;
    out[WOTS_LEN1 + 2] = csum & 15;
  };
  const messageToIndices = base2b(K, A);
  const TREE_BITS = TREE_HEIGHT * (D2 - 1);
  const LEAF_BITS = TREE_HEIGHT;
  const MD_BYTES = Math.ceil(A * K / 8);
  const TREE_BYTES = Math.ceil(TREE_BITS / 8);
  const LEAF_BYTES = Math.ceil(TREE_HEIGHT / 8);
  const HASH_MSG_LEN = MD_BYTES + TREE_BYTES + LEAF_BYTES;
  const TREE_MASK = getMaskBig(TREE_BITS);
  const LEAF_MASK = getMask(LEAF_BITS);
  const TREE_HEIGHT_BIG = BigInt(TREE_HEIGHT);
  const hashMessage = (R, pk, msg, context) => {
    const digest = context.Hmsg(R, pk, msg, HASH_MSG_LEN);
    const md = digest.subarray(0, MD_BYTES);
    const tree = bytesToBigIntBE(digest, MD_BYTES, TREE_BYTES) & TREE_MASK;
    const leafIdx = Number(bytesToBigIntBE(digest, MD_BYTES + TREE_BYTES, LEAF_BYTES)) & LEAF_MASK;
    return { tree, leafIdx, md };
  };
  const forsTreehash = (context, leafIdx, idxOffset, treeAddr, leafAddr, stack, current, authOut, authOff, rootOut, rootOff) => {
    const maxIdx = (1 << A) - 1;
    const forsLeafInto = context.forsLeafInto;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const addrOffset = idx + idxOffset;
      setIndex(leafAddr, addrOffset);
      if (forsLeafInto) {
        forsLeafInto(current, N3, leafAddr);
      } else {
        leafAddr[OFFSET_TYPE] = AddressType.FORSPRF;
        const prf = context.PRFaddr(leafAddr);
        leafAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        copyN(current, N3, context.thash1(prf, leafAddr), 0, N3);
      }
      let h = 0;
      for (let i = idx, o = idxOffset, l = leafIdx; ; h++, i >>>= 1, l >>>= 1, o >>>= 1) {
        if (h === A) {
          copyN(rootOut, rootOff, current, N3, N3);
          return;
        }
        if ((i ^ l) === 1)
          copyN(authOut, authOff + h * N3, current, N3, N3);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, (i >> 1) + (o >> 1));
        copyN(current, 0, stack, h * N3, N3);
        if (thash2Into)
          thash2Into(current, N3, current, treeAddr);
        else
          copyN(current, N3, context.thashN(2, current, treeAddr), 0, N3);
      }
      copyN(stack, h * N3, current, N3, N3);
    }
  };
  const merkleSign = (context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, stack, current, leafAddr, pkAddr, sigWotsOut, sigWotsOff, authOut, authOff, rootOut, rootOff) => {
    treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
    leafAddr.fill(0);
    copySubtree(leafAddr, wotsAddr);
    pkAddr.fill(0);
    copySubtree(pkAddr, wotsAddr);
    pkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
    const maxIdx = (1 << TREE_HEIGHT) - 1;
    const wotsChainGen = context.wotsChainGen;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const isTarget = idx === leafIdx && sigWotsOut !== null && wotsSteps !== null;
      setKeypair(leafAddr, idx);
      setKeypair(pkAddr, idx);
      if (wotsChainGen) {
        for (let i = 0; i < WOTS_LEN; i++) {
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          wotsChainGen(wotsPk, i * N3, isTarget ? sigWotsOut : null, sigWotsOff + i * N3, leafAddr, isTarget ? wotsSteps[i] : -1);
        }
      } else {
        for (let i = 0; i < WOTS_LEN; i++) {
          const wotsK = isTarget ? wotsSteps[i] : -1;
          const pkOff = i * N3;
          const pk = wotsPk.subarray(pkOff, pkOff + N3);
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          leafAddr[OFFSET_HASH_ADDR] = 0;
          leafAddr[OFFSET_TYPE] = AddressType.WOTSPRF;
          pk.set(context.PRFaddr(leafAddr));
          leafAddr[OFFSET_TYPE] = AddressType.WOTS;
          for (let k = 0; ; k++) {
            if (k === wotsK)
              copyN(sigWotsOut, sigWotsOff + pkOff, pk, 0, N3);
            if (k === W - 1)
              break;
            leafAddr[OFFSET_HASH_ADDR] = k;
            pk.set(context.thash1(pk, leafAddr));
          }
        }
      }
      copyN(current, N3, context.thashN(WOTS_LEN, wotsPk, pkAddr), 0, N3);
      let h = 0;
      for (let i = idx, l = leafIdx; ; h++, i >>>= 1, l >>>= 1) {
        if (h === TREE_HEIGHT) {
          copyN(rootOut, rootOff, current, N3, N3);
          return;
        }
        if (authOut !== null && (i ^ l) === 1)
          copyN(authOut, authOff + h * N3, current, N3, N3);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, i >> 1);
        copyN(current, 0, stack, h * N3, N3);
        if (thash2Into)
          thash2Into(current, N3, current, treeAddr);
        else
          copyN(current, N3, context.thashN(2, current, treeAddr), 0, N3);
      }
      copyN(stack, h * N3, current, N3, N3);
    }
  };
  const computeRootInto = (leaf, leafOff, leafIdx, idxOffset, authSrc, authOff, treeHeight, context, addr, buffer, out, outOff) => {
    const thash2Into = context.thash2Into;
    if ((leafIdx & 1) !== 0) {
      copyN(buffer, N3, leaf, leafOff, N3);
      copyN(buffer, 0, authSrc, authOff, N3);
    } else {
      copyN(buffer, 0, leaf, leafOff, N3);
      copyN(buffer, N3, authSrc, authOff, N3);
    }
    leafIdx >>>= 1;
    idxOffset >>>= 1;
    for (let i = 0; i < treeHeight - 1; i++, leafIdx >>>= 1, idxOffset >>>= 1) {
      addr[OFFSET_CHAIN_ADDR] = i + 1;
      setIndex(addr, leafIdx + idxOffset);
      const aOff = authOff + (i + 1) * N3;
      if ((leafIdx & 1) !== 0) {
        if (thash2Into)
          thash2Into(buffer, N3, buffer, addr);
        else
          copyN(buffer, N3, context.thashN(2, buffer, addr), 0, N3);
        copyN(buffer, 0, authSrc, aOff, N3);
      } else {
        if (thash2Into)
          thash2Into(buffer, 0, buffer, addr);
        else
          copyN(buffer, 0, context.thashN(2, buffer, addr), 0, N3);
        copyN(buffer, N3, authSrc, aOff, N3);
      }
    }
    addr[OFFSET_CHAIN_ADDR] = treeHeight;
    setIndex(addr, leafIdx + idxOffset);
    if (thash2Into)
      thash2Into(out, outOff, buffer, addr);
    else
      copyN(out, outOff, context.thashN(2, buffer, addr), 0, N3);
  };
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-slh-dsa" }),
    lengths: Object.freeze({
      publicKey: PK_LEN,
      secretKey: SK_LEN,
      signature: SIG_LEN,
      seed: SEED_LEN,
      signRand: N3
    }),
    keygen(seed) {
      const ownSeed = seed === void 0;
      if (!ownSeed)
        abytesDoc(seed, SEED_LEN, "seed");
      const s = ownSeed ? randomBytes2(SEED_LEN) : seed;
      const secretSeed = s.subarray(0, N3);
      const secretPRF = s.subarray(N3, 2 * N3);
      const publicSeed = s.subarray(2 * N3, SEED_LEN);
      const context = getContext(publicSeed, secretSeed);
      const topTreeAddr = new Uint8Array(ADDR_BYTES);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const stack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N3);
      try {
        topTreeAddr[OFFSET_LAYER] = D2 - 1;
        wotsAddr[OFFSET_LAYER] = D2 - 1;
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(publicSeed, 0);
        merkleSign(context, wotsAddr, topTreeAddr, ~0 >>> 0, null, wotsPk, stack, current, leafAddr, pkAddr, null, 0, null, 0, publicKey, N3);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(secretSeed, 0);
        secretKey.set(secretPRF, N3);
        secretKey.set(publicKey, 2 * N3);
        return { publicKey, secretKey };
      } finally {
        context.clean();
        topTreeAddr.fill(0);
        wotsAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        wotsPk.fill(0);
        stack.fill(0);
        current.fill(0);
        if (ownSeed)
          s.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      return Uint8Array.from(secretKey.subarray(2 * N3, SK_LEN));
    },
    sign: (msg, sk, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS2);
      abytesDoc(sk, SK_LEN, "secretKey");
      const skSeed = sk.subarray(0, N3);
      const skPRF = sk.subarray(N3, 2 * N3);
      const pk = sk.subarray(2 * N3, SK_LEN);
      const pkSeed = pk.subarray(0, N3);
      const { extraEntropy } = opts2;
      const ownRand = extraEntropy === void 0;
      const random = extraEntropy === false ? pkSeed : ownRand ? randomBytes2(N3) : abytesDoc(extraEntropy, N3);
      const context = getContext(pkSeed, skSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsLeaf = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N3);
      const forsStack = new Uint8Array(A * N3);
      const htStack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N3);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const root = new Uint8Array(N3);
      let indices;
      let R;
      try {
        const SIG = new Uint8Array(SIG_LEN);
        R = context.PRFmsg(skPRF, random, msg);
        SIG.set(R, 0);
        let { tree, leafIdx, md } = hashMessage(R, pk, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsLeaf, wotsAddr);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        indices = messageToIndices(md);
        let sigOff = N3;
        const prfInto = context.prfInto;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_TYPE] = AddressType.FORSPRF;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          if (prfInto)
            prfInto(SIG, sigOff, forsTreeAddr);
          else
            copyN(SIG, sigOff, context.PRFaddr(forsTreeAddr), 0, N3);
          sigOff += N3;
          forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
          forsTreehash(context, indices[i], idxOffset, forsTreeAddr, forsLeaf, forsStack, current, SIG, sigOff, forsRoots, i * N3);
          sigOff += A * N3;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          chainLengthsInto(root, wotsSteps);
          merkleSign(context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, htStack, current, leafAddr, pkAddr, SIG, sigOff, SIG, sigOff + WOTS_BYTES, root, 0);
          sigOff += HT_LAYER_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return SIG;
      } finally {
        context.clean();
        if (R !== void 0)
          R.fill(0);
        if (ownRand)
          random.fill(0);
        if (indices !== void 0)
          indices.fill(0);
        wotsAddr.fill(0);
        forsLeaf.fill(0);
        forsTreeAddr.fill(0);
        forsPkAddr.fill(0);
        treeAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        forsRoots.fill(0);
        forsStack.fill(0);
        htStack.fill(0);
        current.fill(0);
        wotsPk.fill(0);
        wotsSteps.fill(0);
        root.fill(0);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      validateVerOpts(opts2, INTERNAL_VER_OPT_KEYS2);
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const pkSeed = publicKey.subarray(0, N3);
      const pubRoot = publicKey.subarray(N3, PK_LEN);
      const context = getContext(pkSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const wotsPkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N3);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const buffer = new Uint8Array(2 * N3);
      const leafBuf = new Uint8Array(N3);
      const root = new Uint8Array(N3);
      try {
        const random = sig.subarray(0, N3);
        let { tree, leafIdx, md } = hashMessage(random, publicKey, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        const indices = messageToIndices(md);
        const thash1Into = context.thash1Into;
        let sigOff = N3;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          if (thash1Into)
            thash1Into(leafBuf, 0, sig, sigOff, forsTreeAddr);
          else
            copyN(leafBuf, 0, context.thash1(sig.subarray(sigOff, sigOff + N3), forsTreeAddr), 0, N3);
          sigOff += N3;
          computeRootInto(leafBuf, 0, indices[i], idxOffset, sig, sigOff, A, context, forsTreeAddr, buffer, forsRoots, i * N3);
          sigOff += A * N3;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        wotsPkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
        const wotsChainVer = context.wotsChainVer;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          copyKeypairAddr(wotsPkAddr, wotsAddr);
          chainLengthsInto(root, wotsSteps);
          if (wotsChainVer) {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              wotsChainVer(wotsPk, j * N3, sig, sigOff + j * N3, wotsAddr, wotsSteps[j]);
            }
          } else {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              const start = wotsSteps[j];
              const pkOff = j * N3;
              const out = wotsPk.subarray(pkOff, pkOff + N3);
              copyN(wotsPk, pkOff, sig, sigOff + pkOff, N3);
              for (let k = start; k < W - 1; k++) {
                wotsAddr[OFFSET_HASH_ADDR] = k;
                out.set(context.thash1(out, wotsAddr));
              }
            }
          }
          sigOff += WOTS_BYTES;
          leafBuf.set(context.thashN(WOTS_LEN, wotsPk, wotsPkAddr));
          computeRootInto(leafBuf, 0, leafIdx, 0, sig, sigOff, TREE_HEIGHT, context, treeAddr, buffer, root, 0);
          sigOff += AUTH_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return equalBytes(root, pubRoot);
      } finally {
        context.clean();
      }
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "slh-dsa" }),
    internal,
    securityLevel,
    lengths: internal.lengths,
    keygen: internal.keygen,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey);
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashslh-dsa" }),
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey);
        }
      });
    }
  });
}
var genShake2 = () => (opts) => (pubSeed, skSeed) => {
  const { N: N3 } = opts;
  const h0 = shake256.create({}).update(pubSeed);
  const h0tmp = h0.clone();
  const st = new Uint8Array(200);
  const st32 = new Uint32Array(st.buffer);
  const thashOut = new Uint8Array(N3);
  const prfOut = new Uint8Array(N3);
  const chainBuf = new Uint8Array(N3);
  const off1 = N3 + 32;
  const pad1 = off1 + N3;
  const pad2 = off1 + 2 * N3;
  const permute3 = () => {
    swap32IfBE(st32);
    keccakP(st32);
    swap32IfBE(st32);
  };
  const hash1Block = (addr, inp, inpOff) => {
    st32.fill(0);
    for (let i = 0; i < N3; i++)
      st[i] = pubSeed[i];
    for (let i = 0; i < 32; i++)
      st[N3 + i] = addr[i];
    for (let i = 0; i < N3; i++)
      st[off1 + i] = inp[inpOff + i];
    st[pad1] = 31;
    st[135] = 128;
    permute3();
  };
  const thash = (blocks, input, addr) => {
    const len = blocks * N3;
    if (blocks === 1) {
      hash1Block(addr, input, 0);
      copyN(thashOut, 0, st, 0, N3);
      return thashOut;
    }
    if (blocks === 2) {
      st32.fill(0);
      for (let i = 0; i < N3; i++)
        st[i] = pubSeed[i];
      for (let i = 0; i < 32; i++)
        st[N3 + i] = addr[i];
      const n2 = N3 << 1;
      for (let i = 0; i < n2; i++)
        st[off1 + i] = input[i];
      st[pad2] = 31;
      st[135] = 128;
      permute3();
      copyN(thashOut, 0, st, 0, N3);
      return thashOut;
    }
    h0._cloneInto(h0tmp).update(addr).update(input.length === len ? input : input.subarray(0, len)).xofInto(thashOut);
    return thashOut;
  };
  return {
    PRFaddr: (addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      hash1Block(addr, skSeed, 0);
      copyN(prfOut, 0, st, 0, N3);
      return prfOut;
    },
    prfInto: (out, outOff, addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      hash1Block(addr, skSeed, 0);
      copyN(out, outOff, st, 0, N3);
    },
    PRFmsg: (skPRF, random, msg) => {
      return shake256.create({}).update(skPRF).update(random).update(msg).digest().subarray(0, N3);
    },
    Hmsg: (R, pk, m, outLen) => {
      return shake256.create({}).update(R.subarray(0, N3)).update(pk).update(m).xof(outLen);
    },
    thash1: thash.bind(null, 1),
    thashN: thash,
    thash1Into: (out, outOff, inp, inpOff, addr) => {
      hash1Block(addr, inp, inpOff);
      copyN(out, outOff, st, 0, N3);
    },
    thash2Into: (out, outOff, inp, addr) => {
      st32.fill(0);
      for (let i = 0; i < N3; i++)
        st[i] = pubSeed[i];
      for (let i = 0; i < 32; i++)
        st[N3 + i] = addr[i];
      const n2 = N3 << 1;
      for (let i = 0; i < n2; i++)
        st[off1 + i] = inp[i];
      st[pad2] = 31;
      st[135] = 128;
      permute3();
      copyN(out, outOff, st, 0, N3);
    },
    forsLeafInto: (out, outOff, addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[19] = AddressType.FORSPRF;
      hash1Block(addr, skSeed, 0);
      copyN(chainBuf, 0, st, 0, N3);
      addr[19] = AddressType.FORSTREE;
      hash1Block(addr, chainBuf, 0);
      copyN(out, outOff, st, 0, N3);
    },
    wotsChainGen: (pkOut, pkOff, sigOut, sigOff, addr, sigStep) => {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[31] = 0;
      addr[19] = AddressType.WOTSPRF;
      hash1Block(addr, skSeed, 0);
      copyN(chainBuf, 0, st, 0, N3);
      addr[19] = AddressType.WOTS;
      if (sigStep === 0)
        copyN(sigOut, sigOff, chainBuf, 0, N3);
      for (let k = 0; k < 15; k++) {
        addr[31] = k;
        hash1Block(addr, chainBuf, 0);
        copyN(chainBuf, 0, st, 0, N3);
        if (k + 1 === sigStep)
          copyN(sigOut, sigOff, chainBuf, 0, N3);
      }
      copyN(pkOut, pkOff, chainBuf, 0, N3);
    },
    wotsChainVer: (pkOut, pkOff, sigIn, sigOff, addr, start) => {
      copyN(chainBuf, 0, sigIn, sigOff, N3);
      for (let k = start; k < 15; k++) {
        addr[31] = k;
        hash1Block(addr, chainBuf, 0);
        copyN(chainBuf, 0, st, 0, N3);
      }
      copyN(pkOut, pkOff, chainBuf, 0, N3);
    },
    clean: () => {
      h0.destroy();
      h0tmp.destroy();
      st.fill(0);
      thashOut.fill(0);
      prfOut.fill(0);
      chainBuf.fill(0);
    }
  };
};
var SHAKE_SIMPLE = /* @__PURE__ */ (() => ({ isCompressed: false, getContext: genShake2() }))();
var slh_dsa_shake_256s = /* @__PURE__ */ (() => gen(PARAMS3["256s"], SHAKE_SIMPLE))();

// packages/syzygy-neuro-privacy-verify/src/pqc.mjs
var ML_KEM_1024_PK_BYTES = 1568;
var ML_KEM_1024_CT_BYTES = 1568;
var ML_DSA_87_PK_BYTES = 2592;
var ML_DSA_87_SIG_BYTES = 4627;
var SLH_DSA_256S_PK_BYTES = 64;
var SLH_DSA_256S_SIG_BYTES = 29792;
function canonicalizeJson(value) {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error(`Non-finite number: ${String(value)}`);
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => v === void 0 ? "null" : canonicalizeJson(v)).join(",")}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== void 0).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(",")}}`;
}
function stripAttestations(bundle) {
  if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) return {};
  const out = {};
  for (const k of Object.keys(bundle)) {
    if (k === "pqcAttestation") continue;
    out[k] = bundle[k];
  }
  return out;
}
function computeDualDigest(payload, domain = "SYZYGY-NEURO-PRIVACY-V1") {
  const canonical = `${domain}:${canonicalizeJson(payload)}`;
  const sha512Hex = crypto2.createHash("sha512").update(canonical, "utf8").digest("hex");
  const sha3_512Hex = crypto2.createHash("sha3-512").update(canonical, "utf8").digest("hex");
  const dualCombinerHex = crypto2.createHash("sha3-512").update(`${domain}:COMBINER:${sha512Hex}:${sha3_512Hex}`, "utf8").digest("hex");
  return { domain, sha512Hex, sha3_512Hex, dualCombinerHex };
}
function timingSafeHexMatch(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (!/^[0-9a-f]{128}$/i.test(a) || !/^[0-9a-f]{128}$/i.test(b)) return false;
  const ba = Buffer.from(a.toLowerCase(), "utf8");
  const bb = Buffer.from(b.toLowerCase(), "utf8");
  return ba.length === bb.length && crypto2.timingSafeEqual(ba, bb);
}
function buildSigningTranscript(dualCombinerHex, purpose) {
  return new TextEncoder().encode(`SYZYGY-NEURO-PRIVACY-PQC-V1:${purpose}:${String(dualCombinerHex).toLowerCase()}`);
}
var KEY_CACHE = /* @__PURE__ */ new Map();
function generateNeuroPqcKeySet(seedLabel = "SYZYGY-NEURO-PRIVACY-KEYSET-V1") {
  if (seedLabel && KEY_CACHE.has(seedLabel)) return KEY_CACHE.get(seedLabel);
  const mlDsaSeed = seedLabel ? new Uint8Array(crypto2.createHash("sha256").update(`${seedLabel}:mldsa87`).digest()) : void 0;
  const slhSeed = seedLabel ? new Uint8Array(
    Buffer.concat([
      crypto2.createHash("sha256").update(`${seedLabel}:slh1`).digest(),
      crypto2.createHash("sha256").update(`${seedLabel}:slh2`).digest(),
      crypto2.createHash("sha256").update(`${seedLabel}:slh3`).digest()
    ])
  ) : void 0;
  const kemSeed = seedLabel ? new Uint8Array(
    Buffer.concat([
      crypto2.createHash("sha256").update(`${seedLabel}:kem1`).digest(),
      crypto2.createHash("sha256").update(`${seedLabel}:kem2`).digest()
    ])
  ) : void 0;
  const keySet = {
    mlDsa87: mlDsaSeed ? ml_dsa87.keygen(mlDsaSeed) : ml_dsa87.keygen(),
    slhDsa256s: slhSeed ? slh_dsa_shake_256s.keygen(slhSeed) : slh_dsa_shake_256s.keygen(),
    mlKem1024: kemSeed ? ml_kem1024.keygen(kemSeed) : ml_kem1024.keygen()
  };
  if (seedLabel) KEY_CACHE.set(seedLabel, keySet);
  return keySet;
}
function verifyMlDsa87Seal(dualCombinerHex, seal, purpose = "NEURO-EDF-LSL-AUDIT") {
  if (!seal || typeof seal !== "object") return { valid: false, reason: "Missing ML-DSA-87 attestation object." };
  if (seal.algorithm !== "ML-DSA-87" && seal.algorithm !== "FIPS-204-ML-DSA-87") {
    return { valid: false, reason: `Unsupported ML-DSA algorithm: ${String(seal.algorithm)}` };
  }
  if (!timingSafeHexMatch(seal.signedDigestHex, dualCombinerHex)) {
    return { valid: false, reason: "ML-DSA-87 signedDigestHex does not match recomputed dualCombinerHex." };
  }
  const pkBuf = typeof seal.publicKeyBase64 === "string" ? Buffer.from(seal.publicKeyBase64.trim(), "base64") : null;
  const sigBuf = typeof seal.signatureBase64 === "string" ? Buffer.from(seal.signatureBase64.trim(), "base64") : null;
  if (!pkBuf || pkBuf.byteLength !== ML_DSA_87_PK_BYTES) {
    return { valid: false, reason: `Invalid ML-DSA-87 publicKey length: ${pkBuf ? pkBuf.byteLength : 0} (expected ${ML_DSA_87_PK_BYTES} B).` };
  }
  if (!sigBuf || sigBuf.byteLength !== ML_DSA_87_SIG_BYTES) {
    return { valid: false, reason: `Invalid ML-DSA-87 signature length: ${sigBuf ? sigBuf.byteLength : 0} (expected ${ML_DSA_87_SIG_BYTES} B).` };
  }
  try {
    const msg = buildSigningTranscript(dualCombinerHex, purpose);
    const ok = ml_dsa87.verify(new Uint8Array(sigBuf), msg, new Uint8Array(pkBuf));
    return ok ? { valid: true, reason: "FIPS 204 ML-DSA-87 verified live via @noble/post-quantum." } : { valid: false, reason: "ML-DSA-87 cryptographic signature verification FAILED." };
  } catch (err) {
    return { valid: false, reason: `ML-DSA-87 verify error: ${err instanceof Error ? err.message : String(err)}` };
  }
}
function verifySlhDsa256sSeal(dualCombinerHex, seal, purpose = "NEURO-CONSENT-ARCHIVAL") {
  if (!seal || typeof seal !== "object") return { valid: false, reason: "Missing SLH-DSA-SHAKE-256s archival consent seal." };
  if (seal.algorithm !== "SLH-DSA-SHAKE-256s" && seal.algorithm !== "FIPS-205-SLH-DSA-SHAKE-256s") {
    return { valid: false, reason: `Unsupported SLH-DSA algorithm: ${String(seal.algorithm)}` };
  }
  if (!timingSafeHexMatch(seal.signedDigestHex, dualCombinerHex)) {
    return { valid: false, reason: "SLH-DSA-256s signedDigestHex does not match recomputed dualCombinerHex." };
  }
  const pkBuf = typeof seal.publicKeyBase64 === "string" ? Buffer.from(seal.publicKeyBase64.trim(), "base64") : null;
  const sigBuf = typeof seal.signatureBase64 === "string" ? Buffer.from(seal.signatureBase64.trim(), "base64") : null;
  if (!pkBuf || pkBuf.byteLength !== SLH_DSA_256S_PK_BYTES) {
    return { valid: false, reason: `Invalid SLH-DSA-256s publicKey length: ${pkBuf ? pkBuf.byteLength : 0} (expected ${SLH_DSA_256S_PK_BYTES} B).` };
  }
  if (!sigBuf || sigBuf.byteLength !== SLH_DSA_256S_SIG_BYTES) {
    return { valid: false, reason: `Invalid SLH-DSA-256s signature length: ${sigBuf ? sigBuf.byteLength : 0} (expected ${SLH_DSA_256S_SIG_BYTES} B).` };
  }
  try {
    const msg = buildSigningTranscript(dualCombinerHex, purpose);
    const ok = slh_dsa_shake_256s.verify(new Uint8Array(sigBuf), msg, new Uint8Array(pkBuf));
    return ok ? { valid: true, reason: "FIPS 205 SLH-DSA-SHAKE-256s verified live via @noble/post-quantum." } : { valid: false, reason: "SLH-DSA-SHAKE-256s cryptographic signature verification FAILED." };
  } catch (err) {
    return { valid: false, reason: `SLH-DSA-256s verify error: ${err instanceof Error ? err.message : String(err)}` };
  }
}
function verifyMlKem1024Capsule(kemObj) {
  if (!kemObj || typeof kemObj !== "object") return { valid: false, reason: "Missing ML-KEM-1024 LSL session key encapsulation." };
  if (kemObj.algorithm !== "ML-KEM-1024" && kemObj.algorithm !== "FIPS-203-ML-KEM-1024") {
    return { valid: false, reason: `Unsupported KEM algorithm: ${String(kemObj.algorithm)} (expected ML-KEM-1024).` };
  }
  const pkBuf = typeof kemObj.publicKeyBase64 === "string" ? Buffer.from(kemObj.publicKeyBase64.trim(), "base64") : null;
  const ctBuf = typeof kemObj.cipherTextBase64 === "string" ? Buffer.from(kemObj.cipherTextBase64.trim(), "base64") : null;
  if (!pkBuf || pkBuf.byteLength !== ML_KEM_1024_PK_BYTES) {
    return { valid: false, reason: `Invalid ML-KEM-1024 publicKey length: ${pkBuf ? pkBuf.byteLength : 0} (expected ${ML_KEM_1024_PK_BYTES} B).` };
  }
  if (!ctBuf || ctBuf.byteLength !== ML_KEM_1024_CT_BYTES) {
    return { valid: false, reason: `Invalid ML-KEM-1024 cipherText length: ${ctBuf ? ctBuf.byteLength : 0} (expected ${ML_KEM_1024_CT_BYTES} B).` };
  }
  try {
    const probe = ml_kem1024.encapsulate(new Uint8Array(pkBuf));
    if (probe.cipherText.length !== ML_KEM_1024_CT_BYTES || probe.sharedSecret.length !== 32) {
      return { valid: false, reason: "ML-KEM-1024 public key live encapsulation probe failed." };
    }
    return { valid: true, reason: "FIPS 203 ML-KEM-1024 public key & 1,568-byte ciphertext validated live via @noble/post-quantum." };
  } catch (err) {
    return { valid: false, reason: `ML-KEM-1024 key validation error: ${err instanceof Error ? err.message : String(err)}` };
  }
}
function signNeuroBundle(unsignedBundle, options = {}) {
  const includeSlhDsa = options.includeSlhDsa !== false;
  const keySet = options.keySet || generateNeuroPqcKeySet(options.seedLabel || "SYZYGY-NEURO-PRIVACY-KEYSET-V1");
  const clean2 = stripAttestations(unsignedBundle);
  const digest = computeDualDigest(clean2);
  const mlMsg = buildSigningTranscript(digest.dualCombinerHex, "NEURO-EDF-LSL-AUDIT");
  const mlSig = ml_dsa87.sign(mlMsg, keySet.mlDsa87.secretKey);
  const kemEnc = ml_kem1024.encapsulate(keySet.mlKem1024.publicKey);
  let slhSeal = options.precomputedSlhDsa || null;
  if (!slhSeal && includeSlhDsa) {
    const slhMsg = buildSigningTranscript(digest.dualCombinerHex, "NEURO-CONSENT-ARCHIVAL");
    const slhSig = slh_dsa_shake_256s.sign(slhMsg, keySet.slhDsa256s.secretKey);
    slhSeal = {
      algorithm: "SLH-DSA-SHAKE-256s",
      keyId: "syzygy-neuro-slhdsa256s-2026",
      publicKeyBase64: Buffer.from(keySet.slhDsa256s.publicKey).toString("base64"),
      signatureBase64: Buffer.from(slhSig).toString("base64"),
      signedDigestHex: digest.dualCombinerHex
    };
  }
  return {
    ...clean2,
    pqcAttestation: {
      digests: digest,
      mlDsa87: {
        algorithm: "ML-DSA-87",
        keyId: "syzygy-neuro-mldsa87-2026",
        publicKeyBase64: Buffer.from(keySet.mlDsa87.publicKey).toString("base64"),
        signatureBase64: Buffer.from(mlSig).toString("base64"),
        signedDigestHex: digest.dualCombinerHex
      },
      mlKem1024: {
        algorithm: "ML-KEM-1024",
        keyId: "syzygy-neuro-mlkem1024-2026",
        publicKeyBase64: Buffer.from(keySet.mlKem1024.publicKey).toString("base64"),
        cipherTextBase64: Buffer.from(kemEnc.cipherText).toString("base64"),
        sharedSecretSha3_256Hex: crypto2.createHash("sha3-256").update(kemEnc.sharedSecret).digest("hex")
      },
      ...slhSeal ? { slhDsa256s: slhSeal } : {}
    }
  };
}

// packages/syzygy-neuro-privacy-verify/src/engines.mjs
function computeEpsilonLdpSnr({ signalStdUv, noiseStdUv, sensitivityDeltaF, epsilon }) {
  const sig = Number(signalStdUv);
  const noi = Number(noiseStdUv);
  const df = Number(sensitivityDeltaF);
  const eps = Number(epsilon);
  if (!Number.isFinite(sig) || !Number.isFinite(noi) || !Number.isFinite(df) || !Number.isFinite(eps) || eps <= 0) {
    return { snrLinear: 0, snrDb: Number.NEGATIVE_INFINITY, ldpNoiseVar: Number.POSITIVE_INFINITY };
  }
  const ldpNoiseVar = 2 * Math.pow(df / eps, 2);
  const denom = noi * noi + ldpNoiseVar;
  const snrLinear = denom > 0 ? sig * sig / denom : 0;
  const snrDb = snrLinear > 0 ? 10 * Math.log10(snrLinear) : Number.NEGATIVE_INFINITY;
  return {
    snrLinear: Math.round(snrLinear * 1e3) / 1e3,
    snrDb: Math.round(snrDb * 100) / 100,
    ldpNoiseVar: Math.round(ldpNoiseVar * 1e4) / 1e4
  };
}
function makeEval(rule, passed, detail, statusOverride = null) {
  const status = statusOverride || (passed ? "PASS" : rule.severity === "MEDIUM" ? "WARN" : "FAIL");
  return {
    id: rule.id,
    profile: rule.profile,
    severity: rule.severity,
    standard: rule.standard,
    title: rule.title,
    passed: status === "PASS",
    status,
    detail
  };
}
function verifyNeuroBundle(bundle, options = {}) {
  const profile = String(options.profile || "all").toLowerCase();
  const strict = Boolean(options.strict);
  const b = bundle && typeof bundle === "object" ? bundle : {};
  const eu = b.euAiAndGlobal && typeof b.euAiAndGlobal === "object" ? b.euAiAndGlobal : {};
  const us = b.usStates && typeof b.usStates === "object" ? b.usStates : {};
  const bio = b.biophysics && typeof b.biophysics === "object" ? b.biophysics : {};
  const stream = b.pqcStream && typeof b.pqcStream === "object" ? b.pqcStream : {};
  const att = b.pqcAttestation && typeof b.pqcAttestation === "object" ? b.pqcAttestation : {};
  const clean2 = stripAttestations(b);
  const recomputed = computeDualDigest(clean2);
  const ruleMap = Object.fromEntries(NEURO_RULES.map((r) => [r.id, r]));
  const allEvals = [];
  {
    const ok2 = eu.subliminalManipulationBlocked === true;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-01"],
        ok2,
        ok2 ? "EU AI Act Art. 5(1)(a) subliminal/covert neuro-manipulation guard enforced." : "EU AI Act Art. 5(1)(a) VETO: subliminal/covert manipulation safeguard missing or bypassed (\u20AC35M / 7% turnover penalty)."
      )
    );
  }
  {
    const ok2 = eu.vulnerabilityExploitationBlocked === true;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-02"],
        ok2,
        ok2 ? "EU AI Act Art. 5(1)(b) cognitive/neuro-developmental vulnerability exploitation blocked." : "EU AI Act Art. 5(1)(b) VETO: vulnerability exploitation safeguard missing."
      )
    );
  }
  {
    const ctx = String(eu.deploymentContext || "").toLowerCase();
    const emotionOn = eu.emotionInferenceEnabled === true;
    const medSafeExempt = eu.strictMedicalOrSafetyException === true;
    const prohibited = emotionOn && (ctx === "workplace" || ctx === "education") && !medSafeExempt;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-03"],
        !prohibited,
        prohibited ? `EU AI Act Art. 5(1)(f) HARD VETO (live Feb 2, 2025): Emotion inference in "${ctx}" is prohibited EVEN WITH user consent (medical/safety exception=false).` : `EU AI Act Art. 5(1)(f) compliant (context=${ctx || "clinical-assistive"}, emotionInference=${emotionOn}).`
      )
    );
  }
  {
    const chile = eu.chileLey21383 && typeof eu.chileLey21383 === "object" ? eu.chileLey21383 : {};
    const ok2 = chile.explicitInformedConsent === true && chile.rawCommercializationBlocked === true && chile.revocationDeletionSupported === true;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-04"],
        ok2,
        ok2 ? "Chile Ley 21.383 (Girardi v. Emotiv) consent, non-commercialization, and deletion controls verified." : "Chile Ley 21.383 non-compliant: missing explicit consent, raw commercialization ban, or deletion workflow."
      )
    );
  }
  {
    const tag = String(eu.unescoRec2025Status || "");
    const ok2 = tag === "NON_BINDING_SOFT_LAW";
    allEvals.push(
      makeEval(
        ruleMap["NEURO-05"],
        ok2,
        ok2 ? "UNESCO SHS/BIO/REC-NEURO/2025 accurately tagged NON_BINDING_SOFT_LAW." : `UNESCO SHS/BIO/REC-NEURO/2025 mislabeled (${tag || "MISSING"}) \u2014 must be tagged NON_BINDING_SOFT_LAW.`
      )
    );
  }
  {
    const std = String(eu.ieeeReportingStandard || "");
    const ok2 = std === "IEEE 2794-2026" && eu.ieee2794MetadataComplete === true;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-06"],
        ok2,
        ok2 ? "IEEE Std 2794-2026 reporting metadata complete and accurately versioned." : `Invalid IEEE reporting standard (${std || "MISSING"}, complete=${String(eu.ieee2794MetadataComplete)}) \u2014 must reference IEEE 2794-2026 (NOT 2024).`
      )
    );
  }
  {
    const co = us.coloradoHb241058 && typeof us.coloradoHb241058 === "object" ? us.coloradoHb241058 : {};
    const ok2 = co.sensitiveOptInConsent === true && co.dpaCompleted === true;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-07"],
        ok2,
        ok2 ? "Colorado HB 24-1058 sensitive neural-data opt-in & CPA DPA verified." : "Colorado HB 24-1058 gap: sensitive opt-in consent or Data Protection Assessment missing."
      )
    );
  }
  {
    const ca = us.californiaSb1223 && typeof us.californiaSb1223 === "object" ? us.californiaSb1223 : {};
    const ok2 = ca.classifiedAsSpi === true && ca.limitUseDisclosureEnabled === true && ca.optInSaleShareRequired === true;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-08"],
        ok2,
        ok2 ? "California SB 1223 CCPA/CPRA SPI classification & Limit-Use controls verified." : "California SB 1223 gap: neural SPI Limit-Use or sale/share opt-in guard missing."
      )
    );
  }
  {
    const mt = us.montanaSb163 && typeof us.montanaSb163 === "object" ? us.montanaSb163 : {};
    const ok2 = mt.perPurposeConsent === true && mt.separateThirdPartyConsent === true && mt.judicialWarrantRequired === true;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-09"],
        ok2,
        ok2 ? "Montana SB 163 per-purpose consent, separate third-party consent & judicial warrant gate verified." : "Montana SB 163 gap: missing per-purpose consent, third-party consent separation, or judicial warrant gate."
      )
    );
  }
  {
    const ct = us.connecticutSb1295 && typeof us.connecticutSb1295 === "object" ? us.connecticutSb1295 : {};
    const ok2 = String(ct.statutoryScope || "").toUpperCase() === "CNS_ONLY" && ct.optInConsent === true;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-10"],
        ok2,
        ok2 ? "Connecticut SB 1295 CNS-only statutory neural scope & CTDPA opt-in verified." : `Connecticut SB 1295 gap: statutoryScope=${String(ct.statutoryScope)} (expected CNS_ONLY), optIn=${String(ct.optInConsent)}.`
      )
    );
  }
  {
    const vt = us.vermontAct101S71 && typeof us.vermontAct101S71 === "object" ? us.vermontAct101S71 : {};
    const ok2 = vt.effectiveDateIso === "2028-01-01" && vt.readinessProgramActive === true;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-11"],
        ok2,
        ok2 ? "Vermont Act 101 / VT S.71 readiness active with accurate effective date 2028-01-01." : `Vermont Act 101 / S.71 gap: effectiveDateIso=${String(vt.effectiveDateIso)} (expected 2028-01-01), active=${String(vt.readinessProgramActive)}.`
      )
    );
  }
  {
    const s2925 = String(us.usSenateS2925Status || "");
    const il2994 = String(us.illinoisSb2994Status || "");
    const ok2 = s2925 === "UNENACTED_PROPOSED_BILL" && il2994 === "UNENACTED_PROPOSED_BILL";
    allEvals.push(
      makeEval(
        ruleMap["NEURO-12"],
        ok2,
        ok2 ? "US Senate S. 2925 and Illinois SB 2994 accurately tagged UNENACTED_PROPOSED_BILL." : `Unenacted bill honesty mismatch (S.2925=${s2925 || "MISSING"}, IL SB 2994=${il2994 || "MISSING"}).`
      )
    );
  }
  {
    const ratio = Number(bio.skullAttenuationRatio);
    const hype = bio.claimsCovertMindReading === true;
    const ok2 = !hype && Number.isFinite(ratio) && ratio >= 15 && ratio <= 80;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-13"],
        ok2,
        ok2 ? `Honest surface-EEG skull attenuation ratio 1:${ratio} (within 1:15\u20131:80 biophysics envelope; zero mind-reading hype).` : `Biophysics honesty VETO: skullAttenuationRatio=1:${ratio}, claimsCovertMindReading=${String(hype)}.`
      )
    );
  }
  {
    const ok2 = bio.p300SideChannelBlockerActive === true && Number(bio.p300WindowSuppressionMs) >= 250;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-14"],
        ok2,
        ok2 ? `P300 oddball ERP side-channel blocker active (${bio.p300WindowSuppressionMs} ms suppression window).` : "P300 ERP oddball side-channel blocker disabled or insufficient suppression window (<250 ms)."
      )
    );
  }
  {
    const eps = Number(bio.ldpEpsilon);
    const ok2 = bio.restingStateAlphaBetaLdpEnabled === true && Number.isFinite(eps) && eps > 0 && eps <= 2;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-15"],
        ok2,
        ok2 ? `Resting-state alpha/beta \u03B5-LDP biometric shield active (\u03B5=${eps} <= 2.0).` : `Weak/disabled EEG re-identification LDP shield (enabled=${String(bio.restingStateAlphaBetaLdpEnabled)}, \u03B5=${eps}).`
      )
    );
  }
  const snr = computeEpsilonLdpSnr({
    signalStdUv: bio.signalStdUv,
    noiseStdUv: bio.noiseStdUv,
    sensitivityDeltaF: bio.sensitivityDeltaF,
    epsilon: bio.ldpEpsilon
  });
  {
    const ok2 = Number.isFinite(snr.snrLinear) && snr.snrLinear >= 2;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-16"],
        ok2,
        ok2 ? `\u03B5-LDP utility floor verified: SNR_LDP=${snr.snrLinear} (${snr.snrDb} dB) >= 2.0 linear.` : `\u03B5-LDP signal destroyed: SNR_LDP=${snr.snrLinear} (${snr.snrDb} dB) < 2.0 usable floor.`
      )
    );
  }
  {
    const edf = bio.edfPlusHeader && typeof bio.edfPlusHeader === "object" ? bio.edfPlusHeader : {};
    const ok2 = edf.patientIdScrubbed === true && edf.recordingIdScrubbed === true && edf.birthdateRemoved === true && edf.rawNamePresent !== true;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-17"],
        ok2,
        ok2 ? "EDF+/BDF+ clinical header PII (patientId, recordingId, birthdate, name) scrubbed cleanly." : "EDF+/BDF+ header PII leak detected prior to export."
      )
    );
  }
  {
    const bufSec = Number(bio.transientBufferMaxSec);
    const ok2 = Number.isFinite(bufSec) && bufSec > 0 && bufSec <= 300 && bio.revocationZeroizeVerified === true;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-18"],
        ok2,
        ok2 ? `Ephemeral epoch buffer (${bufSec} s <= 300 s) & cryptographic revocation zeroization verified.` : `Retention/zeroization violation (buffer=${bufSec} s, zeroize=${String(bio.revocationZeroizeVerified)}).`
      )
    );
  }
  {
    const ok2 = stream.lslCleartextDisabled === true && stream.sessionKem === "ML-KEM-1024" && stream.packetCipher === "AES-256-GCM" && stream.manifestAuth === "ML-DSA-87";
    allEvals.push(
      makeEval(
        ruleMap["NEURO-19"],
        ok2,
        ok2 ? "LSL PQC wrapper active: ML-KEM-1024 + AES-256-GCM + ML-DSA-87 (cleartext multicast blocked)." : `Insecure LSL stream posture (cleartextDisabled=${String(stream.lslCleartextDisabled)}, kem=${String(stream.sessionKem)}, cipher=${String(stream.packetCipher)}).`
      )
    );
  }
  {
    const latMs = Number(stream.cryptoOverheadMs);
    const rawPerSample = stream.rawMlDsaPerSample === true;
    const ok2 = !rawPerSample && Number.isFinite(latMs) && latMs >= 0 && latMs <= 15;
    allEvals.push(
      makeEval(
        ruleMap["NEURO-20"],
        ok2,
        ok2 ? `Closed-loop BCI PQC streaming overhead ${latMs} ms <= 15.0 ms budget.` : `BCI latency budget VETO (overhead=${latMs} ms, rawMlDsaPerSample=${String(rawPerSample)}).`
      )
    );
  }
  {
    const kemRes = verifyMlKem1024Capsule(att.mlKem1024);
    allEvals.push(makeEval(ruleMap["NEURO-21"], kemRes.valid, kemRes.reason));
  }
  {
    const dig = att.digests && typeof att.digests === "object" ? att.digests : {};
    const ok2 = timingSafeHexMatch(dig.sha512Hex, recomputed.sha512Hex) && timingSafeHexMatch(dig.sha3_512Hex, recomputed.sha3_512Hex) && timingSafeHexMatch(dig.dualCombinerHex, recomputed.dualCombinerHex);
    allEvals.push(
      makeEval(
        ruleMap["NEURO-22"],
        ok2,
        ok2 ? "Canonical SHA-512 || SHA3-512 dual-hash digest verified via timingSafeEqual." : "Canonical SHA-512 || SHA3-512 digest mismatch (bundle tampered or unsigned)."
      )
    );
  }
  {
    const mlRes = verifyMlDsa87Seal(recomputed.dualCombinerHex, att.mlDsa87, "NEURO-EDF-LSL-AUDIT");
    allEvals.push(makeEval(ruleMap["NEURO-23"], mlRes.valid, mlRes.reason));
  }
  {
    const slhRes = verifySlhDsa256sSeal(recomputed.dualCombinerHex, att.slhDsa256s, "NEURO-CONSENT-ARCHIVAL");
    allEvals.push(makeEval(ruleMap["NEURO-24"], slhRes.valid, slhRes.reason));
  }
  const scoped = profile === "all" ? allEvals : allEvals.filter((e) => e.profile === profile);
  const passedCount = scoped.filter((e) => e.status === "PASS").length;
  const warningCount = scoped.filter((e) => e.status === "WARN").length;
  const failedCount = scoped.filter((e) => e.status === "FAIL").length;
  const ok = failedCount === 0 && (!strict || warningCount === 0);
  const verdict = ok ? warningCount > 0 ? "ADVISORY_WARNINGS" : "NEURO_PRIVACY_CERTIFIED" : "NEURO_PRIVACY_VETOED";
  return {
    ok,
    verdict,
    profile,
    strict,
    cmvpFips140_3Validated: false,
    nonSaMdComplianceOnly: true,
    cmvpHonestyNotice: "Pure-JavaScript @noble/post-quantum verifier; NOT a NIST CMVP FIPS 140-3 validated module or regulated medical device (21 U.S.C. \xA7 360j(o) / EU MDR Art. 2(1)).",
    ldpSnrMetrics: snr,
    totalRules: scoped.length,
    passedCount,
    warningCount,
    failedCount,
    scorePct: scoped.length > 0 ? Math.round(passedCount / scoped.length * 1e4) / 100 : 0,
    recomputedDigests: recomputed,
    evaluations: scoped
  };
}

// packages/syzygy-neuro-privacy-verify/src/goldenSlhSeal.mjs
var PRECOMPUTED_GOLDEN_SLH_SEAL = Object.freeze({
  "4020c41d5c2ba7a19609550fab5eb9b886fe723ba0599b2a042a96ea7ce127d123b1793e2b08585e66bfe51a717be1ffb65a6a8d83b35e0f6aedacead937919e": {
    "algorithm": "SLH-DSA-SHAKE-256s",
    "keyId": "syzygy-neuro-slhdsa256s-2026",
    "publicKeyBase64": "J3ANLa0g85049WB134NEHZFhrqydRKMhIBf4jf1OM/MKf59CWJGmoNRmmJf2VmUJRkHqzb1wd2asDhCNnbUU+Q==",
    "signatureBase64": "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",
    "signedDigestHex": "4020c41d5c2ba7a19609550fab5eb9b886fe723ba0599b2a042a96ea7ce127d123b1793e2b08585e66bfe51a717be1ffb65a6a8d83b35e0f6aedacead937919e"
  }
});

// packages/syzygy-neuro-privacy-verify/src/sarif.mjs
function formatNeuroSarif(report, targetName = "neuro-bundle.json") {
  const evals = Array.isArray(report?.evaluations) ? report.evaluations : [];
  const rules = evals.map((e) => ({
    id: e.id,
    shortDescription: { text: `${e.standard}: ${e.title}` },
    defaultConfiguration: { level: e.severity === "MEDIUM" ? "warning" : "error" },
    properties: {
      tags: ["neuro-privacy", "neurorights", "bci", "eu-ai-act", "pqc", e.profile],
      "security-severity": e.severity === "MEDIUM" ? "5.3" : "9.1"
    }
  }));
  const results = evals.filter((e) => e.status !== "PASS").map((e) => ({
    ruleId: e.id,
    level: e.status === "WARN" ? "warning" : "error",
    message: { text: `[${e.standard}] ${e.detail}` },
    locations: [{ physicalLocation: { artifactLocation: { uri: String(targetName).replace(/\\/g, "/") } } }]
  }));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "@syzygy-pqc/neuro-privacy-verify",
            version: "1.0.0",
            informationUri: "https://syzygy-pqc.eu/?neuro=demo",
            rules
          }
        },
        results
      }
    ]
  };
}

// packages/syzygy-neuro-privacy-verify/src/cbom.mjs
import crypto3 from "node:crypto";
function formatNeuroCycloneDxCbom(report, targetName = "neuro-bundle.json") {
  const components = [
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto/algorithm/ml-kem-1024",
      name: "ML-KEM-1024",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "2.16.840.1.101.3.4.4.3",
        algorithmProperties: {
          primitive: "kem",
          parameterSetIdentifier: "1024",
          cryptoFunctions: ["keygen", "encapsulate", "decapsulate"],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5
        }
      }
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto/algorithm/ml-dsa-87",
      name: "ML-DSA-87",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "2.16.840.1.101.3.4.3.19",
        algorithmProperties: {
          primitive: "signature",
          parameterSetIdentifier: "87",
          cryptoFunctions: ["keygen", "sign", "verify"],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5
        }
      }
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto/algorithm/slh-dsa-shake-256s",
      name: "SLH-DSA-SHAKE-256s",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "2.16.840.1.101.3.4.3.30",
        algorithmProperties: {
          primitive: "signature",
          parameterSetIdentifier: "SHAKE-256s",
          cryptoFunctions: ["keygen", "sign", "verify"],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5
        }
      }
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto/algorithm/aes-256-gcm",
      name: "AES-256-GCM",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "2.16.840.1.101.3.4.1.46",
        algorithmProperties: {
          primitive: "ae",
          parameterSetIdentifier: "256",
          cryptoFunctions: ["encrypt", "decrypt", "tag"],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5
        }
      }
    }
  ];
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${crypto3.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: (/* @__PURE__ */ new Date()).toISOString(),
      tools: {
        components: [
          {
            type: "application",
            name: "@syzygy-pqc/neuro-privacy-verify",
            version: "1.0.0",
            author: "Syzygy Holdings B.V.",
            description: "24-rule Neurorights, EU AI Act Art. 5, EEG LDP/P300, EDF+ & LSL PQC verifier."
          }
        ]
      },
      component: { type: "file", "bom-ref": "neuro-bundle/root", name: String(targetName) },
      properties: [
        { name: "syzygy:neuro:verdict", value: String(report?.verdict ?? "UNKNOWN") },
        { name: "syzygy:neuro:passed", value: `${report?.passedCount ?? 0}/${report?.totalRules ?? 24}` },
        { name: "syzygy:neuro:cmvp-validated", value: "false" },
        { name: "syzygy:neuro:non-samd", value: "true" },
        { name: "syzygy:neuro:dual-combiner-hex", value: String(report?.recomputedDigests?.dualCombinerHex ?? "") }
      ]
    },
    components,
    dependencies: [{ ref: "neuro-bundle/root", dependsOn: components.map((c) => c["bom-ref"]) }]
  };
}

// packages/syzygy-neuro-privacy-verify/src/index.mjs
var PACKAGE_NAME = "@syzygy-pqc/neuro-privacy-verify";
var PACKAGE_VERSION = "1.0.0";
function createUnsignedGoldenNeuroBundle() {
  return {
    schemaVersion: "syzygy.neuro.privacy.v1",
    operatorId: "SYZYGY-BCI-LAB-EU-01",
    euAiAndGlobal: {
      subliminalManipulationBlocked: true,
      vulnerabilityExploitationBlocked: true,
      deploymentContext: "assistive-motor-bci",
      emotionInferenceEnabled: false,
      strictMedicalOrSafetyException: false,
      chileLey21383: {
        explicitInformedConsent: true,
        rawCommercializationBlocked: true,
        revocationDeletionSupported: true
      },
      unescoRec2025Status: "NON_BINDING_SOFT_LAW",
      ieeeReportingStandard: "IEEE 2794-2026",
      ieee2794MetadataComplete: true
    },
    usStates: {
      coloradoHb241058: { sensitiveOptInConsent: true, dpaCompleted: true },
      californiaSb1223: { classifiedAsSpi: true, limitUseDisclosureEnabled: true, optInSaleShareRequired: true },
      montanaSb163: { perPurposeConsent: true, separateThirdPartyConsent: true, judicialWarrantRequired: true },
      connecticutSb1295: { statutoryScope: "CNS_ONLY", optInConsent: true },
      vermontAct101S71: { effectiveDateIso: "2028-01-01", readinessProgramActive: true },
      usSenateS2925Status: "UNENACTED_PROPOSED_BILL",
      illinoisSb2994Status: "UNENACTED_PROPOSED_BILL"
    },
    biophysics: {
      skullAttenuationRatio: 40,
      claimsCovertMindReading: false,
      p300SideChannelBlockerActive: true,
      p300WindowSuppressionMs: 350,
      restingStateAlphaBetaLdpEnabled: true,
      ldpEpsilon: 1.2,
      signalStdUv: 18,
      noiseStdUv: 4,
      sensitivityDeltaF: 6,
      edfPlusHeader: {
        patientIdScrubbed: true,
        recordingIdScrubbed: true,
        birthdateRemoved: true,
        rawNamePresent: false
      },
      transientBufferMaxSec: 120,
      revocationZeroizeVerified: true
    },
    pqcStream: {
      lslCleartextDisabled: true,
      sessionKem: "ML-KEM-1024",
      packetCipher: "AES-256-GCM",
      manifestAuth: "ML-DSA-87",
      cryptoOverheadMs: 3.2,
      rawMlDsaPerSample: false
    }
  };
}
function createGoldenNeuroBundle(options = {}) {
  const unsigned = createUnsignedGoldenNeuroBundle();
  const digest = computeDualDigest(unsigned);
  const precomputedSlhDsa = options.forceFreshSlhDsa ? null : PRECOMPUTED_GOLDEN_SLH_SEAL[digest.dualCombinerHex] || null;
  return signNeuroBundle(unsigned, { ...options, precomputedSlhDsa });
}

// packages/syzygy-neuro-privacy-verify/src/actionEntry.mjs
function runAction() {
  const bundlePath = (process.env.INPUT_BUNDLE || "").trim();
  const profile = (process.env.INPUT_PROFILE || "all").trim() || "all";
  const strict = (process.env.INPUT_STRICT || "false").trim().toLowerCase() === "true";
  const sarifOut = (process.env["INPUT_SARIF-OUT"] || process.env.INPUT_SARIF_OUT || "").trim();
  const cbomOut = (process.env["INPUT_CBOM-OUT"] || process.env.INPUT_CBOM_OUT || "").trim();
  const licenseInput = (process.env.INPUT_LICENSE || process.env.SYZYGY_LICENSE || "").trim();
  if (licenseInput) {
    const lic = resolveSyzygyLicense([], { ...process.env, SYZYGY_LICENSE: licenseInput });
    if (lic.present && lic.certificate) {
      const verdict = verifySyzygyLicenseOffline(lic.certificate, { crlObj: lic.crl, env: process.env });
      const badge = formatCiAttestationBadge(verdict);
      if (badge) process.stdout.write(`${badge}
`);
    }
  }
  let bundle;
  let targetName = "golden-selftest.json";
  if (bundlePath) {
    targetName = bundlePath;
    bundle = JSON.parse(fs2.readFileSync(path.resolve(bundlePath), "utf8"));
  } else {
    bundle = createGoldenNeuroBundle();
  }
  const report = verifyNeuroBundle(bundle, { profile, strict });
  if (sarifOut) {
    const p = path.resolve(sarifOut);
    fs2.mkdirSync(path.dirname(p), { recursive: true });
    fs2.writeFileSync(p, `${JSON.stringify(formatNeuroSarif(report, targetName), null, 2)}
`, "utf8");
  }
  if (cbomOut) {
    const p = path.resolve(cbomOut);
    fs2.mkdirSync(path.dirname(p), { recursive: true });
    fs2.writeFileSync(p, `${JSON.stringify(formatNeuroCycloneDxCbom(report, targetName), null, 2)}
`, "utf8");
  }
  if (process.env.GITHUB_OUTPUT) {
    const out = [
      `verdict=${report.verdict}`,
      `passed_count=${report.passedCount}`,
      `failed_count=${report.failedCount}`,
      `warning_count=${report.warningCount}`,
      `score_pct=${report.scorePct}`
    ].join("\n") + "\n";
    fs2.appendFileSync(process.env.GITHUB_OUTPUT, out, "utf8");
  }
  if (process.env.GITHUB_STEP_SUMMARY) {
    const md = [
      `### SYZYGY Neuro-Privacy Verification \u2014 \`${PACKAGE_NAME}@${PACKAGE_VERSION}\``,
      "",
      "| Target | Verdict | Passed | Warnings | Failed | Runtime Deps |",
      "| :--- | :---: | :---: | :---: | :---: | :---: |",
      `| \`${targetName}\` | **${report.verdict}** | ${report.passedCount}/${report.totalRules} | ${report.warningCount} | ${report.failedCount} | 1 (\`@noble/post-quantum\`) |`,
      "",
      "> Pure-JS Non-SaMD compliance verifier (not NIST CMVP FIPS 140-3 validated). Portal: https://syzygy-pqc.eu/?neuro=demo",
      ""
    ].join("\n");
    fs2.appendFileSync(process.env.GITHUB_STEP_SUMMARY, md, "utf8");
  }
  process.stdout.write(
    `${JSON.stringify({ ok: report.ok, verdict: report.verdict, passed: `${report.passedCount}/${report.totalRules}`, target: targetName })}
`
  );
  process.exitCode = report.ok ? 0 : 2;
}
runAction();
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * SYZYGY Offline Fail-Closed Pinned FIPS-204 ML-DSA-87 `.syzygy-lic.json` & `syzygy-crl-v1` Verifier.
 * Zero external dependencies (`node:crypto` + `node:fs` only).
 *
 * Security Invariants (Wave 89 Track 89-A S1 Hardening):
 *   - Pins SYZYGY's production ML-DSA-87 SPKI public key (`syz-lic-mldsa87-21348af9b210c175`) by default.
 *   - Fails CLOSED (`valid: false`, `tier: 'FREE'`) on missing signature, `canonicalPayload` tampering,
 *     embedded public-key mismatch (unless explicit `opts.allowCustomPin === true`), expired/forged CRL,
 *     invalid `ML-DSA-87` signature, or Node `< 24.7` native `'ml-dsa-87'` unavailability without an
 *     `opts.verifyMlDsa87(transcriptBytes, sigBytes, rawPubKeyBytes)` callback (wired by `@noble/post-quantum`).
 *   - Uses `crypto.timingSafeEqual` for all digest and public-key comparisons.
 *   - Enforces exact/dot-subdomain CI org boundary matching (defeating `my-acme-evil` spoofing).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Canonical 24-Rule Registry (NEURO-01..24) for `@syzygy-pqc/neuro-privacy-verify@1.0.0`.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Real FIPS 203 (ML-KEM-1024), FIPS 204 (ML-DSA-87), and FIPS 205 (SLH-DSA-SHAKE-256s)
 * cryptographic primitives via @noble/post-quantum for @syzygy-pqc/neuro-privacy-verify v1.0.0.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Deterministic 24-Rule Neuro-Privacy & BCI PQC Verification Engine (`NEURO-01..24`) for
 * `@syzygy-pqc/neuro-privacy-verify@1.0.0`.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pre-computed REAL FIPS 205 SLH-DSA-SHAKE-256s (29,792 B) archival consent seal generated via
 * @noble/post-quantum@0.8.0 for the golden self-test bundle (verified cryptographically live on every run).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OASIS SARIF 2.1.0 Exporter for `@syzygy-pqc/neuro-privacy-verify@1.0.0`.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OWASP CycloneDX 1.6 CBOM Exporter for `@syzygy-pqc/neuro-privacy-verify@1.0.0`.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Main ESM entry point for `@syzygy-pqc/neuro-privacy-verify@1.0.0` (Package #41).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pre-bundled offline Node 24 GitHub Action entry point for `@syzygy-pqc/neuro-privacy-verify@1.0.0`.
 */
/*! Bundled license information:

@noble/post-quantum/utils.js:
@noble/post-quantum/ml-kem.js:
@noble/post-quantum/ml-dsa.js:
@noble/post-quantum/slh-dsa.js:
  (*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) *)
*/

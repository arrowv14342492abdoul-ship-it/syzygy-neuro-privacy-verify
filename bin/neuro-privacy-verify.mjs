#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson =
    __syzArgv.includes('--json') ||
    __syzArgv.includes('--sarif') ||
    __syzArgv.includes('--cbom') ||
    __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif') || a.startsWith('--format=cbom'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({
        pkgSlug: 'neuro-privacy-verify',
        starterSkuId: 'syz-neuro-privacy-starter-mo',
        cliffSlug: 'eu-ai-act-art5-neurorights-2026',
        quiet: __syzQuiet,
        jsonMode: __syzJson,
        exitCode: typeof code === 'number' ? code : 0,
      });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Executable CLI for @syzygy-pqc/neuro-privacy-verify v1.0.0 (Package #41).
 * 1 audited runtime dependency: @noble/post-quantum (real FIPS 203/204/205).
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_AUTHOR,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  createGoldenNeuroBundle,
  formatNeuroCycloneDxCbom,
  formatNeuroSarif,
  formatNeuroTextReport,
  listRulesByProfile,
  verifyNeuroBundle,
} from '../src/index.mjs';

const HELP_TEXT = `${PACKAGE_NAME} v${PACKAGE_VERSION}
Open-Core EU AI Act Art. 5, 5-State US Neurorights, IEEE 2794-2026 & LSL PQC Verifier (24 Rules)
${PACKAGE_AUTHOR} | Apache-2.0 License | 1 audited dep (@noble/post-quantum)

USAGE:
  neuro-privacy-verify <command> [options]

COMMANDS:
  verify <bundle.json> [--profile all|eu-ai|us-states|biophysics|pqc-stream] [--strict]
                       [--json|--sarif|--cbom] [--out <file>] [--sarif-out <file>] [--cbom-out <file>]
                       [--license <file>] [--crl <file>] [--quiet]
  --self-test | selftest [--json] [--quiet]
  sample [--out <file.json>]
  rules [--profile <name>] [--json]
  version | --help

EXIT CODES:
  0  NEURO_PRIVACY_CERTIFIED (or ADVISORY_WARNINGS without --strict)
  2  NEURO_PRIVACY_VETOED (Art. 5 emotion ban / 5-state gap / EDF+ PII leak / cleartext LSL / forged PQC)
  1  CLI usage or file I/O error
`;

const BOOL_FLAGS = new Set(['self-test', 'strict', 'json', 'sarif', 'cbom', 'quiet', 'help', 'version']);
const VAL_FLAGS = new Set(['profile', 'out', 'sarif-out', 'cbom-out', 'license', 'crl', 'format']);

function parseArgs(argv) {
  const flags = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok === '-h') {
      flags.help = true;
    } else if (tok === '-v') {
      flags.version = true;
    } else if (tok.startsWith('--')) {
      const eqIdx = tok.indexOf('=');
      if (eqIdx > 2) {
        flags[tok.slice(2, eqIdx)] = tok.slice(eqIdx + 1);
      } else {
        const name = tok.slice(2);
        if (BOOL_FLAGS.has(name)) {
          flags[name] = true;
        } else if (VAL_FLAGS.has(name) && i + 1 < argv.length) {
          flags[name] = argv[i + 1];
          i += 1;
        } else {
          flags[name] = true;
        }
      }
    } else {
      positionals.push(tok);
    }
  }
  return { flags, positionals };
}

function writeFileSafe(filePath, content) {
  const abs = path.resolve(filePath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
}

function main() {
  const { flags, positionals } = parseArgs(process.argv.slice(2));
  const cmd = flags['self-test'] ? 'selftest' : positionals[0] || (flags.version ? 'version' : 'help');

  if (flags.help || cmd === 'help') {
    process.stdout.write(HELP_TEXT);
    process.exit(0);
  }
  if (flags.version || cmd === 'version') {
    process.stdout.write(`${PACKAGE_NAME}@${PACKAGE_VERSION}\n`);
    process.exit(0);
  }

  if (cmd === 'rules') {
    const rules = listRulesByProfile(flags.profile || 'all');
    if (flags.json) {
      process.stdout.write(`${JSON.stringify(rules, null, 2)}\n`);
    } else {
      for (const r of rules) {
        process.stdout.write(`${r.id} [${r.profile}/${r.severity}] ${r.standard} — ${r.title}\n`);
      }
    }
    process.exit(0);
  }

  if (cmd === 'sample') {
    const sample = `${JSON.stringify(createGoldenNeuroBundle(), null, 2)}\n`;
    if (flags.out) {
      writeFileSafe(flags.out, sample);
    } else {
      process.stdout.write(sample);
    }
    process.exit(0);
  }

  if (cmd === 'selftest' || cmd === 'self-test') {
    const golden = createGoldenNeuroBundle();
    const report = verifyNeuroBundle(golden, { profile: 'all', strict: true });
    if (flags.sarif) {
      process.stdout.write(`${JSON.stringify(formatNeuroSarif(report, 'golden-selftest.json'), null, 2)}\n`);
    } else if (flags.cbom) {
      process.stdout.write(`${JSON.stringify(formatNeuroCycloneDxCbom(report, 'golden-selftest.json'), null, 2)}\n`);
    } else if (flags.json) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      process.stdout.write(formatNeuroTextReport(report, 'golden-selftest.json'));
    }
    process.exit(report.ok ? 0 : 2);
  }

  if (cmd === 'verify') {
    const targetFile = positionals[1];
    if (!targetFile) {
      process.stderr.write('Usage: neuro-privacy-verify verify <bundle.json> [options]\n');
      process.exit(1);
    }
    const raw = JSON.parse(fs.readFileSync(path.resolve(targetFile), 'utf8'));
    const report = verifyNeuroBundle(raw, {
      profile: flags.profile || 'all',
      strict: Boolean(flags.strict),
    });

    if (flags['sarif-out']) {
      writeFileSafe(flags['sarif-out'], `${JSON.stringify(formatNeuroSarif(report, targetFile), null, 2)}\n`);
    }
    if (flags['cbom-out']) {
      writeFileSafe(flags['cbom-out'], `${JSON.stringify(formatNeuroCycloneDxCbom(report, targetFile), null, 2)}\n`);
    }

    const fmt = String(flags.format || (flags.sarif ? 'sarif' : flags.cbom ? 'cbom' : flags.json ? 'json' : 'text')).toLowerCase();
    let rendered;
    if (fmt === 'sarif') {
      rendered = `${JSON.stringify(formatNeuroSarif(report, targetFile), null, 2)}\n`;
    } else if (fmt === 'cbom') {
      rendered = `${JSON.stringify(formatNeuroCycloneDxCbom(report, targetFile), null, 2)}\n`;
    } else if (fmt === 'json') {
      rendered = `${JSON.stringify(report, null, 2)}\n`;
    } else {
      rendered = formatNeuroTextReport(report, targetFile);
    }

    if (flags.out) {
      writeFileSafe(flags.out, rendered);
    } else {
      process.stdout.write(rendered);
    }
    process.exit(report.ok ? 0 : 2);
  }

  process.stderr.write(`Unknown command: ${cmd}\n${HELP_TEXT}`);
  process.exit(1);
}

try {
  main();
} catch (err) {
  process.stderr.write(`[neuro-privacy-verify ERROR] ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
}

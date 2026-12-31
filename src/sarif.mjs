/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OASIS SARIF 2.1.0 Exporter for `@syzygy-pqc/neuro-privacy-verify@1.0.0`.
 */

export function formatNeuroSarif(report, targetName = 'neuro-bundle.json') {
  const evals = Array.isArray(report?.evaluations) ? report.evaluations : [];
  const rules = evals.map((e) => ({
    id: e.id,
    shortDescription: { text: `${e.standard}: ${e.title}` },
    defaultConfiguration: { level: e.severity === 'MEDIUM' ? 'warning' : 'error' },
    properties: {
      tags: ['neuro-privacy', 'neurorights', 'bci', 'eu-ai-act', 'pqc', e.profile],
      'security-severity': e.severity === 'MEDIUM' ? '5.3' : '9.1',
    },
  }));

  const results = evals
    .filter((e) => e.status !== 'PASS')
    .map((e) => ({
      ruleId: e.id,
      level: e.status === 'WARN' ? 'warning' : 'error',
      message: { text: `[${e.standard}] ${e.detail}` },
      locations: [{ physicalLocation: { artifactLocation: { uri: String(targetName).replace(/\\/g, '/') } } }],
    }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@syzygy-pqc/neuro-privacy-verify',
            version: '1.0.0',
            informationUri: 'https://syzygy-pqc.eu/?neuro=demo',
            rules,
          },
        },
        results,
      },
    ],
  };
}

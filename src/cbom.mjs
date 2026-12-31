/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OWASP CycloneDX 1.6 CBOM Exporter for `@syzygy-pqc/neuro-privacy-verify@1.0.0`.
 */

import crypto from 'node:crypto';

export function formatNeuroCycloneDxCbom(report, targetName = 'neuro-bundle.json') {
  const components = [
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto/algorithm/ml-kem-1024',
      name: 'ML-KEM-1024',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.4.3',
        algorithmProperties: {
          primitive: 'kem',
          parameterSetIdentifier: '1024',
          cryptoFunctions: ['keygen', 'encapsulate', 'decapsulate'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto/algorithm/ml-dsa-87',
      name: 'ML-DSA-87',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.3.19',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: '87',
          cryptoFunctions: ['keygen', 'sign', 'verify'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto/algorithm/slh-dsa-shake-256s',
      name: 'SLH-DSA-SHAKE-256s',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.3.30',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: 'SHAKE-256s',
          cryptoFunctions: ['keygen', 'sign', 'verify'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto/algorithm/aes-256-gcm',
      name: 'AES-256-GCM',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.1.46',
        algorithmProperties: {
          primitive: 'ae',
          parameterSetIdentifier: '256',
          cryptoFunctions: ['encrypt', 'decrypt', 'tag'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
    },
  ];

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: '@syzygy-pqc/neuro-privacy-verify',
            version: '1.0.0',
            author: 'Syzygy Holdings B.V.',
            description: '24-rule Neurorights, EU AI Act Art. 5, EEG LDP/P300, EDF+ & LSL PQC verifier.',
          },
        ],
      },
      component: { type: 'file', 'bom-ref': 'neuro-bundle/root', name: String(targetName) },
      properties: [
        { name: 'syzygy:neuro:verdict', value: String(report?.verdict ?? 'UNKNOWN') },
        { name: 'syzygy:neuro:passed', value: `${report?.passedCount ?? 0}/${report?.totalRules ?? 24}` },
        { name: 'syzygy:neuro:cmvp-validated', value: 'false' },
        { name: 'syzygy:neuro:non-samd', value: 'true' },
        { name: 'syzygy:neuro:dual-combiner-hex', value: String(report?.recomputedDigests?.dualCombinerHex ?? '') },
      ],
    },
    components,
    dependencies: [{ ref: 'neuro-bundle/root', dependsOn: components.map((c) => c['bom-ref']) }],
  };
}

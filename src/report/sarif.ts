import { RULES, remediation, type Rule } from '../rules.ts';
import { Severity, type ScanResult } from '../types.ts';

const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
const INFORMATION_URI = 'https://github.com/disconnectuss/signleak';

const SARIF_LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  [Severity.Critical]: 'error',
  [Severity.High]: 'error',
  [Severity.Medium]: 'warning',
  [Severity.Low]: 'note',
  [Severity.Info]: 'note',
};

// GitHub code scanning maps this score to its Critical / High / Medium / Low labels.
const SECURITY_SEVERITY: Record<Severity, string> = {
  [Severity.Critical]: '9.5',
  [Severity.High]: '8.0',
  [Severity.Medium]: '5.5',
  [Severity.Low]: '3.0',
  [Severity.Info]: '0.0',
};

function describeRule(rule: Rule) {
  const steps = rule.fix.map((step, index) => `${index + 1}. ${step}`).join('\n');
  const links = rule.docs.map((url) => `- ${url}`).join('\n');
  const help = `${rule.summary}\n\n${steps}\n\n${links}`;
  return {
    id: rule.id,
    name: rule.title,
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.summary },
    help: { text: help, markdown: help },
    defaultConfiguration: { level: SARIF_LEVEL[rule.severity] },
    properties: { 'security-severity': SECURITY_SEVERITY[rule.severity], tags: ['security'] },
  };
}

export function formatSarif(result: ScanResult, version: string): string {
  const usedRuleIds = [...new Set(result.findings.map((finding) => finding.ruleId))];
  const sarif = {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'signleak',
            version,
            informationUri: INFORMATION_URI,
            rules: usedRuleIds.map((id) => describeRule(RULES[id])),
          },
        },
        results: result.findings.map((finding) => {
          const rule = RULES[finding.ruleId];
          const { note, steps } = remediation(finding);
          const message = [
            `${rule.title}${finding.detail ? `: ${finding.detail}` : ''}.`,
            finding.commit && `Added in ${finding.commit}.`,
            note,
            ...steps,
          ];
          return {
            ruleId: finding.ruleId,
            ruleIndex: usedRuleIds.indexOf(finding.ruleId),
            level: SARIF_LEVEL[finding.severity],
            message: { text: message.filter(Boolean).join(' ') },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: finding.path.split('/').map(encodeURIComponent).join('/') },
                  ...(finding.line && { region: { startLine: finding.line } }),
                },
              },
            ],
            properties: { status: finding.status, 'security-severity': SECURITY_SEVERITY[finding.severity] },
          };
        }),
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}

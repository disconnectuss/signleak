import { styleText } from 'node:util';
import { RULES, remediation } from '../rules.ts';
import { FileStatus, SEVERITY_ORDER, Severity, type Finding, type ScanResult } from '../types.ts';

type Style = Parameters<typeof styleText>[0];

const SEVERITY_STYLE: Record<Severity, Style> = {
  [Severity.Critical]: ['bold', 'red'],
  [Severity.High]: 'red',
  [Severity.Medium]: 'yellow',
  [Severity.Low]: 'cyan',
  [Severity.Info]: 'gray',
};

const SEVERITY_WIDTH = Math.max(...SEVERITY_ORDER.map((severity) => severity.length));

function statusLabel(finding: Finding): string {
  switch (finding.status) {
    case FileStatus.Tracked:
      return 'committed';
    case FileStatus.Untracked:
      return 'not committed, not ignored';
    case FileStatus.Modified:
      return 'uncommitted edit';
    case FileStatus.History:
      return finding.commit ? `deleted, still in git history since ${finding.commit}` : 'deleted, still in git history';
    case FileStatus.Filesystem:
      return '';
  }
}

function formatFinding(finding: Finding, color: boolean): string {
  const paint = (style: Style, text: string) => (color ? styleText(style, text, { validateStream: false }) : text);
  const rule = RULES[finding.ruleId];
  const location = finding.line ? `${finding.path}:${finding.line}` : finding.path;
  const status = statusLabel(finding);
  const { note, steps } = remediation(finding);
  const lines = [
    `${paint(SEVERITY_STYLE[finding.severity], finding.severity.toUpperCase().padEnd(SEVERITY_WIDTH))}  ${paint('bold', location)}${status ? paint('dim', `  (${status})`) : ''}`,
    `  ${rule.title}${finding.detail ? ` — ${finding.detail}` : ''}  ${paint('dim', `[${rule.id}]`)}`,
    `  ${rule.summary}`,
    ...(note ? [`  ${paint('bold', note)}`] : []),
    ...steps.map((step, index) => `  ${index + 1}. ${step}`),
    ...rule.docs.map((url) => `  ${paint('dim', url)}`),
  ];
  return lines.join('\n');
}

function formatSummary(result: ScanResult): string {
  const plural = (count: number, noun: string) => `${count} ${noun}${count === 1 ? '' : 's'}`;
  const files = plural(result.filesScanned, 'file');
  const scanned = result.historyObjectsScanned
    ? `${files} and ${plural(result.historyObjectsScanned, 'history object')}`
    : files;
  if (result.findings.length === 0) return `No signing material found (scanned ${scanned}).`;
  const counts = SEVERITY_ORDER.map(
    (severity) => [severity, result.findings.filter((f) => f.severity === severity).length] as const,
  )
    .filter(([, count]) => count > 0)
    .map(([severity, count]) => `${count} ${severity}`)
    .join(', ');
  return `${plural(result.findings.length, 'finding')} (${counts}) in ${scanned}.`;
}

export function formatText(result: ScanResult, { color }: { color: boolean }): string {
  const notes = result.isGitRepo ? [] : ['Not a git repository: scanned the folder only, without history.'];
  return (
    [...notes, ...result.findings.map((finding) => formatFinding(finding, color)), formatSummary(result)].join('\n\n') +
    '\n'
  );
}

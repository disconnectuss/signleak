#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { formatSarif } from './report/sarif.ts';
import { formatText } from './report/text.ts';
import { scan } from './scan.ts';
import { SEVERITY_ORDER, isAtLeast, type Severity } from './types.ts';

class UsageError extends Error {}

const ExitCode = { Clean: 0, Findings: 1, Error: 2 } as const;

const OutputFormat = { Text: 'text', Json: 'json', Sarif: 'sarif' } as const;
type OutputFormat = (typeof OutputFormat)[keyof typeof OutputFormat];

const FAIL_ON_NONE = 'none';
const DEFAULT_FAIL_ON: Severity = 'high';

const USAGE = `Usage: signleak scan [path] [options]

Finds app-signing keys, keystores, certificates and provisioning profiles in a
repository and its git history, and says how to rotate each one.

Options:
  -f, --format <text|json|sarif>   Output format (default: text)
  -o, --output <file>              Write the report to a file instead of stdout
      --fail-on <severity|none>    Exit 1 when a finding is at least this severe:
                                   ${SEVERITY_ORDER.join(', ')} (default: ${DEFAULT_FAIL_ON})
      --no-history                 Skip files that only exist in git history
  -h, --help                       Show this help
  -v, --version                    Show the version

Exit codes: 0 nothing at --fail-on level, 1 findings at that level, 2 usage or runtime error.
Ignore paths with glob patterns in a .signleakignore file at the repository root.`;

function readVersion(): string {
  const packageJson = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as {
    version: string;
  };
  return packageJson.version;
}

function oneOf<T extends string>(value: string, allowed: readonly T[], flag: string): T {
  if (!(allowed as readonly string[]).includes(value)) {
    throw new UsageError(`${flag} must be one of: ${allowed.join(', ')} (got "${value}")`);
  }
  return value as T;
}

export function main(argv: string[]): number {
  try {
    const { values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        format: { type: 'string', short: 'f', default: OutputFormat.Text },
        output: { type: 'string', short: 'o' },
        'fail-on': { type: 'string', default: DEFAULT_FAIL_ON },
        'no-history': { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false },
      },
    });

    if (values.version) {
      console.log(readVersion());
      return ExitCode.Clean;
    }
    const [command, target = '.', ...extra] = positionals;
    if (values.help || command === undefined) {
      console.log(USAGE);
      return values.help ? ExitCode.Clean : ExitCode.Error;
    }
    if (command !== 'scan') throw new UsageError(`unknown command "${command}"`);
    if (extra.length > 0) throw new UsageError(`unexpected argument "${extra[0]}"`);

    const format = oneOf(values.format, Object.values(OutputFormat), '--format');
    const failOn = oneOf(values['fail-on'], [...SEVERITY_ORDER, FAIL_ON_NONE], '--fail-on');

    const result = scan(target, { history: !values['no-history'] });
    if (result.isShallowClone) {
      console.error(
        'signleak: warning: shallow clone, so older commits were not checked. In GitHub Actions, set fetch-depth: 0 on actions/checkout.',
      );
    }

    const report: Record<OutputFormat, () => string> = {
      [OutputFormat.Text]: () =>
        formatText(result, { color: !values.output && process.stdout.isTTY && !process.env.NO_COLOR }),
      [OutputFormat.Json]: () => `${JSON.stringify(result, null, 2)}\n`,
      [OutputFormat.Sarif]: () => formatSarif(result, readVersion()),
    };
    if (values.output) writeFileSync(values.output, report[format]());
    else process.stdout.write(report[format]());

    const failed = failOn !== FAIL_ON_NONE && result.findings.some((finding) => isAtLeast(finding.severity, failOn));
    return failed ? ExitCode.Findings : ExitCode.Clean;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`signleak: ${message}`);
    if (error instanceof UsageError || (error as { code?: string }).code?.startsWith('ERR_PARSE_ARGS')) {
      console.error('Run "signleak --help" for usage.');
    }
    return ExitCode.Error;
  }
}

process.exitCode = main(process.argv.slice(2));

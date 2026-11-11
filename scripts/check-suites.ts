import { appendFileSync, existsSync, readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

// The suite gate. It reads the vitest JSON report and fails when a test file did not run,
// when anything is skipped, marked todo or failed. It also writes the coverage table to the
// CI step summary when GITHUB_STEP_SUMMARY is set.

/** The fields of the vitest JSON report that the gate reads. One testResults entry per file. */
export interface SuiteReport {
  testResults: { name: string }[];
  numFailedTestSuites: number;
  numPendingTestSuites: number;
  numPendingTests: number;
  numTodoTests: number;
}

export interface SuiteCheck {
  ok: boolean;
  problems: string[];
}

type CoverageMetric = 'lines' | 'statements' | 'functions' | 'branches';

/** The total block of the json-summary coverage report. */
export interface CoverageSummary {
  total: Record<CoverageMetric, { pct: number }>;
}

const METRICS: [string, CoverageMetric][] = [
  ['Lines', 'lines'],
  ['Statements', 'statements'],
  ['Functions', 'functions'],
  ['Branches', 'branches'],
];

function plural(count: number, word: string): string {
  return count === 1 ? `${String(count)} ${word}` : `${String(count)} ${word}s`;
}

/** Lists every reason the run is not clean; an empty list means the gate passes. */
export function checkSuites(report: SuiteReport, expectedFiles: number): SuiteCheck {
  const problems: string[] = [];
  if (report.numFailedTestSuites > 0) {
    problems.push(`${plural(report.numFailedTestSuites, 'test suite')} failed`);
  }
  if (report.numPendingTestSuites > 0) {
    problems.push(`${plural(report.numPendingTestSuites, 'test suite')} skipped`);
  }
  if (report.numPendingTests > 0) {
    problems.push(`${plural(report.numPendingTests, 'test')} skipped`);
  }
  if (report.numTodoTests > 0) {
    problems.push(`${plural(report.numTodoTests, 'test')} marked todo`);
  }
  const ran = report.testResults.length;
  if (ran !== expectedFiles) {
    problems.push(`expected ${String(expectedFiles)} test files, ran ${String(ran)}`);
  }
  return { ok: problems.length === 0, problems };
}

/** The coverage totals as a markdown table for the CI step summary. */
export function coverageMarkdown(summary: CoverageSummary): string {
  const rows = METRICS.map(([label, key]) => `| ${label} | ${String(summary.total[key].pct)}% |`);
  return ['| Metric | Coverage |', '| --- | --- |', ...rows, ''].join('\n');
}

function countTestFiles(): number {
  const entries = readdirSync('test', { recursive: true, encoding: 'utf8' });
  return entries.filter((entry) => entry.endsWith('.test.ts')).length;
}

function run(reportPath: string, summaryPath: string): number {
  const report = JSON.parse(readFileSync(reportPath, 'utf8')) as SuiteReport;
  const check = checkSuites(report, countTestFiles());

  const stepSummary = process.env.GITHUB_STEP_SUMMARY;
  if (stepSummary !== undefined && existsSync(summaryPath)) {
    const summary = JSON.parse(readFileSync(summaryPath, 'utf8')) as CoverageSummary;
    appendFileSync(stepSummary, coverageMarkdown(summary));
  }

  for (const problem of check.problems) process.stderr.write(`suite gate: ${problem}\n`);
  if (check.ok) {
    const ran = String(report.testResults.length);
    process.stdout.write(`suite gate: ${ran} test files ran, none skipped\n`);
  }
  return check.ok ? 0 : 1;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = run(
    process.argv[2] ?? 'coverage/test-report.json',
    'coverage/coverage-summary.json',
  );
}

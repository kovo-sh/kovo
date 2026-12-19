/**
 * `kovo scan --report <path>` external intake (c56 M11b) + benchmark firewall (Rung-1, hermetic, no network / LLM).
 *
 *   - parse: `--report` resolves to an absolute path and is documented in `--help`;
 *   - real process: a missing report fails the real `scripts/cli.ts` with exit 1 BEFORE any SQLite / output-dir work;
 *   - runCli: a `--report` run is durably stamped `scoredBenchmarkEligible: false` before the engine starts, and the
 *     intake never touches `KOVO_VARIANT_LEADS_PATH` (the sanctioned assisted-arm leads stay separate);
 *   - plane: the live seam seeder copies the report verbatim to `/kovo-shared/external-report.<ext>` (black-box too,
 *     container-readable under umask 0077), refuses a source that drifted from its stamp, and the plane README names it;
 *   - fail closed: a tampered stamp (plane-doc escape) throws instead of staging.
 *
 * Defensive QA verification only: temp dirs and benign canary report contents.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { runCli } from '../scripts/cli.ts'
import { formatCliHelp, parseCliArgs } from '../scripts/lib/cli-args.ts'
import {
  EXTERNAL_REPORT_INTAKE_EVENT,
  inspectExternalReport,
  readExternalReportIntake,
  stageExternalReport,
  stampExternalReportIntake,
} from '../src/server/discovery/external-report-intake.ts'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { renderSharedPlaneReadme } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { Execution } from '../src/server/execution.ts'
import type { Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
/** `scripts/cli.ts`'s shebang flags (`hardenCliProcess` refuses to start without them). */
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const REPORT_BODY =
  '{"runs":[{"results":[{"ruleId":"canary-hypothesis","message":{"text":"benign canary"}}]}]}\n'

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeReport(t: TestContext, name = 'scanner.SARIF'): string {
  const path = join(tmp(t, 'kovo-report-src-'), name)
  writeFileSync(path, REPORT_BODY)
  return path
}

test('--report parses to an absolute path and is documented', () => {
  const opts = parseCliArgs(['scan', '--repo', '.', '--report', 'some/report.json'])
  assert.ok(opts.reportPath && isAbsolute(opts.reportPath))
  assert.ok(opts.reportPath.endsWith(join('some', 'report.json')))
  assert.equal(parseCliArgs(['scan', '--repo', '.']).reportPath, undefined)
  assert.throws(() => parseCliArgs(['scan', '--report']), /Missing value for --report/)
  assert.match(formatCliHelp(), /--report <path>.*\n.*\n.*scoredBenchmarkEligible=false/)
})

test('real CLI: a missing --report fails with exit 1 before any SQLite / output-dir work', t => {
  const outputDir = join(tmp(t, 'kovo-report-cli-'), 'out')
  const r = spawnSync(
    process.execPath,
    [
      ...CLI_NODE_FLAGS,
      'scripts/cli.ts',
      'scan',
      '--repo',
      REPO_ROOT,
      '--no-llm',
      '--report',
      join(outputDir, 'absent.json'),
      '--output-dir',
      outputDir,
    ],
    {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 60_000, // ceiling only (exits in ~1s idle; module import is slow under gate concurrency)
      env: { ...process.env, NODE_TEST_CONTEXT: '' },
    },
  )
  assert.equal(r.signal, null, `CLI killed by the spawn ceiling: ${r.stderr}`)
  assert.equal(r.status, 1, r.stderr)
  assert.match(r.stderr, /--report: ENOENT/)
  assert.equal(existsSync(outputDir), false, 'no output dir / kovo.sqlite was created')
})

test('runCli --report: the run is durably stamped not benchmark-eligible before the engine starts', async t => {
  const report = writeReport(t)
  const outputDir = tmp(t, 'kovo-report-run-')
  const leadsBefore = process.env.KOVO_VARIANT_LEADS_PATH
  const proto = Execution.prototype as unknown as { start: () => void }
  const originalStart = proto.start
  let seen: ReturnType<typeof readExternalReportIntake> | undefined
  proto.start = function patchedStart(this: { storage: Store }) {
    const [run] = this.storage.runnable()
    assert.ok(run, 'runCli created a run before starting the engine')
    seen = readExternalReportIntake(this.storage, run.id)
    this.storage.updateRun(run.id, { status: 'complete' })
  }
  let code: number
  try {
    code = await runCli([
      '--local-lab',
      '--origin',
      'http://127.0.0.1:9',
      '--no-llm',
      '--timeout-sec',
      '5',
      '--output-dir',
      outputDir,
      '--report',
      report,
    ])
  } finally {
    proto.start = originalStart
  }
  assert.notEqual(code, 1)
  assert.deepEqual(seen, {
    sourcePath: report,
    sharedDoc: 'external-report.sarif',
    bytes: Buffer.byteLength(REPORT_BODY),
    scoredBenchmarkEligible: false,
    disposition: 'unverified_hypotheses',
  })
  assert.equal(
    process.env.KOVO_VARIANT_LEADS_PATH,
    leadsBefore,
    'assisted-arm leads path untouched',
  )
})

test('seam seeder stages the report verbatim (black-box, umask 0077) and the README names it', t => {
  const intake = inspectExternalReport(writeReport(t, 'notes.md'))
  const shared = tmp(t, 'kovo-report-plane-')
  const counters: Record<string, number> = {}
  const prior = process.umask(0o077)
  try {
    createSeamSurface({
      repoRoot: null,
      listTemplates: () => [],
      rolePairs: () => [],
      bump: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
      externalReport: intake,
    }).seedSharedPlane(shared)
  } finally {
    process.umask(prior)
  }
  const staged = join(shared, 'external-report.md')
  assert.equal(readFileSync(staged, 'utf8'), REPORT_BODY)
  assert.equal(statSync(staged).mode & 0o777, 0o644)
  assert.equal(counters['surface.external_report.staged'], 1)
  assert.ok(renderSharedPlaneReadme().includes('## /kovo-shared/external-report'))
  assert.equal(inspectExternalReport(writeReport(t, 'raw')).sharedDoc, 'external-report')
  assert.equal(inspectExternalReport(writeReport(t, 'x.j$on')).sharedDoc, 'external-report')
})

test('a source that drifted from its stamp is refused and nothing is left on the plane', t => {
  const src = writeReport(t, 'r.json')
  const intake = inspectExternalReport(src)
  writeFileSync(src, `${REPORT_BODY}appended after intake\n`)
  const shared = tmp(t, 'kovo-report-drift-')
  assert.throws(() => stageExternalReport(intake, shared), /source changed since intake/)
  assert.equal(existsSync(join(shared, 'external-report.json')), false)
})

test('stamp round-trips; no stamp => null; a tampered plane doc fails closed', async t => {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage)
  assert.equal(readExternalReportIntake(storage, runId), null)
  const intake = inspectExternalReport(writeReport(t, 'r.json'))
  stampExternalReportIntake(storage, runId, intake)
  assert.deepEqual(readExternalReportIntake(storage, runId), intake)
  storage.event(runId, EXTERNAL_REPORT_INTAKE_EVENT, 'tampered', {
    ...intake,
    sharedDoc: '../escape.json',
  })
  assert.throws(() => readExternalReportIntake(storage, runId), /malformed provenance stamp/)
  storage.event(runId, EXTERNAL_REPORT_INTAKE_EVENT, 'eligible?', {
    ...intake,
    scoredBenchmarkEligible: true,
  })
  assert.throws(() => readExternalReportIntake(storage, runId), /malformed provenance stamp/)
})

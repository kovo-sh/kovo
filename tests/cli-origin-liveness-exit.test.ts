/**
 * `kovo scan` exit code + `summary.json` for an engine that stopped abnormally (batch-5apps P1-2: a target origin died
 * mid-scan, the swarm stopped `origin_liveness_lost`, its partial progress settled the run `complete`, and the CLI
 * exited GREEN `0` with no trace of the stop in `summary.json`).
 *
 * Real process: spawns `scripts/cli.ts` end to end. The only stub is an `--import` preload replacing
 * `Execution.start` with the seam's terminal settlement (run row `complete` + the engine's terminal event, built from
 * the real `SwarmRunFailedError` / `OriginLivenessLostError` / `swarmRunFailureSettlement` producers).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const dir = mkdtempSync(join(tmpdir(), 'kovo-cli-origin-liveness-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/** `scripts/cli.ts`'s shebang flags (`hardenCliProcess` refuses to start without them). */
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]

const src = (path: string): string => pathToFileURL(join(REPO_ROOT, path)).href

/** Settles the scan's run as the live seam does, per `KOVO_TEST_ENGINE_END` (`lost` / `clean` / `unreported`). */
const preload = join(dir, 'engine-end-preload.mjs')
writeFileSync(
  preload,
  `
import { Execution } from ${JSON.stringify(src('src/server/execution.ts'))}
import { OriginLivenessLostError, ORIGIN_LIVENESS_LOST_STOP_REASON } from ${JSON.stringify(
    src('src/server/engine/coding-swarm/origin-liveness.ts'),
  )}
import { SwarmRunFailedError, swarmRunFailureSettlement } from ${JSON.stringify(
    src('src/server/engine/coding-swarm/run-failure-settlement.ts'),
  )}
const end = process.env.KOVO_TEST_ENGINE_END
Execution.prototype.start = async function () {
  const [run] = this.storage.runnable()
  if (end === 'lost') {
    const loss = { origin: 'http://127.0.0.1:9', consecutiveOpens: 2, status: null, reason: 'connect ECONNREFUSED' }
    const err = new SwarmRunFailedError([new OriginLivenessLostError(loss)], { kind: 'engine_failure' }, 'coordinator')
    this.storage.event(run.id, 'v9.option7.failed', err.message, {
      settlement: swarmRunFailureSettlement(err), stopReason: ORIGIN_LIVENESS_LOST_STOP_REASON,
    })
  } else if (end === 'clean') {
    this.storage.event(run.id, 'v9.option7.completed', 'completed', { stopReason: 'finished' })
  }
  // A failed engine with partial progress still settles the run row complete (live-adapters finalizeRun).
  this.storage.updateRun(run.id, { phase: 'complete', status: 'complete' })
}
`,
)

interface CliResult {
  readonly code: number | null
  readonly stderr: string
  readonly summary: Record<string, unknown>
}

function runScan(t: TestContext, end: 'lost' | 'clean' | 'unreported'): Promise<CliResult> {
  const out = join(dir, end)
  const args = [
    ...CLI_NODE_FLAGS,
    '--import',
    preload,
    'scripts/cli.ts',
    '--local-lab',
    '--origin',
    'http://127.0.0.1:9',
    '--no-llm',
    '--timeout-sec',
    '5',
    '--output-dir',
    out,
  ]
  const env = {
    ...process.env,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_TEST_ENGINE_END: end,
    NODE_TEST_CONTEXT: '',
  }
  return new Promise((resolve, reject) => {
    const { child } = spawnDisposable(t, process.execPath, args, {
      cwd: REPO_ROOT,
      env,
      stdio: ['ignore', 'ignore', 'pipe'],
    })
    let stderr = ''
    child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
    child.on('error', reject)
    child.on('close', code => {
      try {
        const summary = JSON.parse(readFileSync(join(out, 'summary.json'), 'utf8')) as Record<
          string,
          unknown
        >
        resolve({ code, stderr, summary })
      } catch (err) {
        reject(new Error(`no summary.json (exit ${code}): ${stderr}`, { cause: err }))
      }
    })
  })
}

test(
  'scan CLI: origin_liveness_lost on a run settled complete exits 1 and summary.json names the stop',
  { timeout: 20_000 },
  async t => {
    const [lost, clean, unreported] = await Promise.all([
      runScan(t, 'lost'),
      runScan(t, 'clean'),
      runScan(t, 'unreported'),
    ])

    assert.equal(lost.summary.status, 'complete', 'partial progress settled the run row complete')
    assert.equal(lost.code, 1, lost.stderr)
    assert.equal(lost.summary.exitCode, 1)
    assert.equal(lost.summary.outcome, 'failed')
    assert.equal(lost.summary.stopReason, 'origin_liveness_lost')
    assert.deepEqual(lost.summary.settlement, { kind: 'engine_failure' })
    assert.match(
      lost.stderr,
      /Scan stopped abnormally: outcome=failed stopReason=origin_liveness_lost/,
    )

    // A clean completed scan keeps the --fail-on exit-0 contract; the fields are present, never omitted.
    assert.equal(clean.code, 0, clean.stderr)
    assert.equal(clean.summary.exitCode, 0)
    assert.equal(clean.summary.outcome, 'completed')
    assert.equal(clean.summary.stopReason, 'finished')
    assert.ok(Object.hasOwn(clean.summary, 'settlement'), 'settlement is explicit')
    assert.equal(clean.summary.settlement, null)

    // No terminal event: surfaced explicitly in summary.json; the exit code is judged on the run row alone.
    assert.equal(unreported.code, 0, unreported.stderr)
    assert.equal(unreported.summary.outcome, 'unreported')
    assert.equal(unreported.summary.stopReason, null)
    assert.equal(unreported.summary.settlement, null)
  },
)

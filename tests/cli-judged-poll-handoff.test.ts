/**
 * `kovo scan --timeout-sec` vs a started Tier 2 Judged pass (live Flash P0-2: Phase 1 ran to ~880s of 900s, the
 * Judged pass started, and the CLI poll sent `stop` at 900s, aborting it ~21s in with 5/6 leads unsettled).
 *
 * Real process: spawns `scripts/cli.ts` end to end. The only stub is an `--import` preload idling `Execution.wake` and
 * replacing `Execution.start` with the close tail's observable shape: `policy.tier2_judged.started` (pass deadline past the
 * CLI's hard stop), then, ~1s after the hard stop, `policy.tier2_judged.settled` and the run row settled `complete`.
 * The control run records no pass, so the CLI stops it at the hard stop as before.
 *
 * Virtual clock (same preload): `Date.now` is real time plus a skew, and each `timers/promises.setTimeout` (the CLI
 * poll's 1 s `delay`) sleeps 50 ms real and advances the skew by the remainder, so the order start -> hard stop at
 * 5 s virtual -> settle at 6 s virtual holds without waiting out the real seconds.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const dir = mkdtempSync(join(tmpdir(), 'kovo-cli-tier2-handoff-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/** `scripts/cli.ts`'s shebang flags (`hardenCliProcess` refuses to start without them). */
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const TIMEOUT_SEC = 5 // the CLI's minimum --timeout-sec

const preload = join(dir, 'tier2-preload.mjs')
writeFileSync(
  preload,
  `
import { syncBuiltinESMExports } from 'node:module'
import timersPromises from 'node:timers/promises'
import { Execution } from ${JSON.stringify(pathToFileURL(join(REPO_ROOT, 'src/server/execution.ts')).href)}
const realNow = Date.now
const realSleep = timersPromises.setTimeout
const REAL_SLEEP_MS = 50
let skewMs = 0
Date.now = () => realNow() + skewMs
timersPromises.setTimeout = async (ms = 1, value, options) => {
  const real = Math.min(Number(ms) || 0, REAL_SLEEP_MS)
  const result = await realSleep(real, value, options)
  skewMs += Math.max(0, (Number(ms) || 0) - real)
  return result
}
syncBuiltinESMExports() // scripts/cli.ts's \`import { setTimeout as delay } from 'node:timers/promises'\` sees the patch
Execution.prototype.wake = function () {} // the scheduler stays idle: only the stubbed close tail settles the run
Execution.prototype.start = async function () {
  const [run] = this.storage.runnable()
  this.storage.updateRun(run.id, { status: 'running', phase: 'threat_model' })
  if (process.env.KOVO_TEST_TIER2 !== 'judging') return
  const startedAt = Date.now()
  this.storage.event(run.id, 'policy.tier2_judged.started', 'Tier 2 Judged pass started.', {
    deadlineMs: startedAt + ${TIMEOUT_SEC * 1000 + 3_000}, maxWallMs: ${TIMEOUT_SEC * 1000 + 3_000}, leads: 1,
  })
  const settleAt = startedAt + ${TIMEOUT_SEC * 1000 + 1_000} // virtual: 1 s after the hard stop
  const settle = setInterval(() => {
    if (Date.now() < settleAt) return
    clearInterval(settle)
    this.storage.event(run.id, 'policy.tier2_judged.settled', 'Tier 2 Judged pass settled.', { judged: 1 })
    this.storage.updateRun(run.id, { phase: 'complete', status: 'complete' })
  }, 5)
}
`,
)

function runScan(t: TestContext, tier2: 'judging' | 'none') {
  const out = join(dir, tier2)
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
    String(TIMEOUT_SEC),
    '--output-dir',
    out,
  ]
  const env = {
    ...process.env,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_TEST_TIER2: tier2,
    NODE_TEST_CONTEXT: '',
  }
  const startedAt = Date.now()
  return new Promise<{ summary: Record<string, unknown>; stderr: string; ms: number }>(
    (resolve, reject) => {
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
          resolve({ summary, stderr, ms: Date.now() - startedAt })
        } catch (err) {
          reject(new Error(`no summary.json (exit ${code}): ${stderr}`, { cause: err }))
        }
      })
    },
  )
}

test(
  'scan CLI: a Tier 2 Judged pass started before the hard stop settles the run instead of being stopped',
  { timeout: 40_000 },
  async t => {
    const [judging, none] = await Promise.all([runScan(t, 'judging'), runScan(t, 'none')])
    assert.equal(judging.summary.status, 'complete', judging.stderr)
    // Exits on the settled run, not the bounded deadline (the `complete` status above is the hard behavioral check).
    checkPerfBudget({
      file: import.meta.filename,
      name: 'judged-settle-exit',
      ms: judging.ms,
      budgetMs: (TIMEOUT_SEC + 15) * 1000,
    })
    // No pass recorded: the hard stop still stops the run on schedule.
    assert.equal(none.summary.status, 'stopped', none.stderr)
  },
)

/**
 * Real-process E2E for the fanout's shard-1 overlap: the real `pre-enqueue-remote-plan.mts --checks` CLI
 * (`runPlanCli` -> `runPlanOverlap` -> `overlapSpawn`) runs in a scratch checkout whose two children
 * (`scripts/lib/pre-enqueue-check.mts tree --checks-only` and the plan child) are loopback stand-ins resolved from the
 * checkout, exactly as on a pool node. The checks stand-in prints the receipt the REAL checks-only producer
 * (`checkMergedTree`, compiler faked at its spawn seam) emits, never a hand-written one. The CLI's relayed stdout is
 * then settled the way `dispatchPreEnqueue` settles shard 1 (`awaitPlanLine` on the log, then `shardVerdict(status,
 * log, primary, [], false)`).
 *
 * Regression (pmr-73f5f4368f36): a checks receipt without `ran` turned every passing shard 1 into `no_verdict`, so no
 * started fanout could end conclusive; the old mock test hid it with a fake receipt carrying `ran`.
 */
import assert from 'node:assert/strict'
import type { SpawnSyncReturns } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

import { TSC_BIN } from '../scripts/lib/incremental-tsc.mts'
import {
  awaitPlanLine,
  formatPlanLine,
  PLAN_SCRIPT,
} from '../scripts/lib/pre-enqueue-plan-overlap.mts'
import { noCpuLimit } from '../scripts/lib/pre-enqueue-test-cpu.mts'
import { checkMergedTree } from '../scripts/lib/pre-enqueue-tree-check.mts'
import { RESULT_MARKER, shardVerdict } from '../scripts/lib/pre-enqueue-tree-result.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const CLI = fileURLToPath(new URL(`../${PLAN_SCRIPT}`, import.meta.url))
const MAIN = 'a'.repeat(40)
const TIP = 'b'.repeat(40)
const TESTS = ['tests/a.test.ts', 'tests/b.test.ts']
const PRIMARY = 'node-1'

/**
 * A loopback child: optionally waits for `$STUB_<NAME>_AWAIT` (a sibling's `.ready`, written only after that sibling
 * armed its SIGTERM handler), prints `$<VAR>` (if set), drops `<name>.ready`, then exits 0 or hangs until SIGTERM.
 */
const STUB = (name: string, printVar: string, hangVar: string) => `
import { existsSync, writeFileSync } from 'node:fs'
const dir = process.env.STUB_DIR
process.on('SIGTERM', () => { writeFileSync(dir + '/${name}.sigterm', ''); process.exit(143) })
const awaitFile = process.env.STUB_${name.toUpperCase()}_AWAIT
if (awaitFile) while (!existsSync(dir + '/' + awaitFile)) await new Promise(r => setTimeout(r, 5))
const line = process.env.${printVar}
if (line) process.stdout.write(line + '\\n')
writeFileSync(dir + '/${name}.ready', JSON.stringify({ argv: process.argv.slice(2), ppid: process.ppid }))
if (process.env.${hangVar} === '1') setInterval(() => {}, 1000)
`

/** A scratch remote checkout: the overlap's two children resolve to loopback stand-ins under its `scripts/lib/`. */
function checkout(): string {
  const wt = mkdtempSync(join(tmpdir(), 'kovo-plan-overlap-cli-'))
  mkdirSync(join(wt, 'scripts/lib'), { recursive: true })
  writeFileSync(
    join(wt, 'scripts/lib/pre-enqueue-check.mts'),
    STUB('checks', 'STUB_RECEIPT', 'STUB_CHECKS_HANG'),
  )
  writeFileSync(join(wt, PLAN_SCRIPT), STUB('plan', 'STUB_PLAN', 'STUB_PLAN_HANG'))
  return wt
}

/** The real checks-only producer's green receipt line (compiler faked at the spawn seam, as in pre-enqueue-sharded-attest). */
function realChecksReceipt(): string {
  const wt = mkdtempSync(join(tmpdir(), 'kovo-plan-overlap-tsc-'))
  try {
    writeFileSync(join(wt, 'tsconfig.json'), '{}\n')
    const bin = join(wt, TSC_BIN)
    mkdirSync(dirname(bin), { recursive: true })
    writeFileSync(bin, '')
    writeFileSync(join(dirname(bin), '..', 'package.json'), JSON.stringify({ version: '5.9.0' }))
    const tsc = (): SpawnSyncReturns<string> => ({
      pid: 1,
      output: [],
      stdout: 'Files: 10\nLines: 2828601\nMemory used: 1000000K\nTotal time: 3s\n',
      stderr: '',
      status: 0,
      signal: null,
    })
    const stats = (selected: number, deferredBuild: number, selection: string) => ({
      elapsedMs: 1,
      selected,
      deferredBuild,
      selection,
    })
    const r = checkMergedTree(wt, { main: MAIN, changedFiles: [] }, stats, {
      git: () => ({ code: 0, stdout: '', stderr: '' }),
      spawnSync: tsc,
      env: { ...process.env, KOVO_NO_TSC_CACHE: '1' },
      tests: [],
      cpuLimitOf: noCpuLimit,
      shard: { kind: 'tsc-and-tests', checksPassed: () => undefined },
    })
    assert.ok(r.kind === 'conclusive' && r.value.ok, JSON.stringify(r))
    return `${RESULT_MARKER}${JSON.stringify(r.value)}`
  } finally {
    rmSync(wt, { recursive: true, force: true })
  }
}

/**
 * Run the real `--checks` CLI in `wt` to its exit; its stdout is then the remote-gate log the coordinator reads
 * (`awaitPlanLine`'s final read after the run exited, then the settle).
 */
async function runCli(t: TestContext, wt: string, env: Record<string, string>) {
  const { NODE_TEST_CONTEXT: _ctx, ...base } = process.env
  const r = await spawnAsync(t, process.execPath, [CLI, '--main', MAIN, '--tip', TIP, '--checks'], {
    cwd: wt,
    env: { ...base, STUB_DIR: wt, ...env },
    signal: t.signal,
  })
  const log = join(wt, 'shard-1-checks.log')
  writeFileSync(log, r.stdout)
  const arrival = await awaitPlanLine({
    logPath: log,
    exited: () => true,
    signal: new AbortController().signal,
    pollMs: 5,
  })
  return { ...r, arrival }
}

/**
 * The stand-in's `.ready` record: its argv and its parent (the real CLI) pid. Fails fast when the CLI already exited
 * (`settled`) without starting the stand-in, and stops with the owning test (`signal`): never an unbounded poll.
 */
async function ready(
  name: string,
  wt: string,
  signal: AbortSignal,
  settled: () => boolean = () => false,
): Promise<{ argv: string[]; ppid: number }> {
  const path = join(wt, `${name}.ready`)
  while (!existsSync(path)) {
    signal.throwIfAborted()
    assert.ok(!settled(), `the CLI exited before the ${name} stand-in started`)
    await delay(10, undefined, { signal })
  }
  return JSON.parse(readFileSync(path, 'utf8')) as { argv: string[]; ppid: number }
}

const planLine = formatPlanLine({ plan: { tests: TESTS, selection: 'graph' }, planMs: 7 })

test('real overlap CLI: the plan line arrives, and the real checks receipt settles shard 1 conclusive', async t => {
  const wt = checkout()
  try {
    const receipt = realChecksReceipt()
    const run = await runCli(t, wt, { STUB_RECEIPT: receipt, STUB_PLAN: planLine })
    assert.deepEqual(run.arrival, {
      kind: 'planned',
      plan: { tests: TESTS, selection: 'graph' },
      planMs: 7,
    })
    assert.equal(run.status, 0, run.stderr)
    const lines = run.stdout.split('\n').filter(Boolean)
    assert.deepEqual(
      lines.toSorted(),
      [planLine, receipt].toSorted(),
      'one plan line + the checks receipt',
    )
    // The coordinator's shard-1 settle (settleTree): the checks half is handed no suites and is not test-only.
    const v = shardVerdict(run.status ?? -1, run.stdout, PRIMARY, [], false)
    assert.ok(v.kind === 'conclusive' && v.value.ok, JSON.stringify(v))
    assert.equal(v.value.tsc, 'ok')
    assert.deepEqual(v.value.ran, [])
    assert.deepEqual((await ready('checks', wt, t.signal)).argv, [
      'tree',
      '--main',
      MAIN,
      '--tip',
      TIP,
      '--checks-only',
    ])
  } finally {
    rmSync(wt, { recursive: true, force: true })
  }
})

test('real overlap CLI: a checks receipt without an attested ran list settles shard 1 inconclusive', async t => {
  const wt = checkout()
  try {
    const bare = `${RESULT_MARKER}${JSON.stringify({ ok: true, tsc: 'ok', elapsedMs: 1, selected: 0, deferredBuild: 0, selection: 'x' })}`
    const run = await runCli(t, wt, { STUB_RECEIPT: bare, STUB_PLAN: planLine })
    assert.equal(run.status, 0, run.stderr)
    const v = shardVerdict(run.status ?? -1, run.stdout, PRIMARY, [], false)
    assert.ok(v.kind === 'inconclusive', JSON.stringify(v))
    assert.equal(v.fault, 'no_verdict')
    assert.match(v.detail, /did not attest its complete check: no_ran_list$/)
  } finally {
    rmSync(wt, { recursive: true, force: true })
  }
})

test('real overlap CLI: a null plan kills the running checks and exits 0 with no fanout', async t => {
  const wt = checkout()
  try {
    const run = await runCli(t, wt, {
      STUB_CHECKS_HANG: '1',
      // The null plan lands only once the checks child armed its SIGTERM handler (no startup race under load).
      STUB_PLAN_AWAIT: 'checks.ready',
      STUB_PLAN: formatPlanLine({ plan: null, planMs: 2 }),
    })
    assert.equal(run.status, 0, run.stderr)
    assert.ok(existsSync(join(wt, 'checks.sigterm')), 'the checks child was terminated')
    assert.deepEqual(run.arrival, { kind: 'no-fanout', detail: 'the plan selected no fanout' })
    assert.ok(!run.stdout.includes(RESULT_MARKER), 'no checks receipt is relayed')
  } finally {
    rmSync(wt, { recursive: true, force: true })
  }
})

test('real overlap CLI: SIGTERM stops both children and exits as a plan fault (no verdict)', async t => {
  const wt = checkout()
  try {
    let exited = false
    const running = runCli(t, wt, { STUB_CHECKS_HANG: '1', STUB_PLAN_HANG: '1' })
    void running.then(
      () => (exited = true),
      () => (exited = true),
    )
    const cli = (await ready('checks', wt, t.signal, () => exited)).ppid
    assert.equal(
      (await ready('plan', wt, t.signal, () => exited)).ppid,
      cli,
      'both children belong to the real CLI',
    )
    process.kill(cli, 'SIGTERM')
    const run = await running
    assert.equal(run.status, 75, run.stderr)
    assert.deepEqual(run.arrival, {
      kind: 'no-fanout',
      detail: 'the plan run exited without a plan line',
    })
    assert.ok(existsSync(join(wt, 'checks.sigterm')), 'the checks child got SIGTERM')
    assert.ok(existsSync(join(wt, 'plan.sigterm')), 'the plan child got SIGTERM')
    assert.match(run.stdout, /^PRE_ENQUEUE_PLAN_FAULT exit=143/m)
  } finally {
    rmSync(wt, { recursive: true, force: true })
  }
})

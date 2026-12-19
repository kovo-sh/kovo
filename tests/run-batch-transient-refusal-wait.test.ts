/**
 * run-batch waits on TRANSIENT node refusals, end to end through the REAL scripts/run-batch.mjs process.
 * Only the wire boundary is stubbed: an `ssh` shim (KOVO_SSH_BIN) answers the remote probe for one headless
 * Docker node. The registry lists no `local` entry, so `local` is parked (isLocalNodeDisabled) and never in the view.
 *
 *  - containers_saturated (active ephemeral containers at the node ceiling) and offline (the SSH probe fails):
 *    with no live job of its own, the batch must WAIT (`nodes_unavailable`) instead of failing the job as
 *    unplaceable, and admit it within one re-probe once the node clears.
 *  - Clean twin: a node without Docker (`requires_docker`, permanent) still fails fast with exit 69.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { TestContext } from 'node:test'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUN_BATCH = join(REPO_ROOT, 'scripts', 'run-batch.mjs')
const NODE = 'headless-a'
const GB_KB = 1024 * 1024
/** `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker hasKvm heavy diskKb containers rssKb standing`. */
const probe = (hasDocker: number, containers: number) =>
  `1 1 16 ${64 * GB_KB} ${48 * GB_KB} 1 ${hasDocker} 0 0 ${500 * GB_KB} ${containers} 0 0`
const SATURATED = probe(1, 30) // 30 active ephemeral containers >= the 16-core ceiling (24)
const NO_DOCKER = probe(0, 0)
const RECOVERED = probe(1, 0)

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

/** `blocked`: the shim's answer until the test creates `<dir>/recovered` (`offline` = ssh exits 255). */
function fixture(blocked: string) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rb-transient-')))
  roots.push(dir)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  const before = blocked === 'offline' ? 'exit 255' : `echo "${blocked}"`
  writeFileSync(
    ssh,
    `#!/bin/sh\nif [ -f "${dir}/recovered" ]; then echo "${RECOVERED}"; else ${before}; fi\n`,
  )
  chmodSync(ssh, 0o755)
  writeFileSync(
    join(dir, 'pool-leases.json'),
    JSON.stringify({ version: 2, leases: [], lastPlacedAt: {} }),
  )
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
  Object.assign(env, {
    PATH: `${bin}:${process.env.PATH ?? ''}`,
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: NODE, host: NODE }]),
    KOVO_POOL_OFF: '',
    CI: '',
  })
  const mark = join(dir, 'started')
  const jobs = join(dir, 'jobs.json')
  writeFileSync(
    jobs,
    JSON.stringify([
      { name: 'scan-job', kind: 'bench-scan', cmd: 'false', remoteCmd: ': > "$MARK"' },
    ]),
  )
  const args = ['--pool', 'auto', '--pool-poll-sec', '1', '--jobs-file', jobs]
  return { dir, env: { ...env, MARK: mark }, mark, args: [...args, '--log-dir', join(dir, 'logs')] }
}

function runBatch(t: TestContext, args: string[], env: Record<string, string>, cwd: string) {
  // Process-group teardown bound to t.after: a hung batch never outlives the test.
  const { child } = spawnDisposable(t, process.execPath, [RUN_BATCH, ...args], {
    cwd,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const killer = setTimeout(() => child.kill('SIGKILL'), 10_000)
  const run = { code: null as number | null, out: '' }
  const watchers: Array<{ re: RegExp; resolve: () => void }> = []
  // One transcript: POOL_* status lines go to stderr, the DONE table (with a job's POOL failure) to stdout.
  const onData = (c: Buffer) => {
    run.out += c
    for (const w of [...watchers]) if (w.re.test(run.out)) w.resolve()
  }
  child.stderr?.on('data', onData)
  child.stdout?.on('data', onData)
  const waitFor = (re: RegExp) =>
    re.test(run.out) ? Promise.resolve() : new Promise<void>(r => watchers.push({ re, resolve: r }))
  const done = new Promise<void>(r =>
    child.on('close', code => {
      clearTimeout(killer)
      run.code = code
      for (const w of watchers) w.resolve()
      r()
    }),
  )
  return { run, waitFor, done }
}

describe(
  'run-batch transient node refusals (real process, ssh-shim probes)',
  { concurrency: true },
  () => {
    for (const [label, blocked, refusal] of [
      ['containers_saturated', SATURATED, 'containers_saturated'],
      ['offline (ssh probe miss)', 'offline', 'offline'],
    ] as const) {
      it(`${label}: waits with nodes_unavailable, admits within one re-probe of the node clearing`, async t => {
        const { dir, env, mark, args } = fixture(blocked)
        const { run, waitFor, done } = runBatch(t, args, env, dir)
        await waitFor(/POOL_REPROBE job=scan-job probes=1 waited=\d+s reason=nodes_unavailable/)
        assert.match(run.out, /POOL_WAIT reason=nodes_unavailable/)
        assert.doesNotMatch(run.out, /POOL no eligible node/, `${refusal} is not a final refusal`)
        assert.equal(existsSync(mark), false, 'still queued while the node is refused')
        assert.equal(run.code, null, 'run-batch is alive and re-probing')
        writeFileSync(join(dir, 'recovered'), '')
        await done
        assert.equal(run.code, 0, run.out)
        assert.ok(existsSync(mark), 'the job ran once the node cleared')
        assert.match(run.out, new RegExp(`POOL_ADMIT job=scan-job node=${NODE}`))
        assert.doesNotMatch(run.out, /POOL_FLOOR/, 'no progress floor past a refused node')
      })
    }

    it('clean twin: a node without Docker (permanent requires_docker) still fails fast with exit 69', async t => {
      const { dir, env, mark, args } = fixture(NO_DOCKER)
      const t0 = Date.now()
      const { run, done } = runBatch(t, args, env, dir)
      await done
      assert.notEqual(run.code, 0)
      assert.match(
        run.out,
        new RegExp(`POOL no eligible node for kind=bench-scan \\(${NODE}=requires_docker\\)`),
      )
      assert.match(run.out, /exit 69/)
      assert.doesNotMatch(run.out, /POOL_WAIT/)
      assert.equal(existsSync(mark), false)
      checkPerfBudget({
        file: import.meta.filename,
        name: 'refusal-fails-without-waiting',
        ms: Date.now() - t0,
        budgetMs: 5000,
      })
    })
  },
)

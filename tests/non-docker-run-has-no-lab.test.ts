/**
 * A target its launcher runs as a plain host process has no lab: the run's first checkout settles on the standing
 * `run_has_no_lab`, asks no engine and is never retried. Whatever no launcher declared keeps the transient
 * `template_retargeting`: a stack that is moving, or a listener nobody identified, never runs a proof round live.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { admitCliHostProcessOrigin } from '../scripts/lib/cli-lab-sensors.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import {
  labForkDbSnapshots,
  runForkUniverseBinding,
} from '../src/server/orchestration/run-fork-prewarm.ts'
import { labRunAttachScope } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LAB_HOST_PROCESS_ORIGIN_ENV } from '../src/server/runtime/lab/lab-host-process-target.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { checkoutFork } from '../src/server/verify/coding-prove/prove-fork-checkout.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { runNode } from './helpers/drainer-fixture.ts'
import { POOL_RUN, scriptedForkPool } from './helpers/lab-fork-pool-harness.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import type { ShimContainer } from './helpers/sealed-egress-docker-shim.ts'
import { composeTopology, dockerShim } from './helpers/sealed-egress-lab.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import { admitTestRepos, makeTestRepo } from './helpers/repo-admission.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRATCH = mkdtempSync(join(tmpdir(), 'kovo-no-lab-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
// Stubbed live runs never mark this node busy for the real merge scheduler.
process.env.KOVO_NODE_LOCKS_DIR = join(SCRATCH, 'node-locks')
const scratchDir = (): string => mkdtempSync(join(SCRATCH, 'd-'))

async function hostProcess(t: TestContext): Promise<{ origin: string; port: number }> {
  const server = createServer((_req, res) => res.end('ok'))
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => {
    server.close()
    server.closeAllConnections()
  })
  const { port } = server.address() as AddressInfo
  return { origin: `http://127.0.0.1:${port}`, port }
}

/** The compose stack's web container, publishing `port`. */
function webAt(port: number, state: ShimContainer['state'] = 'running') {
  const stack = composeTopology({ project: 'app-a', hostPort: port, oneOff: 'absent' })
  const web = stack.containers.find(c => c.service === 'web')
  assert.ok(web)
  return { ...stack, containers: [{ ...web, state }] }
}
const NO_CONTAINERS = { ...webAt(1), containers: [] }

/** Checkouts over `source` bound as a live run binds it, counting what the lab was asked and what was retried. */
function checkoutsOf(t: TestContext, source: Pick<LabRunner, 'forkPortFor'>, origin: string) {
  let asked = 0
  const counted: Pick<LabRunner, 'forkPortFor'> = {
    forkPortFor: (runId, scope) => {
      const port = source.forkPortFor(runId, scope)
      return { ...port, fork: (signal, need) => ((asked += 1), port.fork(signal, need)) }
    },
  }
  const scope = labRunAttachScope(false, origin)
  const forkUniverse = runForkUniverseBinding(counted, 'run-a', scope, labForkDbSnapshots)
  const counters = new Map<string, number>()
  const core = {
    ...{ forkUniverse, targetOrigin: origin },
    onCounter: (name: string, by = 1) => void counters.set(name, (counters.get(name) ?? 0) + by),
  }
  return {
    asked: () => asked,
    retried: () => counters.get('coding_prove.fork.checkout_retried') ?? 0,
    checkout: () =>
      checkoutFork(core, {
        ...{ signal: t.signal, explore: false },
        ...{ round: 1, mints: new Map(), oobMints: [], fork: newSharedRoundForkLedger() },
        clock: new ProveRoundClock(liveHostRuntime),
      }),
  }
}

function attachedRun(
  t: TestContext,
  origin: string,
  topology: Parameters<typeof dockerShim>[1],
  declared: string | undefined,
) {
  const shim = dockerShim(t, topology)
  const runner = new LabRunner({
    listSqliteFiles: noSqliteSearch,
    docker: (argv, signal) => shim.run(argv, signal ?? t.signal),
    stateDir: scratchDir(),
    env: { ...shim.env, [LAB_HOST_PROCESS_ORIGIN_ENV]: declared },
  })
  t.after(() => runner.stopAll())
  return { shim, runner, ...checkoutsOf(t, runner, origin) }
}

describe('a declared host process', () => {
  test('settles run_has_no_lab on the first checkout: no engine call, no retry, no wait', async t => {
    const { origin } = await hostProcess(t)
    const run = attachedRun(t, origin, NO_CONTAINERS, `${origin}/`)
    const startedAt = performance.now()
    const out = await run.checkout()
    const ms = performance.now() - startedAt
    checkPerfBudget({ file: import.meta.filename, name: 'no_lab_checkout', ms, budgetMs: 50 })
    assert.ok(out.kind === 'unforkable')
    assert.equal(out.witness.standingReason, 'run_has_no_lab')
    assert.deepEqual(out.failure, { kind: 'refused', refusal: 'run_has_no_lab' })
    for (let nth = 0; nth < 5; nth += 1) assert.equal((await run.checkout()).kind, 'unforkable')
    assert.deepEqual([run.asked(), run.retried(), run.shim.calls().length], [6, 0, 0])
  })

  test('speaks for its own origin only, and names a loopback one', async t => {
    const { origin } = await hostProcess(t)
    const other = attachedRun(t, origin, NO_CONTAINERS, 'http://127.0.0.1:1')
    const out = await other.checkout()
    assert.ok(out.kind === 'failed' && out.failure.kind === 'refused')
    assert.equal(out.failure.refusal, 'template_retargeting')
    const scope = { kind: 'attach_origin', origin } as const
    const remote = attachedRun(t, 'https://app-a.example.com', NO_CONTAINERS, 'https://a.example')
    await assert.rejects(
      async () => remote.runner.forkPortFor('run-a', scope).fork(t.signal, FRESH_STATE),
      /must be a loopback origin/,
    )
  })

  test('is refused when a running container publishes the origin; no engine contradicts nothing', async t => {
    const { origin, port } = await hostProcess(t)
    const shim = dockerShim(t, webAt(port))
    const env = { [LAB_HOST_PROCESS_ORIGIN_ENV]: origin }
    await assert.rejects(admitCliHostProcessOrigin(shim, env, origin, t.signal), /publishes it/)
    await admitCliHostProcessOrigin(shim, {}, origin, t.signal)
    shim.setTopology(NO_CONTAINERS)
    await admitCliHostProcessOrigin(shim, env, origin, t.signal)
    shim.setFault({ kind: 'exit', argvHas: ['ps'], code: 1, stderr: 'Cannot connect' })
    await admitCliHostProcessOrigin(shim, env, origin, t.signal)
  })
})

describe('an undeclared target stays transient', () => {
  test('a real stack whose container is being swapped, and an unidentified listener', async t => {
    const { origin, port } = await hostProcess(t)
    for (const topology of [webAt(port, 'restarting'), NO_CONTAINERS]) {
      const run = attachedRun(t, origin, topology, undefined)
      const out = await run.checkout()
      assert.ok(out.kind === 'failed' && out.failure.kind === 'refused')
      assert.equal(out.failure.refusal, 'template_retargeting')
      assert.deepEqual([run.asked(), run.retried()], [2, 1])
    }
  })

  test('a booted lab whose template is away during a patch swap', async t => {
    const lab = scriptedForkPool(t)
    await lab.prewarm(1)
    lab.sim.template = null
    const port: LabForkPort = {
      forkability: signal => lab.pool.forkability(POOL_RUN, signal),
      fork: (signal, need) => lab.pool.fork(POOL_RUN, signal, need),
      prewarm: signal => lab.pool.prewarm(POOL_RUN, signal),
    }
    const run = checkoutsOf(t, { forkPortFor: () => port }, 'http://127.0.0.1:3000')
    const out = await run.checkout()
    assert.deepEqual(out, {
      kind: 'failed',
      failure: { kind: 'refused', refusal: 'template_retargeting' },
    })
    assert.equal(run.retried(), 1)
  })
})

describe('the launchers, as real processes', { concurrency: true }, () => {
  async function operatorDataDir(): Promise<string> {
    const dir = scratchDir()
    const store = new Store(dir, { autoRecover: false })
    try {
      const rates = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
      await saveModelProfile(
        {
          ...{ name: 'm', endpoint: 'https://api.example/v1', protocol: 'responses' },
          ...{ key: 'sk-test-key-0001', model: 'vendor/model-a', contextWindow: 128_000, ...rates },
        },
        store,
        { skipConnectionCheck: true },
      )
    } finally {
      store.close()
    }
    return dir
  }

  test('the gauntlet declares the very origin it scans', async t => {
    const dir = scratchDir()
    const [cli, outDir] = [join(dir, 'kovo-cli.mjs'), join(dir, 'run')]
    const seen = join(dir, 'seen.txt')
    writeFileSync(
      cli,
      `import { appendFileSync } from 'node:fs'
const origin = process.argv[process.argv.indexOf('--origin') + 1]
appendFileSync(${JSON.stringify(seen)}, String(process.env.${LAB_HOST_PROCESS_ORIGIN_ENV} === origin) + '\\n')
process.exitCode = 1
`,
    )
    const r = await runNode(
      t,
      [
        ...[join(ROOT, 'scripts/flash-gauntlet.mts'), '--mode', 'live', '--json'],
        ...['--cases', 'csv-export-cross-tenant', '--kovo-cli', cli],
        ...['--data-dir', await operatorDataDir(), '--out-dir', outDir],
      ],
      process.env,
    )
    assert.equal(readFileSync(seen, 'utf8'), 'true\ntrue\n', r.stderr)
  })

  test('kovo scan stops before any run when a container publishes the declared origin', async t => {
    const { origin, port } = await hostProcess(t)
    const shim = dockerShim(t, webAt(port))
    const dir = scratchDir()
    const admission = { HOME: join(dir, 'home'), KOVO_STATE_DIR: join(dir, 'state') }
    admitTestRepos(admission)
    const r = await runNode(
      t,
      [
        ...[
          '--disable-proto=delete',
          '--enable-experimental-regexp-engine-on-excessive-backtracks',
        ],
        ...['--regexp-backtracks-before-fallback=10000', join(ROOT, 'scripts/cli.ts')],
        ...['scan', '--origin', origin, '--repo', makeTestRepo(t)],
        ...['--output-dir', join(dir, 'out')],
      ],
      {
        ...shim.env,
        ...{ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_DATA_DIR: await operatorDataDir() },
        ...{ ...admission, [LAB_HOST_PROCESS_ORIGIN_ENV]: origin },
      },
    )
    assert.equal(r.code, 1, r.stderr)
    assert.match(r.stderr, /declares http:\/\/127\.0\.0\.1:\d+ a host process, but container/)
  })
})

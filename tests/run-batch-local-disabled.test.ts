/**
 * A compute-pool registry that parks `local` (`disabled: true`) is never second-guessed by placement: run-batch's
 * pool planner synthesizes no implicit `local`, the global POOL_FLOOR never floors onto it, the remote -> local
 * re-home (run-batch REMOTE_FALLBACK_LOCAL, pool-exec `--node auto`) fails closed as LOCAL_DISABLED, and the
 * kovo-dispatch retry ladder drops its `local` step. Each path is also pinned with `local` enabled. The CLIs run as
 * real processes against an `ssh` PATH-free shim (KOVO_SSH_BIN) and a temp KOVO_STATE_DIR.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  LOCAL_DISABLED,
  isLocalDisabledRefusal,
  rehomeLeaseToLocal,
} from '../scripts/lib/pool-lease-rehome.mts'
import { probeFixture, IDLE_PROBE, HALF_LOADED_PROBE } from './helpers/pool-probe-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const script = (rel: string): string => join(REPO_ROOT, 'scripts', rel)
const load = async <T>(rel: string): Promise<T> =>
  (await import(pathToFileURL(script(rel)).href)) as T

type Node = Record<string, unknown> & { name: string }
type Planner = {
  localNode(): Node | null
  localDisabled(): boolean
  refusal(job: Record<string, unknown>): string | null
  state(jobs: Array<Record<string, unknown>>): Promise<{ nodes: Node[] }>
  view(state: { nodes: Node[] }, job: Record<string, unknown>): Node[]
}
const rb = await load<{
  createPoolPlanner(opts: object, mode: string, deps: object): Planner
  POOL_UNAVAILABLE_EXIT_CODE: number
}>('run-batch.mjs')
const { createInflightLedger } = await load<{
  createInflightLedger(deps: object): {
    place(job: object, o: { nodes: Node[] }): { decision: Record<string, unknown> }
  }
}>('lib/run-batch-leases.mjs')
const { createMemoryLeaseStore } = await load<{ createMemoryLeaseStore(): unknown }>(
  'lib/pool-leases.mjs',
)
const { retryPlacementLadder } = await load<{
  retryPlacementLadder(o: object): Array<{ pool: string; nodes: string[] }>
}>('lib/kovo-dispatch-helpers.mjs')
const { REMOTE_UNREACHABLE_EXIT_CODE } = await load<{ REMOTE_UNREACHABLE_EXIT_CODE: number }>(
  'pool-scheduler.mjs',
)

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rb-local-disabled-')))
  roots.push(d)
  return d
}

const GB = 1024 * 1024
const probed = (n: Node, o: Record<string, unknown> = {}): Node => ({
  interactive: !!n.local,
  online: true,
  load1: 0,
  load5: 0,
  nproc: 32,
  memTotalKb: 92 * GB,
  memAvailKb: 80 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: null,
  ...n,
  ...o,
})
const REMOTES: Node[] = [
  { name: 'kovo-worker-1', host: 'kovo-worker-1' },
  { name: 'kovo-worker-2', host: 'kovo-worker-2' },
]
const remoteJob = { name: 'r', remoteCmd: 'true' }
const localJob = { name: 'l', cmd: 'true' }

async function planner(mode: string, localDisabled: boolean) {
  const p = rb.createPoolPlanner({}, mode, {
    poolNodes: REMOTES,
    probePool: async (nodes: Node[]) => ({ probedAt: 0, nodes: nodes.map(n => probed(n)) }),
    localDisabled: async () => localDisabled,
  })
  const state = await p.state([remoteJob, localJob])
  const names = (job: object) => p.view(state, job as Record<string, unknown>).map(n => n.name)
  return { p, names }
}

describe('run-batch pool planner', () => {
  it('local disabled: no implicit local node; auto offers only remotes; local-only jobs are refused', async () => {
    const { p, names } = await planner('auto', true)
    assert.equal(p.localNode(), null)
    assert.equal(p.localDisabled(), true)
    assert.deepEqual(names(remoteJob), ['kovo-worker-1', 'kovo-worker-2'])
    assert.deepEqual(names(localJob), [])
    assert.equal(p.refusal(localJob), LOCAL_DISABLED)
    assert.equal(p.refusal(remoteJob), null)
  })

  it('local enabled: the implicit local node leads the auto view', async () => {
    const { p, names } = await planner('auto', false)
    assert.equal(p.localNode()?.name, 'local')
    assert.deepEqual(names(remoteJob), ['local', 'kovo-worker-1', 'kovo-worker-2'])
    assert.deepEqual(names(localJob), ['local'])
    assert.equal(p.refusal(localJob), null)
  })

  it('--pool local is the explicit operator override; the local gate is never read before state()', async () => {
    const { p, names } = await planner('local', true)
    assert.deepEqual(names(remoteJob), ['local'])
    assert.equal(p.refusal(localJob), null)
    const cold = rb.createPoolPlanner({}, 'auto', {
      poolNodes: REMOTES,
      probePool: async () => ({ nodes: [] }),
      localDisabled: async () => true,
    })
    assert.throws(() => cold.localNode(), /before state\(\) resolved it/)
  })
})

describe('POOL_FLOOR on a saturated local node', () => {
  const saturatedLocal = probed({ name: 'local', local: true }, { load1: 64, load5: 64 })
  const place = (localDisabled: boolean) =>
    createInflightLedger({
      store: createMemoryLeaseStore(),
      localDisabled: () => localDisabled,
    }).place({ name: 'cw', kind: 'coding-worker' }, { nodes: [saturatedLocal] }).decision

  it('local disabled: the capacity wait stands (never admitted at 0% headroom)', () => {
    const d = place(true)
    assert.equal(d.action, 'wait')
    assert.equal(d.floor, undefined)
  })

  it('local enabled: the idle-pool floor admits the job onto local', () => {
    const d = place(false)
    assert.equal(d.action, 'place')
    assert.equal(d.node, 'local')
    assert.equal(d.floor, true)
  })
})

describe('remote -> local re-home', () => {
  it('local disabled: releases the dead lease, never places locally, returns LOCAL_DISABLED', async () => {
    const order: string[] = []
    const sync = rehomeLeaseToLocal({
      release: () => void order.push('release'),
      placeLocal: () => (order.push('place'), 'lease'),
      localDisabled: true,
    })
    assert.ok(isLocalDisabledRefusal(sync))
    const async = await rehomeLeaseToLocal({
      release: async () => void order.push('release-async'),
      placeLocal: () => (order.push('place-async'), 'lease'),
      localDisabled: true,
    })
    assert.equal(isLocalDisabledRefusal(async) && async.reason, LOCAL_DISABLED)
    assert.deepEqual(order, ['release', 'release-async'])
  })

  it('local enabled: places after the release', () => {
    const r = rehomeLeaseToLocal({
      release: () => 0,
      placeLocal: () => 'lease',
      localDisabled: false,
    })
    assert.equal(r, 'lease')
  })
})

describe('kovo-dispatch retry ladder', () => {
  const registry = [{ name: 'local', local: true, interactive: true }, ...REMOTES]
  it('local disabled: no local step, even for pool local', () => {
    const ladder = (pool: string, node: string) =>
      retryPlacementLadder({ node, pool, registry: REMOTES, localDisabled: true })
    assert.deepEqual(ladder('auto', 'kovo-worker-1'), [
      { pool: 'remote', nodes: ['kovo-worker-2'] },
    ])
    assert.deepEqual(ladder('local', 'local'), [])
  })
  it('local enabled: local stays the last step; a missing flag is a TypeError', () => {
    assert.deepEqual(
      retryPlacementLadder({ node: 'kovo-worker-1', pool: 'auto', registry, localDisabled: false }),
      [
        { pool: 'remote', nodes: ['kovo-worker-2'] },
        { pool: 'local', nodes: ['local'] },
      ],
    )
    assert.throws(() => retryPlacementLadder({ node: 'x', pool: 'auto', registry }), TypeError)
  })
})

// ---- real processes ----

const SSH_ARG_LOOP =
  'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
const registryText = (localDisabled: boolean) =>
  JSON.stringify([
    { name: 'local', ...(localDisabled ? { disabled: true } : {}) },
    { name: 'kovo-worker-1' },
  ])

function fixture(localDisabled: boolean) {
  const root = tmp()
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
  git('config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const sshLog = join(root, 'ssh.log')
  const ssh = join(root, 'ssh')
  writeFileSync(
    ssh,
    `#!/usr/bin/env bash\n${SSH_ARG_LOOP}\nhost="$1"; shift\n` +
      `echo "job:$host" >>${JSON.stringify(sshLog)}; echo "ssh: connect to host $host: refused" >&2; exit 255\n`,
  )
  chmodSync(ssh, 0o755)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    CI: '',
    KOVO_COMPUTE_POOL: registryText(localDisabled),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({
      local: HALF_LOADED_PROBE,
      'kovo-worker-1': IDLE_PROBE,
    }),
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: ssh,
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_POOL_LEASES_PATH: join(root, 'state', 'pool-leases.json'),
    KOVO_TMPDIR: join(root, 'scratch'),
  }
  for (const k of ['NODE_TEST_CONTEXT', 'KOVO_POOL_OFF', 'KOVO_POOL_LEASES_OFF', 'KOVO_RUN_TAG'])
    delete env[k]
  return { root, repo, env, sshLog }
}

describe('pool-exec --node auto (real process)', () => {
  const run = (localDisabled: boolean) => {
    const f = fixture(localDisabled)
    const r = spawnSync(
      process.execPath,
      [
        script('pool-exec.mjs'),
        '--job',
        'generic',
        '--repo',
        f.repo,
        '--node',
        'auto',
        '--no-daemon',
        '--no-dirty',
        '--',
        'echo RAN_LOCALLY',
      ],
      { cwd: f.repo, encoding: 'utf8', timeout: 20_000, env: f.env },
    )
    return { ...f, r }
  }

  it('local disabled: the unreachable remote fails closed as LOCAL_DISABLED; nothing runs locally', () => {
    const { r, sshLog } = run(true)
    assert.equal(r.status, REMOTE_UNREACHABLE_EXIT_CODE, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stderr, /remote kovo-worker-1 unreachable .*refused \(LOCAL_DISABLED\)/)
    assert.doesNotMatch(r.stdout, /RAN_LOCALLY/)
    assert.equal(readFileSync(sshLog, 'utf8').trim(), 'job:kovo-worker-1')
  })

  it('local enabled: the unreachable remote falls back to local', () => {
    const { r } = run(false)
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stderr, /remote kovo-worker-1 unreachable .*falling back to local/)
    assert.match(r.stdout, /RAN_LOCALLY/)
  })
})

describe('run-batch --pool auto (real process)', () => {
  const run = (localDisabled: boolean) => {
    const f = fixture(localDisabled)
    const r = spawnSync(
      process.execPath,
      [
        script('run-batch.mjs'),
        '--job',
        'plain=echo RAN_LOCALLY',
        '--pool',
        'auto',
        '--log-dir',
        join(f.root, 'logs'),
      ],
      { cwd: f.repo, encoding: 'utf8', timeout: 20_000, env: f.env },
    )
    return r
  }

  it('local disabled: a local-only job is refused as LOCAL_DISABLED, never recreated on local', () => {
    const r = run(true)
    assert.equal(r.status, rb.POOL_UNAVAILABLE_EXIT_CODE, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stdout, /LOCAL_DISABLED/)
  })

  it('local enabled: the same job runs on local', () => {
    const r = run(false)
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  })
})

describe('run-batch REMOTE_FALLBACK_LOCAL (real remote-bundle dispatch over an ssh shim)', () => {
  const run = async (localDisabled: boolean) => {
    const f = fixture(localDisabled)
    const err: string[] = []
    const batch = (
      await load<{
        runBatch(
          o: object,
          d: object,
        ): Promise<{ exitCode: number; jobs: Array<Record<string, unknown>> }>
      }>('run-batch.mjs')
    ).runBatch
    const res = await batch(
      {
        jobs: [
          {
            name: 'cw',
            cmd: 'echo RAN_LOCALLY',
            kind: 'coding-worker',
            repoDir: f.repo,
            remoteBranch: 'agents/local-disabled-1',
            remoteRepoDir: '~/guardian-lab/repo',
          },
        ],
        maxParallel: Infinity,
        logDir: join(f.root, 'logs'),
        pool: 'auto',
      },
      {
        env: { ...f.env, CI: 'true' },
        stdout: { write: () => true },
        stderr: { write: (s: string | Buffer) => err.push(String(s)) },
        poolNodes: [REMOTES[0]],
        probePool: async (nodes: Node[]) => ({
          probedAt: Date.now(),
          nodes: nodes.map(n => probed(n)),
        }),
        poolPollMs: 20,
        localDisabled: async () => localDisabled,
      },
    )
    return { job: res.jobs[0], err: err.join('') }
  }

  it('local disabled: the lost remote is never re-homed onto local (REMOTE_FALLBACK_REFUSED, infra exit)', async () => {
    const { job, err } = await run(true)
    assert.match(err, /REMOTE_FALLBACK_REFUSED job=cw host=kovo-worker-1 reason=LOCAL_DISABLED/)
    assert.doesNotMatch(err, /REMOTE_FALLBACK_LOCAL/)
    assert.equal(job.exit, REMOTE_UNREACHABLE_EXIT_CODE)
    assert.notEqual(job.node, 'local')
  })

  it('local enabled: the job is re-homed onto local and runs there', async () => {
    const { job, err } = await run(false)
    assert.match(err, /REMOTE_FALLBACK_LOCAL job=cw host=kovo-worker-1/)
    assert.equal(job.node, 'local', err)
    assert.equal(job.exit, 0, err)
  })
})

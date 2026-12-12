/**
 * Merge-train tickets carry their landing options (`landing: { push, remoteGate, syncWarmFarm }`): the consumer
 * lands each ticket as its producer asked, even when a standing `merge-queue-daemon --daemon` consumer (not the
 * waiter's own sweep) runs the batch, and one cycle never mixes incompatible landings (LANDING_SPLIT).
 * Hermetic: temp git repo + bare origin, real merge-queue-daemon.mjs / merge-train-land.mts processes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  DEFAULT_LANDING,
  createCycleLanding,
  ticketLanding,
  withCycleLanding,
} from '../scripts/lib/merge-batch-ticket-landing.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import {
  liveStandingConsumer,
  standingConsumerPath,
} from '../scripts/lib/merge-train-standing-consumer.mts'

const scripts = fileURLToPath(new URL('../scripts/', import.meta.url))
const { enqueueBranch } = await import(
  pathToFileURL(join(scripts, 'lib', 'merge-train-queue.mjs')).href
)
const NO_PUSH_LOCAL = { push: 'no-push', remoteGate: 'local', syncWarmFarm: false } as const
/**
 * Hang guard for the real merge-train subprocesses below (two full landings: preflight + kernel review + gate +
 * push, plus the waiter's 2s ticket re-read). It only bounds a hang: correctness is asserted on queue/git state,
 * never on latency, because that work takes ~2-6s idle and several times longer on a contended merge gate.
 */
const LIVENESS_MS = 45_000
const TEST_TIMEOUT_MS = 2 * LIVENESS_MS

test('ticketLanding: legacy tickets are defaults, malformed landings throw', () => {
  assert.deepEqual(ticketLanding(undefined), DEFAULT_LANDING)
  assert.deepEqual(ticketLanding(NO_PUSH_LOCAL), NO_PUSH_LOCAL)
  assert.throws(() => ticketLanding({ ...NO_PUSH_LOCAL, push: 'maybe' }), /landing\.push/)
  assert.throws(
    () => ticketLanding({ ...NO_PUSH_LOCAL, remoteGate: 'host1' }),
    /landing\.remoteGate/,
  )
  assert.throws(() => ticketLanding({ push: 'push', remoteGate: 'auto' }), /syncWarmFarm/)
})

test('cycle landing: first claim fixes it, incompatible claims are released, passes get resolved options', async () => {
  const lines: string[] = []
  const consumer = { push: true, remoteGate: 'auto', syncWarmFarm: false }
  const claims = [
    { branch: 'a', sha: 'a'.repeat(40), landing: NO_PUSH_LOCAL },
    { branch: 'b', sha: 'b'.repeat(40), landing: undefined },
    { branch: 'c', sha: 'c'.repeat(40), landing: { ...NO_PUSH_LOCAL } },
  ]
  const released: string[] = []
  const passes: Record<string, unknown>[] = []
  const landing = createCycleLanding(consumer, l => lines.push(l))
  assert.throws(() => landing.resolved(), /before any ticket was claimed/)
  const io = withCycleLanding(
    {
      runMergeBatch: async (po: Record<string, unknown>, _pd: Record<string, unknown>) => (
        passes.push(po),
        {}
      ),
      queue: {
        dequeueReadyBatch: (_qo: Record<string, unknown>) => claims,
        releaseClaims: (c: readonly { branch: string }[], _qo: Record<string, unknown>) =>
          released.push(...c.map(x => x.branch)),
      },
    },
    landing,
  )
  assert.deepEqual(
    io.queue.dequeueReadyBatch({}).map(c => c.branch),
    ['a', 'c'],
  )
  assert.deepEqual(released, ['b'])
  io.queue.dequeueReadyBatch({}) // a speculative re-claim of the same deferred ticket logs once per cycle
  assert.equal(lines.filter(l => l.startsWith('LANDING_SPLIT')).length, 1)
  assert.match(
    lines[0],
    /cycle=push=no-push,remote-gate=local.* deferred=b\(push=default,remote-gate=auto/,
  )
  await io.runMergeBatch({ branches: ['a', 'c'] }, {})
  assert.deepEqual(passes[0], {
    branches: ['a', 'c'],
    push: false,
    remoteGate: 'off',
    syncWarmFarm: false,
  })
  // Defaults defer to the consumer; a consumer-wide `off` placement stays off for an `auto` ticket.
  const dflt = createCycleLanding({ push: true, remoteGate: 'off', syncWarmFarm: true }, () => {})
  dflt.claim([claims[1]], () => {})
  assert.deepEqual(dflt.resolved(), { push: true, remoteGate: 'off', syncWarmFarm: true })
  assert.throws(
    () =>
      createCycleLanding(consumer, () => {}).claim([{ ...claims[0], landing: 7 }], c =>
        released.push(...c.map(x => x.branch)),
      ),
    /landing must be an object/,
  )
  assert.equal(released.at(-1), 'a', 'a malformed batch is released before the throw')
})

test('enqueueBranch records landing; a landing-less re-enqueue keeps it', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mt-landing-q-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'q.json')
  const sha = 'd'.repeat(40)
  assert.deepEqual(enqueueBranch({ branch: 'x', sha }, { file }).landing, DEFAULT_LANDING)
  enqueueBranch({ branch: 'x', sha, landing: NO_PUSH_LOCAL }, { file })
  assert.deepEqual(enqueueBranch({ branch: 'x', sha }, { file }).landing, NO_PUSH_LOCAL)
  assert.deepEqual(
    enqueueBranch({ branch: 'x', sha: 'e'.repeat(40) }, { file }).landing,
    NO_PUSH_LOCAL,
  )
  assert.throws(
    () => enqueueBranch({ branch: 'y', sha, landing: { push: 'x' } }, { file }),
    /landing\.push/,
  )
})

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-mt-landing-'))
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 50, retryDelay: 100 }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const origin = join(root, 'origin.git')
  mkdirSync(repo)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    GIT_AUTHOR_NAME: 'train-test',
    GIT_AUTHOR_EMAIL: 'train@test.local',
    GIT_COMMITTER_NAME: 'train-test',
    GIT_COMMITTER_EMAIL: 'train@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_POOL_OFF: '1',
    KOVO_MERGE_COALESCE_MS: '0',
    KOVO_MERGE_REMOTE_GATE: 'local',
    KOVO_NO_OPUS_REVIEW: '1',
  }
  const git = (args: string[], input?: string, cwd = repo) => {
    const r = spawnSync('git', args, { cwd, env, input, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git(['init', '-q', '-b', 'main'])
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'worker-gate.sh'), 'set -eu\ntrue\n')
  writeFileSync(
    join(repo, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ version: 1, files: ['src/server/kernel/listed.ts'] }),
  )
  git(['add', '-A'])
  const base = git(['commit-tree', git(['write-tree']), '-m', 'base'])
  git(['update-ref', 'refs/heads/main', base])
  git(['init', '-q', '--bare', origin], undefined, root)
  git(['remote', 'add', 'origin', origin])
  git(['push', '-q', 'origin', 'main'])
  const branch = (name: string) => {
    git(['read-tree', base])
    const blob = git(['hash-object', '-w', '--stdin'], `export const ${name} = true\n`)
    git(['update-index', '--add', '--cacheinfo', `100644,${blob},src/waves/${name}.ts`])
    const sha = git(['commit-tree', git(['write-tree']), '-p', base, '-m', name])
    git(['update-ref', `refs/heads/agents/${name}`, sha])
    git(['read-tree', base])
    return sha
  }
  const cliEnqueue = (name: string) => {
    const r = spawnSync(
      process.execPath,
      [
        join(scripts, 'lib', 'merge-train-queue.mjs'),
        'enqueue',
        '--branch',
        `agents/${name}`,
        '--skip-check',
      ],
      { cwd: repo, env, encoding: 'utf8' },
    )
    assert.equal(r.status, 0, r.stderr)
  }
  const files = (ref: string, cwd = repo) =>
    git(['ls-tree', '-r', '--name-only', ref, 'src/waves'], undefined, cwd)
  const queueFile = join(state, 'merge-train-queue.json')
  const entry = (name: string) =>
    (
      (existsSync(queueFile) ? JSON.parse(readFileSync(queueFile, 'utf8')) : { entries: [] })
        .entries as {
        branch: string
        state: string
        landing: unknown
      }[]
    ).find(e => e.branch === `agents/${name}`)
  return { root, repo, state, env, git, branch, cliEnqueue, files, entry, origin }
}

test(
  'standing consumer: a KOVO_MERGE_NO_PUSH + --remote-gate local ticket lands unpushed on a local gate; a default ticket still pushes',
  { timeout: TEST_TIMEOUT_MS },
  async t => {
    const f = fixture(t)
    const { child: daemon } = spawnDisposable(
      t,
      process.execPath,
      [join(scripts, 'merge-queue-daemon.mjs'), '--daemon'],
      {
        cwd: f.repo,
        env: { ...f.env, KOVO_MERGE_REMOTE_GATE: 'auto', KOVO_MERGE_GATE_PLACE_WAIT_SEC: '0' },
        stdio: ['ignore', 'ignore', 'pipe'],
      },
    )
    let daemonErr = ''
    daemon.stderr!.setEncoding('utf8').on('data', c => (daemonErr += c))
    const closed = once(daemon, 'exit')
    const standing = standingConsumerPath(f.state)
    const registered = performance.now() + LIVENESS_MS
    while (liveStandingConsumer(standing)?.pid !== daemon.pid) {
      assert.ok(
        daemon.exitCode === null && performance.now() < registered,
        `daemon never registered: ${daemonErr}`,
      )
      await delay(20)
    }
    f.branch('quiet')
    const { child: lander } = spawnDisposable(
      t,
      process.execPath,
      [
        join(scripts, 'lib', 'merge-train-land.mts'),
        'agents/quiet',
        '--remote-gate',
        'local',
        '--json',
      ],
      {
        cwd: f.repo,
        env: { ...f.env, KOVO_MERGE_NO_PUSH: '1' },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    const land = { stdout: '', stderr: '' }
    lander.stdout!.setEncoding('utf8').on('data', c => (land.stdout += c))
    lander.stderr!.setEncoding('utf8').on('data', c => (land.stderr += c))
    const landTimer = setTimeout(() => lander.kill('SIGKILL'), LIVENESS_MS)
    t.after(() => clearTimeout(landTimer))
    const landed = once(lander, 'close')
    const until = async (what: string, ok: () => boolean) => {
      const deadline = performance.now() + LIVENESS_MS
      while (!ok()) {
        const live = daemon.exitCode === null && performance.now() < deadline
        assert.ok(live, `${what} (daemon exit=${daemon.exitCode}): ${land.stderr}\n${daemonErr}`)
        await delay(25)
      }
    }
    // The waiter re-reads its ticket every 2s: assert on the queue now, on the waiter's verdict at the end.
    await until('no-push ticket never landed', () => f.entry('quiet')?.state === 'landed')
    assert.deepEqual(f.entry('quiet')?.landing, NO_PUSH_LOCAL)
    assert.equal(f.files('main'), 'src/waves/quiet.ts')
    assert.equal(f.files('main', f.origin), '', 'no-push ticket: origin/main untouched')
    const placements = () =>
      readdirSync(join(f.state, 'merge-logs'))
        .filter(n => n.endsWith('.log'))
        .map(n => readFileSync(join(f.state, 'merge-logs', n), 'utf8').split('\n')[0])
    const gateOff = (l: string) => /GATE_PLACEMENT.*reason=remote_gate_off/.test(l)
    assert.deepEqual(
      placements().map(gateOff),
      [true],
      `consumer default auto, ticket local: ${placements()}`,
    )

    f.branch('loud')
    f.cliEnqueue('loud')
    assert.deepEqual(f.entry('loud')?.landing, DEFAULT_LANDING)
    await until('default ticket never landed', () => f.entry('loud')?.state === 'landed')
    assert.equal(
      f.files('main', f.origin),
      'src/waves/loud.ts\nsrc/waves/quiet.ts',
      'default ticket pushed',
    )
    assert.deepEqual(
      placements().map(gateOff).sort(),
      [false, true],
      `the default ticket keeps the consumer's auto placement: ${placements()}`,
    )
    const [status] = (await landed) as [number]
    assert.equal(status, 0, `${land.stdout}\n${land.stderr}`)
    assert.match(land.stdout, /"status":"MERGED"/)
    assert.match(
      land.stderr,
      /sweeps driven by standing consumer/,
      'the standing consumer, not a kicked sweep, landed it',
    )
    daemon.kill('SIGTERM')
    await closed
  },
)

test(
  'one queue, mixed landings: the cycle splits; the default ticket pushes, the no-push ticket does not',
  { timeout: TEST_TIMEOUT_MS },
  t => {
    const f = fixture(t)
    const file = join(f.state, 'merge-train-queue.json')
    enqueueBranch({ branch: 'agents/loud', sha: f.branch('loud') }, { file })
    enqueueBranch(
      { branch: 'agents/quiet', sha: f.branch('quiet'), landing: NO_PUSH_LOCAL },
      { file },
    )
    const r = spawnSync(
      process.execPath,
      [join(scripts, 'merge-queue-daemon.mjs'), '--once', '--json'],
      {
        cwd: f.repo,
        env: f.env,
        encoding: 'utf8',
        timeout: LIVENESS_MS,
      },
    )
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}\n${readFileSync(file, 'utf8')}`)
    assert.match(
      r.stderr,
      /LANDING_SPLIT cycle=push=default.* deferred=agents\/quiet\(push=no-push,remote-gate=local/,
    )
    assert.equal(f.entry('loud')?.state, 'landed')
    assert.equal(f.entry('quiet')?.state, 'landed')
    assert.equal(f.files('main'), 'src/waves/loud.ts\nsrc/waves/quiet.ts')
    assert.equal(
      f.files('main', f.origin),
      'src/waves/loud.ts',
      'only the default ticket landing was pushed',
    )
  },
)

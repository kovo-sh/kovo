/**
 * A container test that gives no pass is settled by the members whose own change runs one (merge-batch-settle-red.mts):
 * they gate together on the main the batch started from, and land or fail before the rest gates once and lands. So a
 * member of the rest that breaks the container suite unseen is never blamed on them. A critical lead gates alone at
 * once, as in every red batch; a batch that no container change explains splits in halves.
 *
 * Real `runMergeBatch` on a real git repo. The landing checks are the real ones (`run_docker_fidelity`, a `docker` shim
 * on PATH) where a suite fails; a suite without a verdict is the landing check's own answer, given directly.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import type {
  LandingCheckRequest,
  LandingCheckResult,
} from '../scripts/lib/merge-batch-landing.mts'
import type { GateRequest } from '../scripts/lib/merge-train-speculative.mts'
import { fakeBashTool } from './helpers/fake-tool.ts'

const mb = await import(new URL('../scripts/merge-batch.mjs', import.meta.url).href)
const tmp = mkdtempSync(join(tmpdir(), 'kovo-container-member-'))
const bin = join(tmp, 'bin')
mkdirSync(bin)
fakeBashTool(join(bin, 'docker'), 'exit 0\n')
const saved = { PATH: process.env.PATH, KOVO_TMPDIR: process.env.KOVO_TMPDIR }
process.env.PATH = `${bin}:${saved.PATH}`
process.env.KOVO_TMPDIR = join(tmp, 'kovo-tmp')
mkdirSync(process.env.KOVO_TMPDIR)
after(() => {
  process.env.PATH = saved.PATH
  if (saved.KOVO_TMPDIR === undefined) delete process.env.KOVO_TMPDIR
  else process.env.KOVO_TMPDIR = saved.KOVO_TMPDIR
  rmSync(tmp, { recursive: true, force: true })
})

const SUITE = 'tests/lab-x-docker.test.ts'
const TAG = '/**\n * @landing-docker-images postgres:16-alpine\n */\n'
/** A suite that reads files of the merged tree, as a real one imports shared source; red where `condition` holds. */
const readingSuite = (condition: string) =>
  TAG +
  "import { existsSync, readFileSync } from 'node:fs'\n" +
  "const has = (f: string) => existsSync(new URL('../' + f, import.meta.url))\n" +
  "const read = (f: string) => readFileSync(new URL('../' + f, import.meta.url), 'utf8')\n" +
  // Like the real suites: it tests something only where a landing check asks.
  `if (process.env.KOVO_REQUIRE_DOCKER_TESTS === '1' && (${condition})) process.exitCode = 1\n`
/** Shared source the suite reads, outside the paths that run it. */
const SHARED = 'src/shared/format.ts'
const PG = 'src/server/runtime/lab/lab-fork-pg-server.ts'
const MYSQL = 'src/server/runtime/lab/lab-fork-mysql-server.ts'
/** The one file a member changes, where its name does not say it (`batch`). */
const CHANGES: Readonly<Record<string, readonly [path: string, text: string]>> = {
  bad: [SUITE, `${TAG}process.exitCode = 1\n`],
  fine: ['docker-compose.yml', 'x\n'], // the boundary suite is about it, the lab suite is not
  sound: [PG, 'x\n'],
  breaker: [SHARED, 'broken\n'],
  c1: [PG, 'x\n'],
  c2: [MYSQL, 'x\n'],
}
const SHARED_BROKEN = `read('${SHARED}') === 'broken\\n'`
const PLAIN = ['p1', 'p2', 'p3', 'p4', 'p5', 'p6', 'p7']
type Check = (req: LandingCheckRequest) => Promise<LandingCheckResult>

function sh(cmd: string, cwd: string): string {
  const r = spawnSync('bash', ['-c', cmd], { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

/**
 * Lands `members` as one batch whose gates all pass. `p*` change a file of their own; `bad` breaks the container suite;
 * `fine`, `sound`, `c1` and `c2` change a path that runs it; `breaker` changes shared source the suite may read (`suite`).
 */
async function batch(
  t: TestContext,
  members: readonly string[],
  opts: {
    readonly priorities?: Record<string, string>
    readonly check?: Check
    readonly suite?: string
  } = {},
) {
  const dir = mkdtempSync(join(tmp, 'batch-'))
  const [repo, stateDir] = [join(dir, 'repo'), join(dir, 'state')]
  const g = 'git -c user.email=t@t -c user.name=t -c commit.gpgsign=false'
  const write = (file: string, text: string) => {
    mkdirSync(join(repo, file, '..'), { recursive: true })
    writeFileSync(join(repo, file), text)
  }
  write('scripts/kernel-manifest.json', '{"files":[]}\n')
  write(SHARED, 'good\n')
  write(SUITE, opts.suite ?? `${TAG}process.exitCode = 0\n`)
  sh(`git init -q -b main && ${g} add -A && ${g} commit -qm base`, repo)
  for (const m of members) {
    sh(`git checkout -qb agents/${m} main`, repo)
    write(...(CHANGES[m] ?? [`docs/${m}.md`, 'x\n']))
    sh(`${g} add -A && ${g} commit -qm ${m}`, repo)
  }
  sh('git checkout -q main', repo)
  let stderr = ''
  t.mock.method(process.stderr, 'write', (chunk: string | Uint8Array) => {
    stderr += Buffer.from(chunk).toString('utf8')
    return true
  })
  const gates: string[] = []
  const branches = members.map(m => `agents/${m}`)
  const priorities = Object.fromEntries(
    Object.entries(opts.priorities ?? {}).map(([m, p]) => [`agents/${m}`, p]),
  )
  const s = await mb
    .runMergeBatch(
      { repo, branches, base: 'main', stateDir, priorities, remoteGate: 'off', opusReview: false },
      {
        gate: async (req: GateRequest) => {
          gates.push(req.branches.map(b => b.replace('agents/', '')).join())
          req.onStarted?.()
          return { ok: true }
        },
        kernelReview: () => ({ kind: 'pass', ok: true, note: '' }),
        rerunOnBase: async () => ({ kind: 'conclusive', value: {} }), // green on the base
        flakyDispatch: { env: { KOVO_FLAKY_AUTODISPATCH: '0' } },
        skipSync: true,
        ...(opts.check ? { landingChecks: opts.check } : {}),
      },
    )
    .finally(() => t.mock.restoreAll())
  const status = Object.fromEntries(
    s.results.map((r: { branch: string; status: string }) => [
      r.branch.replace('agents/', ''),
      r.status,
    ]),
  )
  return { gates, status, stderr, landings: s.landings as number }
}
const merged = (members: readonly string[]) => Object.fromEntries(members.map(m => [m, 'MERGED']))

test('one broken container change among eight: it fails alone, then seven land on one gate', async t => {
  const members = ['p1', 'p2', 'bad', ...PLAIN.slice(2)]
  const r = await batch(t, members)
  assert.deepEqual(r.status, { ...merged(PLAIN), bad: 'GATE_FAILED' }, r.stderr)
  assert.deepEqual(r.gates, [members.join(), 'bad', PLAIN.join()], r.stderr)
  assert.equal(r.landings, 1)
})

test('two container changes gate together first, then apart: the sound one lands, the broken one fails', async t => {
  const members = ['bad', 'p1', 'fine', 'p2', 'p3']
  const r = await batch(t, members)
  assert.deepEqual(
    r.status,
    { ...merged(['p1', 'fine', 'p2', 'p3']), bad: 'GATE_FAILED' },
    r.stderr,
  )
  assert.match(r.stderr, /^CONTAINER_EJECT batch=5 branches=agents\/bad,agents\/fine$/m)
  assert.deepEqual(r.gates, [members.join(), 'bad,fine', 'bad', 'fine', 'p1,p2,p3'], r.stderr)
})

test('two sound container changes beside a plain one that breaks their suite land on one gate', async t => {
  const members = ['breaker', 'c1', 'p1', 'c2']
  const r = await batch(t, members, { suite: readingSuite(SHARED_BROKEN) })
  assert.deepEqual(r.status, merged(members), r.stderr)
  assert.deepEqual(r.gates, [members.join(), 'c1,c2', 'breaker,p1'], r.stderr)
})

test('a sound container change, oldest in the batch, lands when a later plain change breaks its suite', async t => {
  const members = ['sound', 'breaker', 'p1', 'p2']
  const r = await batch(t, members, { suite: readingSuite(SHARED_BROKEN) })
  assert.deepEqual(r.status, merged(members), r.stderr)
  assert.deepEqual(r.gates, [members.join(), 'sound', 'breaker,p1,p2'], r.stderr)
})

test('a critical container change lands before the rider that breaks its suite gates', async t => {
  const members = ['breaker', 'p1', 'sound']
  const suite = readingSuite(SHARED_BROKEN)
  const r = await batch(t, members, { suite, priorities: { sound: 'critical' } })
  assert.deepEqual(r.status, merged(members), r.stderr)
  assert.deepEqual(r.gates.slice(1), ['sound', 'breaker,p1'], r.stderr)
})

test('two container changes that fail only together: the first lands, the second is refused, the rest lands', async t => {
  const members = ['c1', 'p1', 'c2', 'p2']
  const r = await batch(t, members, { suite: readingSuite(`has('${PG}') && has('${MYSQL}')`) })
  const ends = [r.status.c1, r.status.c2].toSorted()
  assert.deepEqual(ends, ['GATE_FAILED', 'MERGED'], r.stderr)
  assert.deepEqual([r.status.p1, r.status.p2], ['MERGED', 'MERGED'], r.stderr)
  assert.equal(r.gates[1], 'c1,c2')
  assert.equal(r.gates.at(-1), 'p1,p2', 'the rest gates once, after both are settled')
  assert.equal(r.gates.filter(g => /p\d/.test(g)).length, 2, r.gates.join(' | '))
})

test('a container test without a verdict holds only its owner back', async t => {
  const check: Check = async ({ refs }) =>
    refs.includes('agents/fine')
      ? { ok: false, fault: 'infra', reason: 'landing checks: no verdict', logPath: '' }
      : { ok: true, reason: '' }
  const r = await batch(t, ['p1', 'p2', 'p3', 'fine'], { check })
  const landed = merged(['p1', 'p2', 'p3'])
  assert.deepEqual(r.status, { ...landed, fine: 'GATE_UNAVAILABLE' }, r.stderr)
  assert.deepEqual(r.gates, ['p1,p2,p3,fine', 'fine', 'p1,p2,p3'], r.stderr)
})

for (const [lead, gates] of [
  ['p1', ['p1', 'p2,p3', 'bad']],
  ['bad', ['bad', 'p1,p2,p3']],
] as const)
  test(`a critical lead (${lead}) gates alone at once, the riders without a container change together`, async t => {
    const members = ['bad', 'p1', 'p2', 'p3']
    const r = await batch(t, members, { priorities: { [lead]: 'critical' } })
    assert.deepEqual(r.status, { ...merged(members.slice(1)), bad: 'GATE_FAILED' }, r.stderr)
    // A group whose base moved under it gates again: each group is counted once here.
    assert.deepEqual(new Set(r.gates.slice(1)), new Set(gates), r.stderr)
    assert.equal(r.gates[1], lead)
  })

test('no container change in the batch, or nothing else: it splits in halves as before', async t => {
  const refused: Check = async ({ refs }) =>
    refs.length > 1
      ? { ok: false, fault: 'infra', reason: 'landing checks: Layer 1', logPath: '' }
      : { ok: true, reason: '' }
  for (const members of [
    ['p1', 'p2', 'p3'],
    ['bad', 'fine'],
  ]) {
    const r = await batch(t, members, { check: refused })
    assert.deepEqual(r.status, merged(members), r.stderr)
    assert.match(r.stderr, /^BINARY_SPLIT depth=0 /m)
    assert.doesNotMatch(r.stderr, /CONTAINER_EJECT/)
  }
})

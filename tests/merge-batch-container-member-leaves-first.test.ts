/**
 * A container test that gives no pass costs only the members whose own change runs one (merge-batch-settle-red.mts):
 * they leave the batch together, the rest gates once and lands, then each of them settles on a gate of its own. A
 * critical lead gates alone at once, as in every red batch; a batch that no container change explains splits in halves.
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
const PLAIN = ['p1', 'p2', 'p3', 'p4', 'p5', 'p6', 'p7']
type Check = (req: LandingCheckRequest) => Promise<LandingCheckResult>

function sh(cmd: string, cwd: string): string {
  const r = spawnSync('bash', ['-c', cmd], { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

/**
 * Lands `members` as one batch whose gates all pass. `p*` change a file of their own; `bad` breaks the container suite,
 * `fine` changes a path that runs it and breaks nothing.
 */
async function batch(
  t: TestContext,
  members: readonly string[],
  opts: { readonly priorities?: Record<string, string>; readonly check?: Check } = {},
) {
  const dir = mkdtempSync(join(tmp, 'batch-'))
  const [repo, stateDir] = [join(dir, 'repo'), join(dir, 'state')]
  const g = 'git -c user.email=t@t -c user.name=t -c commit.gpgsign=false'
  const write = (file: string, text: string) => {
    mkdirSync(join(repo, file, '..'), { recursive: true })
    writeFileSync(join(repo, file), text)
  }
  write('scripts/kernel-manifest.json', '{"files":[]}\n')
  write(SUITE, `${TAG}process.exitCode = 0\n`)
  sh(`git init -q -b main && ${g} add -A && ${g} commit -qm base`, repo)
  for (const m of members) {
    sh(`git checkout -qb agents/${m} main`, repo)
    if (m === 'bad') write(SUITE, `${TAG}process.exitCode = 1\n`)
    else write(m === 'fine' ? 'src/server/runtime/lab/pg-server.ts' : `docs/${m}.md`, 'x\n')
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

test('one broken container change among eight: seven land together after one more gate', async t => {
  const members = ['p1', 'p2', 'bad', ...PLAIN.slice(2)]
  const r = await batch(t, members)
  assert.deepEqual(r.status, { ...merged(PLAIN), bad: 'GATE_FAILED' }, r.stderr)
  assert.deepEqual(r.gates, [members.join(), PLAIN.join(), 'bad'], r.stderr)
  assert.equal(r.landings, 1)
})

test('two container changes leave together and gate apart: the sound one lands, the broken one fails', async t => {
  const r = await batch(t, ['bad', 'p1', 'fine', 'p2', 'p3'])
  const sound = ['p1', 'fine', 'p2', 'p3']
  assert.deepEqual(r.status, { ...merged(sound), bad: 'GATE_FAILED' }, r.stderr)
  assert.match(r.stderr, /^CONTAINER_EJECT batch=5 branches=agents\/bad,agents\/fine$/m)
  assert.equal(r.gates[1], 'p1,p2,p3')
  assert.ok(
    r.gates.slice(2).every(g => !/p\d/.test(g)),
    `nothing else gates again: ${r.gates}`,
  )
})

test('a container test without a verdict holds only its owner back', async t => {
  const check: Check = async ({ refs }) =>
    refs.includes('agents/fine')
      ? { ok: false, fault: 'infra', reason: 'landing checks: no verdict', logPath: '' }
      : { ok: true, reason: '' }
  const r = await batch(t, ['p1', 'p2', 'p3', 'fine'], { check })
  const landed = merged(['p1', 'p2', 'p3'])
  assert.deepEqual(r.status, { ...landed, fine: 'GATE_UNAVAILABLE' }, r.stderr)
  assert.deepEqual(r.gates, ['p1,p2,p3,fine', 'p1,p2,p3', 'fine'], r.stderr)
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

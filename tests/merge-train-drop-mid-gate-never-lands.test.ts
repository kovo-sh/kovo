/**
 * Operator `drop` of a ticket the consumer has already claimed (scripts/lib/merge-train-operator.mts `applyDrop`):
 * the module contract says a dropped ticket is terminal ("neither the consumer nor the orphan sweep touches it
 * again"). A drop that arrives while the claimed batch is gating must therefore keep the dropped branch OFF <base>
 * (or, at the very least, never leave a landed commit the queue does not record as landed).
 * Clean twin: the same batch without a drop lands both tickets and records `landedSha`.
 * Hermetic: temp git repo, injected gate / kernel review, no push, no network.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'mtq-test',
  GIT_AUTHOR_EMAIL: 'mtq@test.local',
  GIT_COMMITTER_NAME: 'mtq-test',
  GIT_COMMITTER_EMAIL: 'mtq@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  KOVO_POOL_OFF: '1',
}
type Ticket = { branch: string; state: string; status: string | null; landedSha?: string | null }

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function setupTrain(t: TestContext) {
  const repo = tmp(t, 'kovo-mtq-drop-gate-repo-')
  const stateDir = tmp(t, 'kovo-mtq-drop-gate-state-')
  const git = (...args: string[]) =>
    spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
  const ok = (...args: string[]) => {
    const r = git(...args)
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
    ok('add', '-A')
    ok('commit', '-q', '-m', `touch ${file}`)
  }
  ok('init', '-q', '-b', 'main')
  commit('README.md', 'base\n')
  commit('scripts/kernel-manifest.json', '{"version":1,"files":["src/server/kernel/example.ts"]}\n')
  for (const b of ['agents/x', 'agents/y']) {
    ok('checkout', '-q', '-b', b, 'main')
    commit(`${b}.txt`, b)
  }
  ok('checkout', '-q', 'main')
  const file = join(stateDir, 'merge-train-queue.json')
  const sha = { x: ok('rev-parse', 'agents/x'), y: ok('rev-parse', 'agents/y') }
  q.enqueueBranch({ branch: 'agents/x', sha: sha.x }, { file })
  q.enqueueBranch({ branch: 'agents/y', sha: sha.y }, { file })
  const onMain = (s: string) => git('merge-base', '--is-ancestor', s, 'main').status === 0
  const ticket = (b: string): Ticket =>
    q.readQueue(file).entries.find((e: Ticket) => e.branch === b)
  return { repo, stateDir, file, sha, onMain, ticket }
}

function runCycle(env: ReturnType<typeof setupTrain>, onGate: () => void) {
  return mb.runQueuedBatch(
    { repo: env.repo, stateDir: env.stateDir, remoteGate: 'off', opusReview: false },
    {
      gate: async () => {
        onGate()
        return { ok: true, host: 'mock' }
      },
      kernelReview: () => ({ ok: true }),
      postMergeReview: () => ({ started: true }),
      skipSync: true,
      settle: { log: () => {} },
    },
    { file: env.file },
  )
}

test('an in-flight ticket dropped while its batch gates never lands on main', async t => {
  const env = setupTrain(t)
  let dropped = 0
  await runCycle(env, () => {
    // Operator: `merge-train-queue.mjs drop --branch agents/x --reason superseded` mid-gate.
    if (dropped === 0) dropped = q.dropBranch('agents/x', 'superseded', env.file)
  })
  assert.equal(dropped, 1, 'the drop hit the claimed (in_flight) ticket')
  const x = env.ticket('agents/x')
  assert.equal(`${x.state}/${x.status}`, 'superseded/DROPPED')
  // Undropped sibling still lands (no collateral damage from the drop).
  assert.ok(env.onMain(env.sha.y), 'agents/y lands')
  assert.equal(env.ticket('agents/y').state, 'landed')
  // Correct behavior: the dropped branch is not published, so no unrecorded landing exists on main.
  assert.equal(
    env.onMain(env.sha.x),
    false,
    `dropped agents/x landed on main while its ticket says ${x.state}/${x.status} (landedSha=${x.landedSha ?? 'null'})`,
  )
})

test('clean twin: the same batch without a drop lands both tickets with a landing record', async t => {
  const env = setupTrain(t)
  await runCycle(env, () => {})
  for (const b of ['x', 'y'] as const) {
    assert.ok(env.onMain(env.sha[b]), `agents/${b} lands`)
    const e = env.ticket(`agents/${b}`)
    assert.equal(e.state, 'landed')
    assert.ok(e.landedSha, `agents/${b} carries landedSha`)
  }
})

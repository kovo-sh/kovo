/**
 * Train-side sibling rebase (scripts/lib/merge-train-sibling-rebase.mts, wired into merge-batch.mjs runQueuedBatch):
 * a batch sibling settled CONFLICT_DEFERRED is merged with the new main by the train itself — clean or
 * generated-JSON-only conflicts move the branch ref by CAS and re-queue the ticket; a real source conflict fails
 * fast; a ref moved by a third party aborts with nothing changed; ticket waiters follow the rebased head.
 * Hermetic: temp git repos, injected / shell gates, stub regen + review commands, a PATH `git` shim for the race.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB_DIR = join(REPO_ROOT, 'scripts', 'lib')
const QUEUE_LIB = join(LIB_DIR, 'merge-train-queue.mjs')
const q = await import(pathToFileURL(QUEUE_LIB).href)
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)
const { rebaseConflictSiblings } = await import(
  pathToFileURL(join(LIB_DIR, 'merge-train-sibling-rebase.mts')).href
)
const { waitForTicket } = await import(
  pathToFileURL(join(LIB_DIR, 'merge-train-dag-wait.mts')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'rebase-test',
  GIT_AUTHOR_EMAIL: 'rebase@test.local',
  GIT_COMMITTER_NAME: 'rebase-test',
  GIT_COMMITTER_EMAIL: 'rebase@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  KOVO_POOL_OFF: '1',
}
const PENDING = 'scripts/evidence-view-pending.json'

interface Ticket {
  branch: string
  sha: string
  state: string
  status: string | null
  attempts: number
  reason: string
  trainRebase?: { from: string[]; to: string; onto: string } | null
}

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** Set process.env keys for one test (the rebase runs git / regen tools with the consumer's process env). */
function withEnv(t: TestContext, vars: Record<string, string>) {
  const saved = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  Object.assign(process.env, vars)
  t.after(() => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
}

function setupRepo(t: TestContext) {
  const repo = tmp(t, 'kovo-sibreb-repo-')
  const stateDir = tmp(t, 'kovo-sibreb-state-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('commit', '-q', '-m', `touch ${file}`)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit('README.md', 'base\n')
  commit('shared.txt', 'base\n')
  commit(PENDING, '{"pending":["base"]}\n')
  commit('scripts/kernel-manifest.json', '{"version":1,"files":["src/server/kernel/example.ts"]}\n')
  /** A branch off main carrying `files` (one commit each). */
  const branch = (name: string, files: Record<string, string>) => {
    git('checkout', '-q', '-b', name, 'main')
    for (const [f, body] of Object.entries(files)) commit(f, body)
    git('checkout', '-q', 'main')
    return git('rev-parse', name)
  }
  const file = join(stateDir, 'merge-train-queue.json')
  const head = (ref: string) => git('rev-parse', ref)
  const enqueue = (b: string) => q.enqueueBranch({ branch: b, sha: head(b) }, { file })
  const ticket = (b: string): Ticket =>
    q.readQueue(file).entries.find((e: Ticket) => e.branch === b)
  return { repo, stateDir, file, git, commit, branch, head, enqueue, ticket }
}

const isAncestor = (repo: string, a: string, b: string) =>
  spawnSync('git', ['merge-base', '--is-ancestor', a, b], { cwd: repo }).status === 0

/** Claim one ticket and settle it CONFLICT_DEFERRED the way the consumer does: sibling rebase, then settlement. */
function settleDeferred(env: ReturnType<typeof setupRepo>, branch: string, logs: string[]) {
  const [claim] = q.dequeueReadyBatch({ file: env.file })
  assert.equal(claim?.branch, branch)
  const results = [{ branch, status: 'CONFLICT_DEFERRED' }]
  const mainSha = env.head('main')
  const settle = () => q.applyBatchResults([claim], results, { file: env.file, mainSha })
  return {
    claim,
    settled: rebaseConflictSiblings([claim], results, settle, {
      queue: { withQueue: q.withQueue, markFailed: q.markFailed },
      repo: env.repo,
      file: env.file,
      mainSha,
      log: (l: string) => logs.push(l),
    }),
  }
}

describe('merge-train sibling rebase', () => {
  test('clean sibling: merged with the new main, ref moved, ticket re-queued with attempts reset', async t => {
    const env = setupRepo(t)
    env.branch('agents/x', { 'x.txt': 'x\n' })
    env.branch('agents/a', { 'shared.txt': 'from a\n' })
    const old = env.branch('agents/b', { 'shared.txt': 'from b\n', 'b.txt': 'b\n' })
    for (const b of ['agents/x', 'agents/a', 'agents/b']) env.enqueue(b)
    const logs: string[] = []
    const s = await mb.runQueuedBatch(
      { base: 'main', repo: env.repo, remoteGate: 'off', stateDir: env.stateDir },
      {
        // agents/a never lands, so agents/b's batch conflict is gone on the new main.
        gate: async (req: { branches: string[] }) => ({ ok: !req.branches.includes('agents/a') }),
        kernelReview: () => ({ ok: true }),
        rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
        skipSync: true,
        settle: { log: (l: string) => logs.push(l) },
        speculative: { pollMs: 2, log: (l: string) => logs.push(l) },
      },
      { file: env.file },
    )
    assert.deepEqual(s.merged, ['agents/x'])
    const main = env.head('main')
    const tip = env.head('agents/b')
    assert.notEqual(tip, old)
    assert.ok(
      isAncestor(env.repo, old, tip) && isAncestor(env.repo, main, tip),
      'tip merges b with main',
    )
    const e = env.ticket('agents/b')
    assert.equal(e.sha, tip)
    assert.equal(e.state, 'queued')
    assert.equal(e.attempts, 0)
    assert.deepEqual(e.trainRebase && [e.trainRebase.from, e.trainRebase.onto], [[old], main])
    assert.ok(s.queue.settled.requeued.includes('agents/b'))
    assert.ok(
      logs.some(
        l =>
          l ===
          `TRAIN_SIBLING_REBASE branch=agents/b outcome=rebased from=${old} to=${tip} reason=clean`,
      ),
      logs.join('\n'),
    )
  })

  test('generated-JSON-only conflict: resolved through the regen registry, then re-queued', t => {
    const env = setupRepo(t)
    const old = env.branch('agents/gen', { [PENDING]: '{"pending":["branch"]}\n', 'g.txt': 'g\n' })
    env.commit(PENDING, '{"pending":["main"]}\n')
    env.enqueue('agents/gen')
    const node = (src: string) => JSON.stringify([process.execPath, '-e', src])
    withEnv(t, {
      KOVO_TMPDIR: join(env.stateDir, 'kovo-tmp'),
      KOVO_MANIFEST_PENDING_REGEN_CMD: node(
        `require('fs').writeFileSync(${JSON.stringify(PENDING)}, '{"pending":[]}\\n')`,
      ),
      KOVO_MANIFEST_PENDING_CHECK_CMD: node('process.exit(0)'),
      // The review gets `--root <wt> --base <sha> --fail-on-pending` appended: `--` keeps node from parsing them.
      KOVO_MANIFEST_REVIEW_CMD: JSON.stringify([process.execPath, '-e', 'process.exit(0)', '--']),
    })
    const logs: string[] = []
    const r = settleDeferred(env, 'agents/gen', logs)
    const tip = env.head('agents/gen')
    assert.notEqual(tip, old)
    assert.equal(env.git('show', `${tip}:${PENDING}`), '{"pending":[]}')
    assert.equal(env.git('show', `${tip}:g.txt`), 'g')
    assert.equal(env.ticket('agents/gen').sha, tip)
    assert.deepEqual(r.settled.requeued, ['agents/gen'])
    assert.match(
      logs.join('\n'),
      /outcome=rebased .* reason=regen:scripts\/evidence-view-pending\.json/,
    )
  })

  test('kernel-lane sibling: never regen-resolved, ref and ticket keep the queue verdict', t => {
    const env = setupRepo(t)
    const old = env.branch('agents/kern', {
      [PENDING]: '{"pending":["branch"]}\n',
      'src/server/kernel/example.ts': 'export const k = 1\n',
    })
    env.commit(PENDING, '{"pending":["main"]}\n')
    env.enqueue('agents/kern')
    const logs: string[] = []
    const r = settleDeferred(env, 'agents/kern', logs)
    assert.equal(env.head('agents/kern'), old)
    assert.equal(env.ticket('agents/kern').sha, old)
    assert.deepEqual(r.settled.requeued, ['agents/kern'])
    assert.match(logs.join('\n'), /outcome=kept .* reason=kernel-lane branch: no regen resolution/)
  })

  test('real consume CLI: a source conflict with the landed sibling fails fast CONFLICT_DEFERRED', t => {
    const env = setupRepo(t)
    env.branch('agents/a', { 'shared.txt': 'from a\n' })
    const old = env.branch('agents/b', { 'shared.txt': 'from b\n' })
    env.enqueue('agents/a')
    env.enqueue('agents/b')
    const r = spawnSync(
      process.execPath,
      [QUEUE_LIB, 'consume', '--base', 'main', '--remote-gate', 'off'],
      {
        cwd: env.repo,
        encoding: 'utf8',
        timeout: 30_000,
        env: {
          ...GIT_ENV,
          KOVO_STATE_DIR: env.stateDir,
          KOVO_GATE_STATE_DIR: env.stateDir,
          KOVO_MERGE_LOCK_DIR: join(env.stateDir, 'merge.lock'),
          KOVO_MERGE_BATCH_GATE_CMD: 'exit 0',
          KOVO_NO_OPUS_REVIEW: '1',
          KOVO_MERGE_NO_PUSH: '1',
          KOVO_GATE_CACHE_BYPASS: '1',
        },
      },
    )
    assert.ok(r.status !== null, `consume timed out: ${r.stderr}`)
    assert.equal(env.ticket('agents/a').state, 'landed', r.stderr)
    const e = env.ticket('agents/b')
    assert.equal(e.state, 'failed', 'settled at once, never back on the re-queue budget')
    assert.equal(e.status, 'CONFLICT_DEFERRED')
    assert.match(e.reason, /^conflicts with main [0-9a-f]{12}: shared\.txt$/)
    assert.equal(env.head('agents/b'), old, 'ref untouched')
    assert.match(r.stderr, /^TRAIN_SIBLING_REBASE branch=agents\/b outcome=failed /m)
  })

  test('ref moved by a third party mid-rebase: CAS aborts, ref and ticket untouched', t => {
    const env = setupRepo(t)
    env.branch('agents/x', { 'x.txt': 'x\n' })
    const old = env.branch('agents/race', { 'r.txt': 'r\n' })
    env.git('merge', '-q', '--no-edit', 'agents/x')
    env.enqueue('agents/race')
    const third = env.git(
      'commit-tree',
      env.git('rev-parse', `${old}^{tree}`),
      '-p',
      old,
      '-m',
      'pushed',
    )
    // PATH shim: a third party pushes the branch right before the train's own update-ref runs.
    const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
    const shimDir = tmp(t, 'kovo-sibreb-shim-')
    writeFileSync(
      join(shimDir, 'git'),
      `#!/bin/sh\ncase "$*" in *"merge-train sibling rebase"*) "${realGit}" -C ${JSON.stringify(env.repo)} ` +
        `update-ref refs/heads/agents/race ${third} ;; esac\nexec "${realGit}" "$@"\n`,
    )
    chmodSync(join(shimDir, 'git'), 0o755)
    withEnv(t, { PATH: `${shimDir}:${process.env.PATH}` })
    const logs: string[] = []
    const r = settleDeferred(env, 'agents/race', logs)
    assert.equal(env.head('agents/race'), third, "the third party's head stands")
    const e = env.ticket('agents/race')
    assert.equal(e.sha, old)
    assert.equal(e.trainRebase ?? null, null)
    assert.deepEqual(r.settled.requeued, ['agents/race'])
    assert.match(logs.join('\n'), /outcome=kept from=[0-9a-f]{40} reason=ref CAS failed/)
  })
})

describe('merge-train ticket wait follows a train rebase', () => {
  const base = { status: null, reason: '', logPath: null }
  const wait = (tickets: object[], lines: string[]) => {
    let i = 0
    return waitForTicket('agents/b', 'a'.repeat(40), {
      readTicket: () => tickets[Math.min(i++, tickets.length - 1)],
      kick: async () => ({ status: 'DRAINED' }),
      redLock: () => null,
      sweepDriver: () => 'standing consumer',
      outcome: (branch: string, status: string, exit: number, note = '') => ({
        branch,
        status,
        exit,
        note,
      }),
      say: (l: string) => lines.push(l),
      checkCode: () => {},
      now: () => 0,
      sleep: async () => {},
      lockTimeoutMs: 60_000,
      lockPollMs: 1,
      backoffCapMs: 1,
    })
  }

  test('rebased head is followed to its landing', async () => {
    const rebase = { from: ['a'.repeat(40)], to: 'c'.repeat(40), onto: 'd'.repeat(40) }
    const lines: string[] = []
    const r = await wait(
      [
        { ...base, sha: 'a'.repeat(40), state: 'queued' },
        { ...base, sha: 'c'.repeat(40), state: 'queued', trainRebase: rebase },
        { ...base, sha: 'c'.repeat(40), state: 'landed', status: 'MERGED', trainRebase: rebase },
      ],
      lines,
    )
    assert.deepEqual(r, { branch: 'agents/b', status: 'MERGED', exit: 0, note: '' })
    assert.ok(lines.some(l => l.includes('TRAIN_REBASED agents/b aaaaaaaaaaaa -> cccccccccccc')))
  })

  test('a producer re-enqueue after a train rebase is still UNRESOLVED', async () => {
    const rebase = { from: ['a'.repeat(40)], to: 'c'.repeat(40), onto: 'd'.repeat(40) }
    const r = await wait(
      [{ ...base, sha: 'e'.repeat(40), state: 'queued', trainRebase: rebase }],
      [],
    )
    assert.equal(r.status, 'UNRESOLVED')
  })
})

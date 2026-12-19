/**
 * Train-side sibling rebase over a generated-JSON-only conflict whose resolution never names a verdict
 * (merge-train-sibling-rebase.mts composeOnMain -> merge-train-manifest-conflict.mts resolveManifestConflictDetached).
 *
 * A regen tool killed by a signal or one that cannot be spawned says nothing about the branch: the ticket must settle through the queue's infra-fault path (re-queued at the same head,
 * attempt refunded, charged to the head's infraFaults), never terminally failed CONFLICT_DEFERRED. The control case
 * pins the verdict side: a regen tool that ran and exited 1 still fast-fails the ticket.
 * Hermetic: temp git repo + temp queue file, stub regen / check / review commands via the registry env overrides.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB_DIR = join(REPO_ROOT, 'scripts', 'lib')
const q = await import(pathToFileURL(join(LIB_DIR, 'merge-train-queue.mjs')).href)
const { rebaseConflictSiblings } = await import(
  pathToFileURL(join(LIB_DIR, 'merge-train-sibling-rebase.mts')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'infra-test',
  GIT_AUTHOR_EMAIL: 'infra@test.local',
  GIT_COMMITTER_NAME: 'infra-test',
  GIT_COMMITTER_EMAIL: 'infra@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const PENDING = 'scripts/evidence-view-pending.json'
const BRANCH = 'agents/gen'

interface Ticket {
  branch: string
  sha: string
  state: string
  status: string | null
  attempts: number
  infraFaults?: number
  reason: string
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

const node = (src: string) => JSON.stringify([process.execPath, '-e', src, '--'])

/** A repo where BRANCH and main both changed PENDING (registry-only conflict), BRANCH claimed by a consumer. */
function setup(t: TestContext, regenCmd: string) {
  const repo = tmp(t, 'kovo-sibinfra-repo-')
  const stateDir = tmp(t, 'kovo-sibinfra-state-')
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
  }
  git('init', '-q', '-b', 'main')
  commit('README.md', 'base\n')
  commit(PENDING, '{"pending":["base"]}\n')
  commit('scripts/kernel-manifest.json', '{"version":1,"files":["src/server/kernel/example.ts"]}\n')
  git('checkout', '-q', '-b', BRANCH, 'main')
  commit(PENDING, '{"pending":["branch"]}\n')
  commit('g.txt', 'g\n')
  git('checkout', '-q', 'main')
  commit(PENDING, '{"pending":["main"]}\n')
  const old = git('rev-parse', BRANCH)
  const mainSha = git('rev-parse', 'main')
  withEnv(t, {
    KOVO_POOL_OFF: '1',
    KOVO_TMPDIR: join(stateDir, 'kovo-tmp'),
    KOVO_MANIFEST_PENDING_REGEN_CMD: regenCmd,
    KOVO_MANIFEST_PENDING_CHECK_CMD: node('process.exit(0)'),
    KOVO_MANIFEST_REVIEW_CMD: node('process.exit(0)'),
  })
  const file = join(stateDir, 'merge-train-queue.json')
  q.enqueueBranch({ branch: BRANCH, sha: old }, { file })
  const [claim] = q.dequeueReadyBatch({ file })
  assert.equal(claim?.branch, BRANCH)
  const results = [{ branch: BRANCH, status: 'CONFLICT_DEFERRED' }]
  const logs: string[] = []
  const settled = rebaseConflictSiblings(
    [claim],
    results,
    (rows: readonly unknown[]) => q.applyBatchResults([claim], rows, { file, mainSha }),
    {
      queue: { withQueue: q.withQueue, markFailed: q.markFailed },
      repo,
      file,
      mainSha,
      log: (l: string) => logs.push(l),
    },
  )
  const ticket: Ticket = q.readQueue(file).entries.find((e: Ticket) => e.branch === BRANCH)
  return { old, settled, ticket, logs: logs.join('\n'), tip: git('rev-parse', BRANCH) }
}

function assertInfraRetry(r: ReturnType<typeof setup>, fault: string) {
  assert.match(r.logs, new RegExp(`outcome=infra_fault from=${r.old} reason=`), r.logs)
  assert.equal(r.tip, r.old, 'branch ref untouched')
  assert.deepEqual(r.settled.failed, [], `never settled failed (${r.logs})`)
  assert.deepEqual(r.settled.requeued, [BRANCH])
  assert.equal(r.ticket.sha, r.old)
  assert.equal(r.ticket.state, 'queued', 'retriable: re-queued at the same head')
  assert.equal(r.ticket.attempts, 0, 'the infra fault refunds the claim attempt')
  assert.equal(r.ticket.infraFaults, 1, 'charged to the head infra budget')
  assert.match(r.ticket.reason, new RegExp(fault), r.ticket.reason)
}

describe('sibling rebase: generated-JSON resolution infra faults', () => {
  test('regen tool killed by a signal: retriable infra fault, never a terminal conflict', t => {
    assertInfraRetry(setup(t, node(`process.kill(process.pid, 'SIGKILL')`)), 'killed by')
  })

  test('regen tool that cannot be spawned: retriable infra fault', t => {
    const missing = join(tmpdir(), 'kovo-no-such-regen-binary-zz9')
    assertInfraRetry(setup(t, JSON.stringify([missing])), 'did not run|spawn')
  })

  test('control: a regen tool that ran and exited 1 still fast-fails CONFLICT_DEFERRED', t => {
    const r = setup(t, node('process.exit(1)'))
    assert.match(r.logs, new RegExp(`outcome=failed from=${r.old} reason=conflicts with main`))
    assert.equal(r.tip, r.old)
    assert.deepEqual(r.settled.failed, [BRANCH])
    assert.equal(r.ticket.state, 'failed')
    assert.equal(r.ticket.status, 'CONFLICT_DEFERRED')
  })
})

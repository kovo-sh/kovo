/**
 * An orphan repair the dispatcher refuses over the job itself is refused the same way every time: the refusal is written
 * on the ticket, the --status ledger and one backlog row, and that head is never dispatched again. A launch check that
 * could not read the host's own files judged nothing, so that repair is refunded and started again.
 * Real sweep, git repo and queue file; the real kovo-dispatch judges the manifest the sweep wrote.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { defaultBacklogPath, readBacklog } from '../scripts/lib/coord-backlog.mts'
import type { DispatchLaunch } from '../scripts/lib/merge-train-orphan-dispatch.mts'
import { sweepOrphanRepairs } from '../scripts/lib/merge-train-orphan-sweep.mts'

const q = {
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
}
const DISPATCH = new URL('../scripts/kovo-dispatch.mjs', import.meta.url).pathname
const STREAM = 'fix-app'
const BRANCH = `agents/${STREAM}`
const CHANGED = 'src/server/api/changed.ts'
const MANIFEST = 'scripts/kernel-manifest.json'

/** BRANCH and main both changed CHANGED: a CONFLICT_DEFERRED ticket leasing `globs`. */
function fixture(t: TestContext, globs: readonly string[]) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-repair-refused-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const file = join(state, 'merge-train-queue.json')
  const env: Record<string, string | undefined> = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(
        ([k]) => !/^(?:_?KOVO_|GIT_DIR|GIT_INDEX|NODE_TEST_CONTEXT)/.test(k),
      ),
    ),
    HOME: root,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Refused fixture',
    GIT_AUTHOR_EMAIL: 'refused@example.test',
    GIT_COMMITTER_NAME: 'Refused fixture',
    GIT_COMMITTER_EMAIL: 'refused@example.test',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', env }).trim()
  const read = (path: string) => readFileSync(join(repo, path), 'utf8')
  const write = (path: string, text: string) => writeFileSync(join(repo, path), text)
  const commit = (path: string, text: string, subject: string) => {
    write(path, text)
    git('add', '-A')
    git('commit', '-q', '-m', subject)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(join(repo, 'src/server/api'), { recursive: true })
  mkdirSync(join(repo, 'scripts'))
  git('init', '-q', '-b', 'main')
  write(MANIFEST, '{ "files": ["src/server/kernel/index.ts"] }\n')
  commit(CHANGED, 'export const n = 0\n', 'feat: base')
  git('checkout', '-q', '-b', BRANCH)
  const sha = commit(CHANGED, 'export const n = 9\n', 'fix(api): branch')
  git('checkout', '-q', 'main')
  const mainSha = commit(CHANGED, 'export const n = 1\n', 'fix(api): main')
  const lease = { kind: 'owner', globs, allowLedgers: false }
  q.enqueueBranch({ branch: BRANCH, sha, stream: STREAM, lease }, { file, env })
  q.markFailed(BRANCH, sha, {
    file,
    status: 'CONFLICT_DEFERRED',
    reason: 'merge conflict',
    mainSha,
  })

  const launches: DispatchLaunch[] = []
  const says: string[] = []
  const dispatch = (args: readonly string[]) =>
    spawnSync(process.execPath, [DISPATCH, ...args], { cwd: repo, env, encoding: 'utf8' })
  const sweep = () =>
    sweepOrphanRepairs({
      repo,
      intervalMs: 0,
      env,
      file,
      say: l => says.push(l),
      processTable: () => [],
      acquireClaim: () => ({ release: () => {}, handOff: spawn => spawn() }),
      kernelDiff: () => [],
      spawnDispatch: launch => {
        launches.push(launch)
        appendFileSync(launch.logFile, 'earlier\n')
        const logOffset = readFileSync(launch.logFile).length
        return { pid: 9000 + launches.length, logOffset }
      },
    }).length
  const ticket = () =>
    q.readQueue(file).entries.find((e: { branch: string }) => e.branch === BRANCH)
  const ledger = () =>
    readFileSync(join(state, 'dispatch-rejections.jsonl'), 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as { reason: string; message: string })
  return { env, sha, sweep, dispatch, launches, says, ticket, ledger, read, write }
}

test('a repair refused at launch is written on the ticket and no second repair starts', t => {
  const f = fixture(t, [CHANGED, 'AGENTS.md'])
  assert.equal(f.sweep(), 1, f.says.join('\n'))
  const { args, logFile } = f.launches[0]!
  const r = f.dispatch(args)
  assert.equal(r.status, 2, r.stderr)
  appendFileSync(logFile, r.stdout + r.stderr)
  for (let i = 0; i < 4; i++) assert.equal(f.sweep(), 0)
  assert.equal(f.launches.length, 1)

  const e = f.ticket()
  assert.equal(e.orphanRepairEscalation?.sha, f.sha)
  assert.equal(e.orphanRepairEscalation?.reason, 'repair_refused')
  const { detail } = e.orphanRepairEscalation
  assert.match(detail, /^dispatch_rejected:usage error: AGENT_DOCS_NEON_ONLY/)
  assert.equal(e.orphanRepairSha, undefined, 'no repair ran, so a new head keeps its own')
  const told = f.ledger().filter(l => l.reason === 'ORPHAN_REPAIR_ESCALATED:repair_refused')
  assert.deepEqual(
    told.map(l => l.message),
    [detail],
  )
  const rows = readBacklog(defaultBacklogPath(f.env)).filter(i => i.ref?.includes(BRANCH))
  assert.equal(rows.length, 1)
})

test('control: a launch check that could not read the kernel manifest stays retryable', t => {
  const f = fixture(t, [CHANGED])
  assert.equal(f.sweep(), 1, f.says.join('\n'))
  const { args, logFile } = f.launches[0]!
  const manifest = f.read(MANIFEST)
  f.write(MANIFEST, '{}\n')
  const r = f.dispatch(args)
  assert.match(r.stderr, /error: KERNEL_LEASE_NEEDS_FLAG: cannot read the kernel manifest/)
  appendFileSync(logFile, r.stdout + r.stderr)
  f.write(MANIFEST, manifest)
  assert.equal(f.sweep(), 0, 'the reconciling sweep only refunds')
  assert.equal(f.ticket().orphanRepairEscalation, undefined)
  assert.equal(f.ticket().orphanRepairInfraFaults, 1)
  assert.equal(f.sweep(), 1, 'relaunched')
})

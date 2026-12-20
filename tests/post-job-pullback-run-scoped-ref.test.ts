/**
 * Post-job pull-back scratch refs are run-scoped: a session never overwrites or removes the recovery ref an earlier
 * session on the same stream kept after its fast-forward failed, and its own ref is removed only by a compare-and-swap
 * delete bound to the fetched sha. Real temp git repo + linked worktree; the scheduler is a stub that "fetches" the
 * remote result into the `--branch` ref it was handed (the real remote-exec force-fetch shape).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { trainGit } from '../scripts/lib/merge-infra-git.mts'
import {
  type RemoteSessionPort,
  runRemoteSession,
} from '../scripts/lib/post-job-remote-session.mts'

const STREAM = 's1'
const BRANCH = `agents/${STREAM}`

function git(cwd: string, ...args: string[]): { ok: boolean; out: string; err: string } {
  const r = trainGit(cwd, ['-c', 'rerere.enabled=false', ...args], process.env)
  if (r.kind === 'fault') return { ok: false, out: '', err: r.detail }
  return { ok: r.code === 0, out: r.stdout.trim(), err: r.stderr.trim() }
}
const must = (cwd: string, ...args: string[]): string => {
  const r = git(cwd, ...args)
  assert.ok(r.ok, `git ${args.join(' ')}: ${r.err}`)
  return r.out
}

function sandbox(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'pj-scratch-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const wt = join(dir, 'wt')
  must(dir, 'init', '-q', '-b', 'main', repo)
  for (const [k, v] of [
    ['user.name', 't'],
    ['user.email', 't@t'],
    ['commit.gpgsign', 'false'],
  ])
    must(repo, 'config', k, v)
  must(repo, 'commit', '-q', '--allow-empty', '-m', 'root')
  must(repo, 'worktree', 'add', '-q', '-b', BRANCH, wt)
  return { repo, wt }
}

/** A commit on top of `parent` (not on any branch): the remote session's result. */
function commitOn(repo: string, parent: string, msg: string): string {
  const tree = must(repo, 'rev-parse', `${parent}^{tree}`)
  return must(repo, 'commit-tree', tree, '-p', parent, '-m', msg)
}

const scratchRefs = (repo: string): string[] =>
  must(repo, 'for-each-ref', '--format=%(refname)', `refs/heads/kovo-post-job/`)
    .split('\n')
    .filter(Boolean)

/** One pull-back: the stub scheduler force-writes `result` into the session's `--branch` ref. */
function session(
  repo: string,
  wt: string,
  result: string,
  hook: { afterMerge?: (scratch: string) => void } = {},
) {
  const said: string[] = []
  let scratch = ''
  const port: RemoteSessionPort = {
    repoRoot: repo,
    jobKind: 'post-job-session',
    env: process.env,
    say: line => said.push(line),
    git: (cwd, args) => {
      const r = git(cwd, ...args)
      if (args[0] === 'merge' && r.ok) hook.afterMerge?.(scratch)
      return r
    },
    scheduler: args => {
      scratch = args[args.indexOf('--branch') + 1] ?? ''
      must(repo, 'update-ref', `refs/heads/${scratch}`, result)
      const json = JSON.stringify({ ok: true, resultSha: result, resultBranch: scratch })
      return {
        status: 0,
        stdout: `${json}\n`,
        stderr: `KOVO_POST_JOB_STDOUT_B64 ${Buffer.from('done').toString('base64')}\n`,
      }
    },
  }
  const spec = { prompt: 'p', argv: () => ['dispatch-worker.mjs'] }
  const res = runRemoteSession(
    { stream: STREAM, branch: BRANCH, localWorktree: wt },
    spec,
    { host: 'h', node: 'n' },
    port,
  )
  assert.ok('result' in res)
  return { result: res.result, scratch, said }
}

test("run B's pull-back on the same stream never removes run A's kept recovery ref", t => {
  const { repo, wt } = sandbox(t)
  const base = must(repo, 'rev-parse', BRANCH)
  // Run A: the local branch moved on meanwhile, so A's result cannot fast-forward and is kept on A's scratch ref.
  const aResult = commitOn(repo, base, 'run A work')
  writeFileSync(join(wt, 'local.txt'), 'x')
  must(wt, 'add', 'local.txt')
  must(wt, 'commit', '-q', '-m', 'local')
  const a = session(repo, wt, aResult)
  assert.equal(a.result.status, 1)
  assert.match(
    String(a.result.stderr),
    new RegExp(`kept on ${a.scratch.replace(/[/.]/g, '\\$&')}\\)`),
  )
  assert.match(a.scratch, new RegExp(`^kovo-post-job/${STREAM}/.+`))

  // Run B: same stream, its result fast-forwards and finishes.
  const bResult = commitOn(repo, must(repo, 'rev-parse', BRANCH), 'run B work')
  const b = session(repo, wt, bResult)
  assert.equal(b.result.status, 0, String(b.result.stderr))
  assert.notEqual(b.scratch, a.scratch)
  assert.equal(must(repo, 'rev-parse', BRANCH), bResult)

  // A's ref and commit survive; B's own scratch ref is gone.
  assert.deepEqual(scratchRefs(repo), [`refs/heads/${a.scratch}`])
  assert.equal(must(repo, 'rev-parse', `refs/heads/${a.scratch}`), aResult)
  assert.equal(must(repo, 'cat-file', '-t', aResult), 'commit')
})

test('clean twin: a successful pull-back leaves no scratch ref and logs nothing', t => {
  const { repo, wt } = sandbox(t)
  const result = commitOn(repo, must(repo, 'rev-parse', BRANCH), 'work')
  const s = session(repo, wt, result)
  assert.equal(s.result.status, 0, String(s.result.stderr))
  assert.equal(s.result.stdout, 'done')
  assert.deepEqual(scratchRefs(repo), [])
  assert.deepEqual(s.said, [])
})

test('CAS miss: a scratch ref moved after the fetch is kept and logged once', t => {
  const { repo, wt } = sandbox(t)
  const result = commitOn(repo, must(repo, 'rev-parse', BRANCH), 'work')
  const other = commitOn(repo, result, 'someone else')
  const s = session(repo, wt, result, {
    afterMerge: scratch => must(repo, 'update-ref', `refs/heads/${scratch}`, other),
  })
  assert.equal(s.result.status, 0, String(s.result.stderr))
  assert.equal(must(repo, 'rev-parse', `refs/heads/${s.scratch}`), other)
  assert.equal(s.said.length, 1)
  assert.match(s.said[0] ?? '', /POST_JOB_SCRATCH_KEPT ref=kovo-post-job\/s1\/\S+ moved=/)
})

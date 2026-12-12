/**
 * kovo-dispatch `--dag`: bounded timeout auto-resume. An implement node that timed out (run-batch exit 124) AFTER
 * the host rescue kept >= 1 worker commit on agents/<stream> gets exactly ONE verify-and-finish continuation pass
 * (`AUTO_RESUME_TIMEOUT attempt=1/1`) on the same branch; a 0-commit timeout (stall) or a second timeout fails
 * cleanly without looping; `"autoResumeTimeout": false` opts a node out. Hermetic: real temp git repos and real
 * RESCUE markers / checkpoint commits, a stubbed per-node executor, plus one real-process `--dag --dry-run` spawn.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
type Mod = Record<string, any>
const lib = (name: string): Promise<Mod> =>
  import(pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', name)).href)
const { parseDagManifest, runDagDispatch } = await lib('kovo-dispatch-dag.mjs')
const { RESCUE_MARKER } = await lib('kovo-dispatch-results.mjs')
const rescueLib = await lib('kovo-dispatch-timeout-rescue.mjs')
const { WORKTREE_CHECKPOINT_EXCLUDES, checkpointWorktree, timeoutCheckpointSubject } = rescueLib
const { timeoutResumeVerdict } = rescueLib
const STREAM = 'tr-node'
const BRANCH = `agents/${STREAM}`

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const gitIn = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()
const gitRunner = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() }
}

function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-timeout-resume-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  gitIn(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  gitIn(repo, 'add', '-A')
  gitIn(repo, 'commit', '-q', '-m', 'init')
  const wt = join(root, 'wt')
  gitIn(repo, 'worktree', 'add', '-q', '-b', BRANCH, wt, 'main')
  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'Wire the timeout seam. original-brief-marker\n')
  return { root, repo, wt, brief, head: gitIn(repo, 'rev-parse', 'HEAD') }
}

type Pass = { workerCommits: number; dirty?: boolean; exit: number }

/**
 * Runs a one-node DAG whose executor simulates each pass: `workerCommits` real worker commits, then (exit 124)
 * the worker-exec timeout rescue: checkpoint leftovers as `wip(<stream>): timeout-checkpoint` + RESCUE marker.
 */
async function runNode(passes: Pass[], extra: Record<string, unknown> = {}) {
  const fx = fixture()
  const prompts: string[] = []
  let n = 0
  const executePlan = async (plan: any, o: any) => {
    const pass = passes[n++]
    assert.ok(pass, `unexpected pass #${n}`)
    prompts.push(readFileSync(o.jobs[0].promptFile, 'utf8'))
    for (let i = 0; i < pass.workerCommits; i++) {
      writeFileSync(join(fx.wt, `w${n}-${i}.txt`), `${i}\n`)
      gitIn(fx.wt, 'add', '-A')
      gitIn(fx.wt, 'commit', '-q', '-m', `feat: pass ${n} step ${i}`)
    }
    if (pass.dirty) writeFileSync(join(fx.wt, `dirty-${n}.txt`), 'half\n')
    const log = join(fx.root, `job-${n}.log`)
    let text = `[dispatch-worker] PROGRESS elapsed=1s\n`
    if (pass.exit === 124) {
      const cp = checkpointWorktree(fx.wt, {
        subject: timeoutCheckpointSubject(STREAM),
        git: gitRunner,
        excludes: [...WORKTREE_CHECKPOINT_EXCLUDES],
      })
      text += `${RESCUE_MARKER}exit=130 committed=${cp.committed ? 1 : 0} handoff_b64=-\n`
    }
    writeFileSync(log, text)
    const row = {
      stream: STREAM,
      mode: 'implement',
      model: 'opus',
      exit: pass.exit,
      detail: null,
      log,
    }
    return { exitCode: pass.exit, rows: [row] }
  }
  const planFor = (o: any) => ({
    repoRoot: fx.repo,
    baseSha: fx.head,
    jobs: o.jobs.map((j: any) => ({ ...j, branch: BRANCH, baseSha: fx.head })),
  })
  const nodes = parseDagManifest([{ stream: STREAM, promptFile: fx.brief, ...extra }], {
    baseDir: fx.root,
    normalizeJob: (f: any) => ({ ...f, mode: 'implement', model: 'opus' }),
  })
  let err = ''
  let out = ''
  const host = {
    planFor,
    executePlan,
    poolOk: () => true,
    env: { ...process.env, KOVO_TMPDIR: join(fx.root, 'tmp') },
    stdout: { write: (s: string) => ((out += s), true) },
    stderr: { write: (s: string) => ((err += s), true) },
    signalTarget: new EventEmitter(),
  }
  const opts = { dag: nodes, jobs: nodes.map((x: any) => x.job), autoMerge: false, dryRun: false }
  const code = await runDagDispatch(opts, host)
  return { code, passes: n, prompts, err, out, fx }
}

describe('timeoutResumeVerdict (pure)', () => {
  const base = { enabled: true, aborted: false, timedOut: true, rescue: { committed: false } }
  it('resumes only a rescued timeout with >= 1 worker-authored commit', () => {
    assert.deepEqual(timeoutResumeVerdict({ ...base, commitsSinceStart: 2 }), {
      resume: true,
      reason: 'timeout-after-commits',
      workerCommits: 2,
    })
    const cp = { ...base, rescue: { committed: true } }
    assert.equal(timeoutResumeVerdict({ ...cp, commitsSinceStart: 1 }).reason, 'no-worker-commits')
    assert.equal(timeoutResumeVerdict({ ...cp, commitsSinceStart: 2 }).workerCommits, 1)
    const no = (o: Record<string, unknown>) =>
      timeoutResumeVerdict({ ...base, commitsSinceStart: 3, ...o }).reason
    assert.equal(no({ timedOut: false }), 'not-timeout')
    assert.equal(no({ enabled: false }), 'disabled')
    assert.equal(no({ aborted: true }), 'aborted')
    assert.equal(no({ rescue: null }), 'not-rescued')
    assert.equal(no({ commitsSinceStart: null }), 'commits-unreadable')
  })
})

describe('--dag timeout auto-resume (runDagDispatch)', () => {
  it('(a) a timeout that kept >= 1 worker commit runs ONE continuation pass on the same branch', async () => {
    const r = await runNode([
      { workerCommits: 2, dirty: true, exit: 124 },
      { workerCommits: 1, exit: 0 },
    ])
    assert.equal(r.passes, 2)
    assert.equal(r.code, 0, r.err)
    assert.match(
      r.err,
      /AUTO_RESUME_TIMEOUT job=tr-node branch=agents\/tr-node worker_commits=2 attempt=1\/1/,
    )
    assert.match(r.err, /AUTO_RESUME_TIMEOUT_DONE job=tr-node attempt=1\/1 exit=0\n/)
    const brief = r.prompts[1]!
    assert.match(brief, /AUTO_RESUME_TIMEOUT attempt=1\/1/)
    assert.match(brief, /Do NOT restart or redo the work/)
    assert.match(brief, /wip\(tr-node\): timeout-checkpoint/)
    assert.match(brief, /original-brief-marker/, 'the original brief rides along for reference')
    // every commit from both passes is preserved on the branch (never reset)
    const subjects = gitIn(r.fx.repo, 'log', '--format=%s', `${r.fx.head}..${BRANCH}`).split('\n')
    assert.equal(subjects.length, 4)
    assert.ok(subjects.includes(timeoutCheckpointSubject(STREAM)))
    assert.equal(readdirTmp(r.fx.root).length, 0, 'continuation prompt dir disposed')
  })

  it('(b) a timeout with 0 worker commits (only the host checkpoint) fails immediately', async () => {
    const r = await runNode([{ workerCommits: 0, dirty: true, exit: 124 }])
    assert.equal(r.passes, 1)
    assert.equal(r.code, 124)
    assert.match(r.err, /AUTO_RESUME_TIMEOUT_SKIP .*worker_commits=0 reason=no-worker-commits/)
    assert.doesNotMatch(r.err, /AUTO_RESUME_TIMEOUT job=/)
  })

  it('(c) a second timeout on the continuation stops after attempt 1/1', async () => {
    const r = await runNode([
      { workerCommits: 1, exit: 124 },
      { workerCommits: 1, exit: 124 },
    ])
    assert.equal(r.passes, 2, 'never a third pass')
    assert.equal(r.code, 124)
    assert.match(
      r.err,
      /AUTO_RESUME_TIMEOUT_DONE job=tr-node attempt=1\/1 exit=124 stop=timeout-again \(no further continuation\)/,
    )
    assert.match(r.out, /DAG_DONE exit=124 jobs=1 ok=0 failed=1/)
  })

  it('"autoResumeTimeout": false opts the node out; non-timeout failures never resume', async () => {
    const off = await runNode([{ workerCommits: 2, exit: 124 }], { autoResumeTimeout: false })
    assert.equal(off.passes, 1)
    assert.equal(off.code, 124)
    assert.match(off.err, /AUTO_RESUME_TIMEOUT_SKIP .*reason=disabled/)
    const failed = await runNode([{ workerCommits: 2, exit: 1 }])
    assert.equal(failed.passes, 1)
    assert.equal(failed.code, 1)
    assert.doesNotMatch(failed.err, /AUTO_RESUME_TIMEOUT/)
  })
})

const readdirTmp = (root: string) => readdirSync(join(root, 'tmp'))

describe('real-process: kovo-dispatch --dag manifest key', () => {
  function cli(manifest: unknown[]) {
    const fx = fixture()
    const dag = join(fx.root, 'dag.json')
    writeFileSync(dag, JSON.stringify(manifest.map(e => ({ promptFile: fx.brief, ...(e as {}) }))))
    const r = spawnSync(process.execPath, [SCRIPT, '--dag', dag, '--dry-run'], {
      cwd: fx.repo,
      encoding: 'utf8',
      env: { ...process.env, KOVO_POOL_OFF: '', CI: '', KOVO_TMPDIR: join(fx.root, 'tmp') },
    })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr }
  }

  it('plans a node with "autoResumeTimeout": false and rejects a non-boolean value', () => {
    const ok = cli([
      { stream: 'tr-a', autoResumeTimeout: false },
      { stream: 'tr-b', dependsOn: ['tr-a'] },
    ])
    assert.equal(ok.code, 0, ok.stderr)
    assert.match(ok.stdout, /tr-a \[implement\/[^\]]*no-auto-resume-timeout\]/)
    assert.doesNotMatch(ok.stdout, /tr-b \[[^\]]*no-auto-resume-timeout/)
    const bad = cli([{ stream: 'tr-a', autoResumeTimeout: 'no' }])
    assert.equal(bad.code, 2)
    assert.match(bad.stderr, /autoResumeTimeout must be a boolean/)
  })
})

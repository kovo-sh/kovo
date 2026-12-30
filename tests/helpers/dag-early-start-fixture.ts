/**
 * Real-git fixture of the `--dag` early-start tests: the real dispatcher (`runKovoDispatch`), the real `job-done` hook
 * child and the real pre-enqueue check. Only the LLM worker (a scripted commit in a worktree of the planned base) and
 * the merge train (a scripted `git merge --no-ff`) are replaced. The fixture's gate plan names the docs lane, so a check
 * costs git only.
 */
import assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after } from 'node:test'
import { promisify } from 'node:util'
import type { Git } from '../../scripts/lib/kovo-dispatch-dag-early-replay.mts'
import { jobDoneEnv } from '../../scripts/run-batch-report.mts'
import { hermeticHostEnv } from './hermetic-host-env.ts'

export type Rec = Record<string, any>
// A literal import (the test graph reads it); the dispatcher ships no declarations.
// @ts-expect-error TS7016: untyped .mjs
const dispatcher: unknown = await import('../../scripts/kovo-dispatch.mjs')
const { runKovoDispatch } = dispatcher as {
  runKovoDispatch: (argv: string[], deps: Rec) => Promise<number>
}

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

const GATE = `#!/usr/bin/env bash
echo '{"mode":"docs-only","reason":"fixture","fastTestMode":"none","runStrictScope":false}'
`

export function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dag-early-')))
  roots.push(root)
  const env = hermeticHostEnv(join(root, 'host'), {
    KOVO_POOL_OFF: '1',
    KOVO_WORKTREES_DIR: join(root, 'wt'),
  })
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (cwd: string, ...args: string[]) =>
    execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8', env, stdio: 'pipe' }).trim()
  const put = (cwd: string, files: Record<string, string | null>, msg: string) => {
    for (const [rel, body] of Object.entries(files)) {
      const path = join(cwd, rel)
      mkdirSync(dirname(path), { recursive: true })
      if (body === null) rmSync(path)
      else writeFileSync(path, body)
    }
    git(cwd, 'add', '-A')
    git(cwd, 'commit', '-q', '-m', msg)
    return git(cwd, 'rev-parse', 'HEAD')
  }
  git(repo, 'init', '-q', '-b', 'main')
  const base = put(
    repo,
    {
      'docs/shared.md': 'one\ntwo\nthree\n',
      'scripts/kovo-dispatch.mjs': '// fixture\n',
      'scripts/worker-gate.sh': GATE,
      'scripts/kernel-manifest.json': '{"files":["src/kernel.md"]}\n',
    },
    'init',
  )
  return { root, env, repo, base, git, put }
}
export type Fixture = ReturnType<typeof fixture>

/** The fixture's git as the dispatcher's `{ code, stdout, stderr }` port. */
export const gitPort =
  (f: Fixture): Git =>
  (cwd, args) => {
    try {
      return { code: 0, stdout: f.git(cwd, ...args), stderr: '' }
    } catch (err) {
      const e = err as { status: number; stdout: string; stderr: string }
      return { code: e.status, stdout: e.stdout.trim(), stderr: e.stderr.trim() }
    }
  }

/** One scripted worker commit (or a function of the worktree). */
type Work = (wt: string, f: Fixture) => void | Promise<unknown>
interface Landing {
  /** Resolves when the train may land this ticket. */
  readonly when?: Promise<unknown>
  /** Runs right before the merge (a repair of the branch, another landing, ...). */
  readonly before?: (f: Fixture, branch: string) => void
  /** The train's refusal instead of a landing. */
  readonly fail?: Rec
}
interface Scenario {
  readonly jobs: Rec[]
  readonly work: Record<string, Work | Work[]>
  readonly landing?: Record<string, Landing>
  readonly argv?: string[]
  readonly onLine?: (line: string) => void
  /** `single`: dispatch the one job without a `--dag` manifest. */
  readonly launch?: 'dag' | 'single'
  /** The merge train of the run (say = the dispatcher's log), instead of the scripted `git merge`. */
  readonly mergeTrain?: (say: (line: string) => void) => Rec
  /** Stands in for the `--promote-main` merge-stream.sh child. */
  readonly mergeSpawnSync?: (cmd: string, args: string[]) => Rec
}

export const writes =
  (files: Record<string, string | null>, msg: string): Work =>
  (wt, f) =>
    void f.put(wt, files, msg)

export async function run(f: Fixture, s: Scenario) {
  const brief = join(f.root, 'brief.md')
  writeFileSync(brief, 'Write the fixture note under docs/.\n')
  const manifest = join(f.root, 'jobs.json')
  const jobs = s.jobs.map(j => (j.cmd ? j : { promptFile: brief, model: 'opus', ...j }))
  writeFileSync(manifest, JSON.stringify({ allowDeepDagReason: 'early-start fixture', jobs }))
  const lines: string[] = []
  const events: string[] = []
  const enqueued: Record<
    string,
    { files: string[]; commits: string[]; parent: string; main: string }
  > = {}
  const bases: Record<string, string[]> = {}
  const passes: Record<string, number> = {}
  const stderr = {
    write: (c: string) => {
      for (const l of String(c).split('\n').filter(Boolean)) {
        lines.push(l)
        s.onLine?.(l)
      }
      return true
    },
  }
  const runBatch = async (opts: Rec) => {
    const out = []
    for (const job of opts.jobs as Rec[]) {
      const stream = job.name as string
      const branch = `agents/${stream}`
      const planned = /--base'? '?([0-9a-f]{40})/.exec(job.cmd)![1]!
      ;(bases[stream] ??= []).push(planned)
      events.push(`work:${stream}`)
      const wt = join(f.root, 'wt', stream)
      if (!existsSync(wt)) {
        const exists = f.git(f.repo, 'branch', '--list', branch) !== ''
        f.git(
          f.repo,
          'worktree',
          'add',
          '-q',
          ...(exists ? [wt, branch] : ['-b', branch, wt, planned]),
        )
      }
      const pass = (passes[stream] = (passes[stream] ?? 0) + 1)
      const work = s.work[stream]!
      const step = Array.isArray(work) ? work[pass - 1] : work
      assert.ok(step, `unexpected worker pass ${pass} of ${stream}\n${lines.join('\n')}`)
      await step(wt, f)
      const logPath = join(f.root, `${stream}-${pass}.log`)
      writeFileSync(logPath, `[kovo-dispatch] DONE status=clean exit=0 stream=${stream}\n`)
      const at = Date.now()
      const done = {
        name: stream,
        exit: 0,
        node: 'local',
        logPath,
        startedAt: at,
        endedAt: at,
        tail: '',
      }
      if (opts.onJobDone) {
        const hook = promisify(execFile)
        const r = await hook('sh', ['-c', opts.onJobDone], {
          cwd: f.repo,
          env: jobDoneEnv(done, f.env),
        })
        stderr.write(r.stderr)
      }
      out.push(done)
    }
    return { exitCode: 0, jobs: out }
  }
  const land = async (branch: string) => {
    const stream = branch.slice('agents/'.length)
    const main = f.git(f.repo, 'rev-parse', 'main')
    enqueued[stream] = {
      files: f.git(f.repo, 'diff', '--name-only', `main...${branch}`).split('\n').filter(Boolean),
      commits: f.git(f.repo, 'log', '--format=%s', `main..${branch}`).split('\n').filter(Boolean),
      parent: f.git(f.repo, 'rev-parse', `${branch}^`),
      main,
    }
    events.push(`enqueue:${stream}`)
    const l = s.landing?.[stream] ?? {}
    await l.when
    l.before?.(f, branch)
    if (l.fail) return l.fail
    f.git(f.repo, 'merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
    events.push(`landed:${stream}`)
    return { exit: 0, status: 'MERGED', line: `merge-train: MERGED ${branch}` }
  }
  const mergeTrain = s.mergeTrain?.(l => stderr.write(`${l}\n`)) ?? {
    jobStarted: () => {},
    enqueue: land,
    remerge: land,
    flakeRetry: land,
  }
  let summary = ''
  const launch =
    s.launch === 'single'
      ? ['--stream', jobs[0]!.stream, '--prompt-file', brief, '--model', 'opus']
      : ['--dag', manifest, '--append-window-sec', '0']
  const code = await runKovoDispatch([...launch, '--pool', 'local', ...(s.argv ?? [])], {
    env: f.env,
    cwd: f.repo,
    stdout: { write: (c: string) => ((summary += c), true) },
    stderr,
    runBatch,
    mergeTrain,
    ...(s.mergeSpawnSync ? { mergeSpawnSync: s.mergeSpawnSync } : {}),
    signalTarget: new EventEmitter(),
  })
  const log = `${lines.join('\n')}\n${summary}`
  return { code, log, lines, events, enqueued, bases, summary }
}

/** A promise resolved the first time `hit` matches a dispatcher log line. */
export function whenLine(hit: RegExp) {
  let release = () => {}
  const seen = new Promise<void>(r => (release = r))
  return { seen, onLine: (l: string) => void (hit.test(l) && release()) }
}

export const UP = { stream: 'up' }
export const DOWN = { stream: 'down', dependsOn: ['up'] }
export const row = (r: { summary: string }, id: string) =>
  r.summary.split('\n').findLast(l => l.startsWith(`${id} | `)) ?? ''

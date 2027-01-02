/**
 * Real-git fixture of the `--dag` early-start tests: the real dispatcher (`runKovoDispatch`), the real `job-done` hook
 * and the real pre-enqueue check. The first hook of a test process, and the first child of each kind that the dispatcher
 * starts (`IN_HERE`), is the real child; later ones call the same code in this process, since loading it costs more CPU
 * than its own work. Only the LLM worker (a scripted commit in a worktree of the planned base) and
 * the merge train (a scripted `git merge --no-ff`) are replaced. The fixture's gate plan names the docs lane, so a check
 * costs git only.
 */
import assert from 'node:assert/strict'
import childProcess, { execFile, spawnSync, type ChildProcess } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { PassThrough } from 'node:stream'
import { after } from 'node:test'
import { promisify } from 'node:util'
import { plainGit } from '../../scripts/lib/kovo-dispatch-dag-early-record.mts'
import {
  type Git,
  replayOwnChange,
  type ReplayInput,
} from '../../scripts/lib/kovo-dispatch-dag-early-replay.mts'
import { main as kernelChildMain } from '../../scripts/lib/kovo-dispatch-kernel-overlap.mts'
import { jobDoneEnv } from '../../scripts/run-batch-report.mts'
import { COPYABLE, copyPrepared, gitScript } from './git-script.ts'
import { hermeticHostEnv } from './hermetic-host-env.ts'
import {
  type CliMain,
  type CliRunResult,
  exactEnv,
  runCliBeside,
  runCliInProcess,
} from './run-cli-in-process.ts'
import { spawnFromSmallParent } from './spawn-from-small-parent.ts'

export type Rec = Record<string, any>
// A literal import (the test graph reads it); the dispatcher ships no declarations.
// @ts-expect-error TS7016: untyped .mjs
const dispatcher: unknown = await import('../../scripts/kovo-dispatch.mjs')
const { main: dispatchMain, runKovoDispatch } = dispatcher as {
  main: CliMain
  runKovoDispatch: (argv: string[], deps: Rec) => Promise<number>
}

// Read once: a CLI running in this process swaps TMPDIR for its own case's.
const TMP = tmpdir()
// One case starts over 100 git children from this process, which holds the whole dispatcher.
after(spawnFromSmallParent())
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

const GATE = `#!/usr/bin/env bash
echo '{"mode":"docs-only","reason":"fixture","fastTestMode":"none","runStrictScope":false}'
`

/** The repository every fixture copies, committed once per test process. */
let prepared: { readonly repo: string; readonly base: string } | undefined
function preparedRepo(env: NodeJS.ProcessEnv) {
  if (prepared) return prepared
  const root = realpathSync(mkdtempSync(join(TMP, 'kovo-dag-early-base-')))
  roots.push(root)
  const repo = join(root, 'repo')
  const files = {
    'docs/shared.md': 'one\ntwo\nthree\n',
    'scripts/kovo-dispatch.mjs': '// fixture\n',
    'scripts/worker-gate.sh': GATE,
    'scripts/kernel-manifest.json': '{"files":["src/kernel.md"]}\n',
  }
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  const init = `git init -q -b main\n${COPYABLE}\ngit add -A; git commit -q -m init; git rev-parse HEAD`
  return (prepared = { repo, base: gitScript({ cwd: repo, env }, init) })
}

export function fixture() {
  const root = realpathSync(mkdtempSync(join(TMP, 'kovo-dag-early-')))
  roots.push(root)
  const env = hermeticHostEnv(join(root, 'host'), {
    KOVO_POOL_OFF: '1',
    KOVO_WORKTREES_DIR: join(root, 'wt'),
  })
  const repo = join(root, 'repo')
  // Throws with `status` / `stdout` / `stderr` like execFileSync: `gitPort` reads them.
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', env })
    if (r.status === 0) return r.stdout.trim()
    const { status, stdout, stderr } = r
    throw Object.assign(new Error(`git ${args.join(' ')}: ${stderr}`), { status, stdout, stderr })
  }
  const put = (cwd: string, files: Record<string, string | null>, msg: string) => {
    for (const [rel, body] of Object.entries(files)) {
      const path = join(cwd, rel)
      mkdirSync(dirname(path), { recursive: true })
      if (body === null) rmSync(path)
      else writeFileSync(path, body)
    }
    return gitScript({ cwd, env }, 'git add -A; git commit -q -m "$1"; git rev-parse HEAD', msg)
  }
  const { repo: from, base } = preparedRepo(env)
  copyPrepared(from, repo)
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

const isJobDone = (argv: readonly string[]) =>
  argv[0]?.endsWith('/scripts/kovo-dispatch.mjs') === true && argv[1] === 'job-done'
const jobDone = (argv: readonly string[], cwd: string, env: NodeJS.ProcessEnv) =>
  runCliInProcess(dispatchMain, argv.slice(1), { cwd, env: exactEnv(env) })

/** The `job-done` hook command run-batch would start: the first as that child, the rest through its `main`. */
let hookChildRan = false
async function runHook(f: Fixture, command: string, env: NodeJS.ProcessEnv): Promise<string> {
  if (!hookChildRan) {
    hookChildRan = true
    return (await promisify(execFile)('sh', ['-c', command], { cwd: f.repo, env })).stderr
  }
  // The shell itself splits the command, so the quoting run-batch relies on stays covered.
  const split = `eval "set -- $1"; for a; do printf '%s\\n' "$a"; done`
  const argv = gitScript({ cwd: f.repo, env }, split, command).split('\n').slice(1)
  assert.ok(isJobDone(argv), command)
  const r = await jobDone(argv, f.repo, env)
  assert.equal(r.status, 0, r.stderr)
  return r.stderr
}

type Started = [argv: readonly string[], cwd: string, env: NodeJS.ProcessEnv]
// Beside other runs: the `job-done` that waits for it may have the turn.
const kernelChild = (...[[script = '', ...argv], cwd, env]: Started) =>
  runCliBeside(a => kernelChildMain(a, process), argv, { script, cwd, env })
/** The dispatcher's own children, by the script and the first argument it starts node with. */
const IN_HERE: Record<string, (...started: Started) => Promise<CliRunResult>> = {
  'kovo-dispatch.mjs job-done': jobDone,
  'kovo-dispatch-kernel-overlap.mts --pre-enqueue-child': kernelChild,
  'kovo-dispatch-kernel-overlap.mts --pre-review-guard-child': kernelChild,
  'kovo-dispatch-dag-early-replay-child.mts {': ([script = '', at = ''], cwd, env) => {
    const replay = () => {
      const input = { ...(JSON.parse(at) as Omit<ReplayInput, 'env'>), env: process.env }
      process.stdout.write(JSON.stringify(replayOwnChange(plainGit, input)))
      return 0
    }
    return runCliBeside(replay, [], { script, cwd, env })
  },
}
/** Behind the child the dispatcher asks `spawn` for. */
function childInHere(run: Promise<CliRunResult>): ChildProcess {
  const [stdout, stderr] = [new PassThrough(), new PassThrough()]
  const stdio = [null, stdout, stderr]
  const child = Object.assign(new EventEmitter(), { stdout, stderr, stdio, kill: () => false })
  const settled = run.then(
    r => {
      stdout.end(r.stdout)
      stderr.end(r.stderr)
      return r.status
    },
    (error: Error) => void child.emit('error', error),
  )
  const drained = [stdout, stderr].map(s => new Promise(r => s.once('end', r)))
  void Promise.all([settled, ...drained]).then(([code]) => {
    child.emit('exit', code, null)
    child.emit('close', code, null)
  })
  return child as unknown as ChildProcess
}
const nodeSpawn = childProcess.spawn
const childRan = new Set<string>()
childProcess.spawn = new Proxy(nodeSpawn, {
  apply(target, self, params) {
    const [, args, options] = params as [string, readonly string[] | undefined, Rec | undefined]
    const given = Array.isArray(args) ? args : []
    const argv = given.slice(given.indexOf(process.execPath) + 1) // after the shell that watches over some of them
    const [script = '', first = ''] = argv
    const kind = `${basename(script)} ${first.startsWith('{') ? '{' : first}`
    const inHere = IN_HERE[kind]
    if (inHere === undefined || !childRan.has(kind)) {
      childRan.add(kind)
      return Reflect.apply(target, self, params)
    }
    return childInHere(inHere(argv, options!.cwd, options!.env))
  },
})
syncBuiltinESMExports()
after(() => {
  childProcess.spawn = nodeSpawn
  syncBuiltinESMExports()
})

/** Housekeeping starts once per test process; later runs find it done a moment ago (housekeeping-throttle.mts). */
let housekept = false
function throttleHousekeeping(env: Rec): void {
  // The one real run finds a ledger to measure, as the later ones used to.
  writeFileSync(join(env.KOVO_STATE_DIR, housekept ? 'housekeeping.last-run' : 'notes.jsonl'), '')
  housekept = true
}

/** What `branch` would add to main: its files, its commits, its parent and main, in one git child. */
const ADDS = `git diff --name-only "main...$1"; echo --; git log --format=%s "main..$1"; echo --
git rev-parse "$1^" main`

export async function run(f: Fixture, s: Scenario) {
  throttleHousekeeping(f.env)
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
        stderr.write(await runHook(f, opts.onJobDone, jobDoneEnv(done, f.env)))
      }
      out.push(done)
    }
    return { exitCode: 0, jobs: out }
  }
  const land = async (branch: string) => {
    const stream = branch.slice('agents/'.length)
    const parts = gitScript({ cwd: f.repo, env: f.env }, ADDS, branch).split(/^--$/m)
    const [files, commits, heads] = parts.map(p => p.split('\n').filter(Boolean))
    enqueued[stream] = { files: files!, commits: commits!, parent: heads![0]!, main: heads![1]! }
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

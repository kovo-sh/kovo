/**
 * The worker's half of "a coding session's test files run on a free tests-only machine" (coordinator: session-tests-broker.mts).
 *
 * Session (`runTestFiles`, behind scripts/session-tests.mts and the self-check's worker-self-check-run.mts): start the
 * files here at once, snapshot the worktree as a commit object, and put a request for the files that had to wait into the
 * channel folder. The answer file decides what still starts here:
 *
 *   {"kind":"taken","node":"m","files":[..]}        a machine took these files: none of them starts here any more
 *                                                   again, by another machine: that one runs these (a fault list)
 *   {"kind":"back","files":[..]}                    it will not run these: they run here
 *   {"kind":"waits","files":[..]}                   no machine has the list any more, and one is waited for to run these
 *   {"kind":"proven","files":[..]}                  every case of these ran and passed there
 *   {"kind":"open","files":[{"file":..,"reason":..}]}  it did not prove these: they run here
 *   {"kind":"end"}                                  nothing more comes: what has no verdict runs here
 *
 * `proven` and `open` come once per batch of the machine, in any order, and a file gets one of them at most.
 *
 * `end` is written by the shell that holds the answer file on this node, once its input ends, however the coordinator died
 * (session-tests-broker.mts `openAnswer`). So a taken run always ends, and no side needs a time limit. A cut line, or one
 * that names a file nobody asked for, makes the whole answer void: every file it spoke for runs here.
 *
 * With a budget (`TestBudget`, the self-check) a taken file may still start here while the budget lasts, and nobody waits for a
 * machine once nothing runs or may start here: see worker-self-check-run.mts.
 *
 * For a planted fault (`FaultRun`, session-tests-fault.mts) the snapshot is of another tree, and the request is of kind
 * `fault`. The coordinator then opens the answer at once, so that `end` comes even if no machine does. The files wait for a
 * machine first: they start here after `waitMs`, or as soon as none will have them. A machine that comes later
 * takes what has not started, as in any other run; the session says what it starts (`<id>.started.json`), so that no machine
 * gets or is leased for that. An `open` row with a `red` is an answer, not a file to run again. In any other run `red` is not
 * read.
 *
 * The channel is a folder of the worktree (`SESSION_TESTS_DIR`, git-excluded with the inbox) that `worker-exec`, the
 * parent of the session, opens and removes (`openSessionTests`). It announces each request as one stderr line, then what the
 * session of a fault run started, and the end: the request is withdrawn or its session process is gone. Without the folder
 * everything runs here.
 *
 * Nobody but the session reads these verdicts: the pre-queue check and the merge gate run the files themselves.
 */
import { type ChildProcess, spawn, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  utimesSync,
} from 'node:fs'
import { availableParallelism, constants } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { writeFileAtomic } from './atomic-write.mts'
import { legacyPidOnlyAlive } from './boot-safe-lock.mts'
import { WORKTREE_CHECKPOINT_EXCLUDES } from './kovo-dispatch-timeout-rescue.mjs'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { readStateRecord } from './state-record-read.mts'
import { SESSION_TESTS_DIR } from './worker-inbox.mts'

/**
 * Node's arguments that keep the `.test.mjs` files among `args` from forcing each small file onto the disk, as the merge gate
 * runs them (tests/helpers/mjs-suite-run.ts). On 2027-01-02 one session's runs by hand kept a worker's disk 84% busy.
 */
export function noForcedWrites(root: string, args: readonly string[]): string[] {
  const preload = join(root, 'tests/helpers/no-forced-disk-writes-preload.mjs')
  if (!args.some(a => a.endsWith('.test.mjs')) || !existsSync(preload)) return []
  return ['--import', pathToFileURL(preload).href]
}

type Env = NodeJS.ProcessEnv
type Say = (line: string) => void
const errText = (err: unknown) => String((err as Error)?.message ?? err).split('\n')[0]
const isStrings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(s => typeof s === 'string')

// --- the protocol ---------------------------------------------------------------------------------------------

export interface SessionTestsRequest {
  readonly id: string
  /** `fault`: the tests of a tree with a planted fault. A session of an older checkout names no kind: `tests`. */
  readonly kind: 'tests' | 'fault'
  /** The commit of the worktree as it is, and the commit it is compared with (an ancestor). */
  readonly sha: string
  readonly base: string
  readonly files: readonly string[]
  /**
   * Of a fault list: the test file behind each of `files`, which are generated ones (session-tests-fault-list.mts). Null:
   * they are the test files.
   */
  readonly behind: readonly string[] | null
}
export type SessionTestsNotice =
  | {
      readonly state: 'asked'
      readonly stream: string
      readonly node: string
      readonly worktree: string
      readonly request: SessionTestsRequest
    }
  /** The session of a fault run started these files. */
  | {
      readonly state: 'started'
      readonly stream: string
      readonly id: string
      readonly files: readonly string[]
    }
  | { readonly state: 'over'; readonly stream: string; readonly id: string }

/** How a file failed on a machine, by its first failed case; `unloaded`: before any case, as the tree does not load. */
export interface Red {
  readonly kind: 'failed' | 'unloaded'
  readonly text: string
}
interface OpenRow {
  readonly file: string
  readonly reason: string
  /** Absent: the file did not run to its end there, or the coordinator is an older one. */
  readonly red?: Red
}

export type AnswerLine =
  | { readonly kind: 'taken'; readonly node: string; readonly files: readonly string[] }
  | { readonly kind: 'back' | 'waits' | 'proven'; readonly files: readonly string[] }
  | { readonly kind: 'open'; readonly files: readonly OpenRow[] }
  | { readonly kind: 'end' }

const ID_RE = /^[0-9a-f]{24}$/
const SHA_RE = /^[0-9a-f]{40}$/
const REQUEST = '.request.json'
const channelDir = (worktree: string) => join(worktree, SESSION_TESTS_DIR)
export const requestPath = (worktree: string, id: string): string =>
  join(channelDir(worktree), `${id}${REQUEST}`)
export const answerPath = (worktree: string, id: string): string =>
  join(channelDir(worktree), `${id}.answer.jsonl`)
const startedPath = (worktree: string, id: string) =>
  join(channelDir(worktree), `${id}.started.json`)
const removeRequest = (worktree: string, id: string) => {
  for (const path of [requestPath, answerPath, startedPath])
    rmSync(path(worktree, id), { force: true })
}

function readRequest(v: unknown): SessionTestsRequest | null {
  const o = v as Partial<SessionTestsRequest> | null
  if (typeof o?.id !== 'string' || !ID_RE.test(o.id) || !isStrings(o.files)) return null
  if (!SHA_RE.test(String(o.sha)) || !SHA_RE.test(String(o.base))) return null
  const kind = o.kind === 'fault' ? 'fault' : 'tests'
  const behind = o.behind ?? null // a session of an older checkout has no lists
  if (behind !== null && !(isStrings(behind) && behind.length === o.files.length)) return null
  return { id: o.id, kind, sha: String(o.sha), base: String(o.base), files: o.files, behind }
}

/** A request file: the request and the pid of its session process. */
function readAsked(v: unknown): { request: SessionTestsRequest; pid: number } | null {
  const request = readRequest(v)
  const pid = (v as { readonly pid?: unknown } | null)?.pid
  return request && typeof pid === 'number' ? { request, pid } : null
}

const MARKER = '[kovo-dispatch] SESSION_TESTS b64='
const noticeLine = (n: SessionTestsNotice) =>
  `${MARKER}${Buffer.from(JSON.stringify(n), 'utf8').toString('base64')}`

/** The notice of one job-log line; null: it is none. */
export function parseSessionTestsNotice(line: string): SessionTestsNotice | null {
  if (!line.startsWith(MARKER)) return null
  let v: unknown
  try {
    v = JSON.parse(Buffer.from(line.slice(MARKER.length).trim(), 'base64').toString('utf8'))
  } catch {
    return null // a torn line asks for nothing: the files run in the session
  }
  const o = v as Record<string, unknown> | null
  if (typeof o?.stream !== 'string') return null
  const { stream, state, id, node, worktree } = o
  if (state === 'over') return typeof id === 'string' ? { state, stream, id } : null
  if (state === 'started')
    return typeof id === 'string' && isStrings(o.files)
      ? { state, stream, id, files: o.files }
      : null
  const request = readRequest(o.request)
  if (state !== 'asked' || !request) return null
  if (typeof node !== 'string' || typeof worktree !== 'string') return null
  return { state, stream, node, worktree, request }
}

function readRed(v: unknown): { red?: Red } {
  const { kind, text } = (v ?? {}) as Record<string, unknown>
  if ((kind !== 'failed' && kind !== 'unloaded') || typeof text !== 'string') return {}
  return { red: { kind, text } }
}

/** One line of an answer to a request for `asked`; null: the answer is void. */
function parseAnswerLine(line: string, asked: ReadonlySet<string>): AnswerLine | null {
  let v: unknown
  try {
    v = JSON.parse(line)
  } catch {
    return null // a cut line
  }
  const { kind, node, files } = (v ?? {}) as Record<string, unknown>
  const known = (names: unknown): names is string[] =>
    isStrings(names) && names.every(f => asked.has(f))
  switch (kind) {
    case 'end':
      return { kind }
    case 'taken':
      return typeof node === 'string' && known(files) ? { kind, node, files } : null
    case 'back':
    case 'waits':
    case 'proven':
      return known(files) ? { kind, files } : null
    case 'open': {
      if (!Array.isArray(files)) return null
      const rows = files.map(f => ({
        ...{ file: f?.file as unknown, reason: String(f?.reason ?? '') },
        ...readRed(f?.red),
      }))
      return known(rows.map(r => r.file)) ? { kind, files: rows as OpenRow[] } : null
    }
    default:
      return null
  }
}

// --- worker-exec: the channel ---------------------------------------------------------------------------------

const SCAN_MS = 200

/** Open the worktree's channel and announce its requests until `close`, which removes it. Never throws into the job. */
export function openSessionTests(i: {
  readonly stream: string
  readonly node: string
  readonly worktree: string
  readonly announce: Say
}): { close(): void } {
  const worktree = resolve(i.worktree)
  const dir = channelDir(worktree)
  /** Announced requests -> their session process, and how many started files were announced. */
  const open = new Map<string, { readonly pid: number; started: number }>()
  const over = (id: string) => {
    open.delete(id)
    i.announce(noticeLine({ state: 'over', stream: i.stream, id }))
  }
  const scan = () => {
    const names = existsSync(dir) ? readdirSync(dir).filter(n => n.endsWith(REQUEST)) : []
    for (const [id, of] of open) {
      if (!names.includes(`${id}${REQUEST}`) || !legacyPidOnlyAlive(of.pid)) {
        removeRequest(worktree, id)
        over(id)
        continue
      }
      const read = readStateRecord(startedPath(worktree, id), v => (isStrings(v) ? v : null))
      const files = read.kind === 'parsed' ? read.value.slice(of.started) : []
      if (files.length === 0) continue
      of.started += files.length
      i.announce(noticeLine({ state: 'started', stream: i.stream, id, files }))
    }
    for (const name of names) {
      const id = name.slice(0, -REQUEST.length)
      const path = join(dir, name)
      if (open.has(id)) continue
      const read = readStateRecord(path, readAsked)
      if (read.kind === 'absent') continue // withdrawn meanwhile
      if (read.kind === 'unreadable' || read.value.request.id !== id) {
        rmSync(path, { force: true })
        continue
      }
      const { request, pid } = read.value
      open.set(id, { pid, started: 0 })
      const { stream, node } = i
      i.announce(noticeLine({ state: 'asked', stream, node, worktree, request }))
    }
  }
  const guarded = (run: () => void) => {
    try {
      run()
    } catch (err) {
      clearInterval(timer)
      i.announce(`[kovo-dispatch] SESSION_TESTS_OFF job=${i.stream} reason=${errText(err)}`)
    }
  }
  const timer = setInterval(() => guarded(scan), SCAN_MS)
  timer.unref()
  guarded(() => {
    rmSync(dir, { recursive: true, force: true }) // of a job that was killed
    mkdirSync(dir, { mode: 0o700 })
  })
  return {
    close: () => {
      clearInterval(timer)
      guarded(() => {
        for (const id of [...open.keys()]) over(id)
        rmSync(dir, { recursive: true, force: true })
      })
    },
  }
}

// --- the session ----------------------------------------------------------------------------------------------

function git(cwd: string, args: readonly string[], env: Env = process.env): string {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', env })
  if (r.status !== 0)
    throw new Error(`git ${args[0]}: ${(r.stderr || String(r.error)).trim().split('\n')[0]}`)
  return r.stdout.trim()
}

/**
 * The files of `tree` (the worktree itself, or another checkout of its repository) as a commit object on top of the
 * worktree's HEAD, in the worktree's repository. Branches, indexes and files stay as they are.
 */
export function snapshotWorktree(worktree: string, env: Env, tree = worktree): string {
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-session-tests-'))
  try {
    const index = join(tmp, 'index')
    // A copy of the tree's own index spares git from hashing every unchanged file.
    const real = indexOf(tree, env)
    if (real !== null) {
      copyFileSync(real, index)
      // Git trusts a file's size and time only if the file is older than the index. With the copy's own time, a change of the
      // second in which the index was written would go unseen.
      const second = Math.floor(statSync(real).mtimeMs / 1000)
      utimesSync(index, second, second)
    }
    const who = { NAME: 'kovo-session-tests', EMAIL: 'kovo-session-tests@localhost' }
    const own = {
      ...env,
      GIT_INDEX_FILE: index,
      GIT_DIR: git(worktree, ['rev-parse', '--absolute-git-dir'], env),
      GIT_WORK_TREE: tree,
      ...{ GIT_AUTHOR_NAME: who.NAME, GIT_AUTHOR_EMAIL: who.EMAIL },
      ...{ GIT_COMMITTER_NAME: who.NAME, GIT_COMMITTER_EMAIL: who.EMAIL },
    }
    git(tree, ['read-tree', '--reset', 'HEAD'], own) // nothing staged under an excluded path comes along
    const excludes = WORKTREE_CHECKPOINT_EXCLUDES.map(p => `:(exclude)${p}`)
    git(tree, ['add', '-A', '--', '.', ...excludes], own)
    const files = git(tree, ['write-tree'], own)
    return git(tree, ['commit-tree', files, '-p', 'HEAD', '-m', 'session tests snapshot'], own)
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

/** The index of the checkout `tree`; null: it has none (a bare copy of the files). */
function indexOf(tree: string, env: Env): string | null {
  const r = spawnSync('git', ['-C', tree, 'rev-parse', '--git-path', 'index'], {
    encoding: 'utf8',
    env,
  })
  const path = r.status === 0 ? resolve(tree, r.stdout.trim()) : null
  return path !== null && existsSync(path) ? path : null
}

/** The commit the branch is compared with: its fork point, as in worker-self-check.sh. */
function baseOf(worktree: string, env: Env): string {
  const landing = env.KOVO_LANDING_BASE || env.KOVO_GATE_BASE_REF || 'main'
  try {
    return git(worktree, ['merge-base', landing, 'HEAD'], env)
  } catch {
    return git(worktree, ['rev-parse', 'HEAD'], env) // no such ref on this node: HEAD is an ancestor too
  }
}

/** Put the request into the channel; null: there is none, or no snapshot could be taken. */
function ask(
  worktree: string,
  fault: FaultRun | null,
  files: readonly string[],
  env: Env,
  out: Say,
): string | null {
  if (!existsSync(channelDir(worktree))) return null
  try {
    const id = randomBytes(12).toString('hex')
    const request: SessionTestsRequest = {
      ...{ id, kind: fault ? 'fault' : 'tests', files, behind: fault?.behind ?? null },
      sha: snapshotWorktree(worktree, env, fault?.tree),
      base: baseOf(worktree, env),
    }
    writeFileAtomic(requestPath(worktree, id), JSON.stringify({ ...request, pid: process.pid }))
    return id
  } catch (err) {
    out(`session-tests: no machine asked (${errText(err)}); every file runs here`)
    return null
  }
}

/** The complete lines of `path` that came since the last call. */
function lineReader(path: string): () => string[] {
  let size = 0
  let read = 0
  return () => {
    const now = statSync(path, { throwIfNoEntry: false })?.size ?? 0
    if (now === size) return []
    size = now
    const lines = readFileSync(path, 'utf8').split('\n').slice(0, -1)
    const fresh = lines.slice(read)
    read = lines.length
    return fresh.filter(Boolean)
  }
}

type FileState =
  | { readonly at: 'queued' | 'running' }
  /** Of a fault run only: a machine may still come for it, so it does not start here yet. */
  | { readonly at: 'waiting' }
  /** A machine has it. */
  | { readonly at: 'handed'; readonly node: string }
  | ({ readonly at: 'ran-here' } & RunHere)
  | { readonly at: 'proven'; readonly node: string }
  /** Of a fault run only: a machine's failure is the answer. */
  | { readonly at: 'red'; readonly node: string; readonly red: Red }

export interface RunHere {
  readonly ok: boolean
  /** What it printed; in a fault run its TAP. */
  readonly output: string
  /** What ended it from outside. */
  readonly signal: NodeJS.Signals | null
}

const POLL_MS = 50

/** `files` are not started here any more once `ms` have passed since the first start; only they are offered to a machine. */
interface TestBudget {
  readonly files: ReadonlySet<string>
  readonly ms: number
}

/** The files run on the code of `tree`, whose fault they should notice. */
interface FaultRun {
  readonly tree: string
  /** A folder for the TAP of the files that run here. */
  readonly scratch: string
  /** As in `SessionTestsRequest`. */
  readonly behind: readonly string[] | null
  /** When a request that no coordinator has heard is given up. */
  readonly unheardMs: number
  /** The files wait for a machine for so long in all, then start here. It ends nothing: a machine may still come. */
  readonly waitMs: number
}

export interface TestFilesResult {
  readonly here: ReadonlyMap<string, RunHere>
  /** Files that a machine ran and proved -> its name. */
  readonly proven: ReadonlyMap<string, string>
  /** Files that failed on a machine, in a fault run; always empty in any other, where they run here again. */
  readonly red: ReadonlyMap<string, { readonly node: string; readonly red: Red }>
  /** Without a verdict when the budget was spent; always empty without a budget. */
  readonly notRun: readonly string[]
  readonly elapsedMs: number
}

/** The top of the checkout around `dir` (without one: `dir`), and `dir` as git names it. */
export function topOf(dir: string, env: Env): { readonly root: string; readonly cwd: string } {
  const top = spawnSync('git', ['-C', dir, 'rev-parse', '--show-toplevel'], {
    encoding: 'utf8',
    env,
  })
  const cwd = realpathSync(dir)
  return { root: top.status === 0 ? top.stdout.trim() : cwd, cwd }
}

/** Run `named` (paths as given from `cwd`); resolves to the exit code. */
export async function runSessionTests(
  named: readonly string[],
  io: { readonly cwd: string; readonly env: Env; readonly out: Say },
): Promise<number> {
  const { out } = io
  const { root, cwd } = topOf(io.cwd, io.env)
  const files = [...new Set(named.map(f => relative(root, resolve(cwd, f))))]
  const { here, proven } = await runTestFiles(files, {
    ...{ root, env: io.env, out, budget: null, showPassed: false, fault: null },
    jobs: Number(io.env.KOVO_FAST_TEST_JOBS) || Math.max(1, availableParallelism() - 1),
  })
  const red = [...here].filter(([, r]) => !r.ok)
  for (const [f, r] of red) out(`\n== FAILED ${f}\n${r.output.trimEnd()}`)
  out(
    `\nsession-tests: ${files.length} file(s), ${red.length} failed; ${ranWhere({ here, proven })}`,
  )
  return red.length > 0 ? 1 : 0
}

/** `ran 3 here, 21 on m`. */
export function ranWhere({
  here,
  proven,
}: {
  readonly here: { readonly size: number }
  readonly proven: TestFilesResult['proven']
}): string {
  const there = new Map<string, number>()
  for (const node of proven.values()) there.set(node, (there.get(node) ?? 0) + 1)
  return `ran ${[`${here.size} here`, ...[...there].map(([m, n]) => `${n} on ${m}`)].join(', ')}`
}

/** Run `files` (relative to `root`), started in the given order, each in a `node --test` process of its own. */
export async function runTestFiles(
  files: readonly string[],
  io: {
    readonly root: string
    readonly env: Env
    readonly out: Say
    readonly jobs: number
    readonly budget: TestBudget | null
    /** Print the output of a passing file too. */
    readonly showPassed: boolean
    readonly fault: FaultRun | null
  },
): Promise<TestFilesResult> {
  const { root, out, budget, fault } = io
  const jobs = Math.max(1, io.jobs)
  const state = new Map<string, FileState>(
    files.map(f => [f, { at: fault ? 'waiting' : 'queued' }]),
  )
  const asked = new Set(files)
  const children = new Set<ChildProcess>()
  const { NODE_TEST_CONTEXT: _parent, ...env } = io.env // else the files report to a runner around us and exit 0
  const began = performance.now()
  const mayStart = (file: string) =>
    !budget?.files.has(file) || performance.now() - began < budget.ms
  /** Ends the current wait of the loop below. */
  let wake = () => {}
  let id: string | null = null
  /** What a fault run started here, in order. */
  const startedHere: string[] = []
  /** When the files were first offered to the machines. */
  let askedAt = began
  /** The machines that were said to have the run. */
  const took = new Set<string>()
  /** One file is settled; a fault run says so at its end. */
  const settled: Say = line => void (fault || out(line))

  /** Tell the coordinator, so that no machine gets `file`. */
  const noteStart = (file: string) => {
    if (!fault || id === null || !existsSync(requestPath(root, id))) return
    startedHere.push(file)
    try {
      writeFileAtomic(startedPath(root, id), JSON.stringify(startedHere))
    } catch (err) {
      out(`session-tests: a machine may run ${file} too (${errText(err)}); the run here counts`)
    }
  }
  const start = (file: string) => {
    state.set(file, { at: 'running' })
    noteStart(file)
    const t0 = performance.now()
    // One process, as on the machine: a file that does not load is then named with its error.
    const tap = fault && join(fault.scratch, `${randomBytes(6).toString('hex')}.tap`)
    const report = tap
      ? ['--test-isolation=none', '--test-reporter=tap', `--test-reporter-destination=${tap}`]
      : ['--test-reporter=spec']
    const cwd = fault?.tree ?? root
    const child = spawn(
      process.execPath,
      [...noForcedWrites(cwd, [file]), '--test', ...report, file],
      {
        ...{ cwd, env },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    children.add(child)
    const chunks: Buffer[] = []
    child.stdout.on('data', (c: Buffer) => chunks.push(c))
    child.stderr.on('data', (c: Buffer) => chunks.push(c))
    const ended = (ok: boolean, why: string, signal: NodeJS.Signals | null = null) => {
      if (!children.delete(child)) return
      const printed = `${Buffer.concat(chunks).toString('utf8')}${why}`
      const output = tap === null ? printed : existsSync(tap) ? readFileSync(tap, 'utf8') : ''
      state.set(file, { at: 'ran-here', ok, output, signal })
      const s = ((performance.now() - t0) / 1000).toFixed(1)
      if (ok && io.showPassed) out(output.trimEnd())
      settled(ok ? `ok ${file} (${s}s)` : `FAILED ${file} (${s}s; output below)`)
      wake()
    }
    child.on('error', err => ended(false, `${err.message}\n`))
    child.on('close', (code, signal) =>
      ended(code === 0, signal ? `ended by ${signal}\n` : '', signal),
    )
  }

  /** Files that wait for a machine or that one has, or also those it settled, run here after all. */
  const takeBack = (which: (file: string, s: FileState) => boolean) => {
    for (const [file, s] of state) if (which(file, s)) state.set(file, { at: 'queued' })
  }
  const handed = (only: readonly string[] | null) => (file: string, s: FileState) =>
    (s.at === 'handed' || s.at === 'waiting') && (only === null || only.includes(file))
  const isWaiting = (_file: string, s: FileState) => s.at === 'waiting'
  /** Apply one answer line; false: nothing more is read. */
  const apply = (line: string): boolean => {
    const a = parseAnswerLine(line, asked)
    switch (a?.kind) {
      case 'taken':
        for (const f of a.files) {
          const at = state.get(f)?.at
          if (at === 'queued' || at === 'waiting' || at === 'handed')
            state.set(f, { at: 'handed', node: a.node })
        }
        takeBack(isWaiting) // no machine may run these
        if (!took.has(a.node)) out(`session-tests: ${a.node} took the run`)
        took.add(a.node)
        return true
      case 'back':
        takeBack(handed(a.files))
        return true
      case 'waits':
        takeBack(handed(null)) // what it does not name, no machine will run
        for (const f of a.files) if (state.get(f)?.at === 'queued') state.set(f, { at: 'waiting' })
        return true
      case 'open':
        for (const { file, reason, red } of a.files) {
          const s = state.get(file)
          if (s?.at !== 'handed') continue
          if (fault && red) {
            state.set(file, { at: 'red', node: s.node, red })
            continue
          }
          // A fault run prints a line per file: of a lost machine the reason is its whole last output.
          const why = fault ? reason.split(': ', 1)[0] : reason
          out(`${mayStart(file) ? 'runs here again' : 'no verdict'}: ${file} (${why})`)
        }
        takeBack(handed(a.files.map(f => f.file)))
        return true
      case 'proven':
        for (const f of a.files) {
          const s = state.get(f)
          if (s?.at !== 'handed') continue // it was started here first: that run decides
          state.set(f, { at: 'proven', node: s.node })
          settled(`ok ${f} (${s.node})`)
        }
        return true
      case 'end':
        takeBack(handed(null))
        return false
      case undefined:
        out('session-tests: the answer is damaged; its files run here')
        takeBack((f, s) => handed(null)(f, s) || s.at === 'proven' || s.at === 'red')
        return false
    }
  }

  const filesAt = (at: FileState['at']) =>
    [...state].flatMap(([file, s]) => (s.at === at ? [file] : []))
  const startMore = () => {
    while (children.size < jobs) {
      // A machine starts with the last file of its list, so the two meet in the middle.
      const next = filesAt('queued').find(mayStart) ?? (budget && filesAt('handed').find(mayStart))
      if (!next) return
      start(next)
    }
  }

  const withdraw = () => {
    if (id !== null) removeRequest(root, id)
  }
  let heard = false
  /** Whether a request that nobody has answered yet can still be answered. */
  const mayBeAnswered = (request: string, unheardMs: number): boolean => {
    if (!heard && existsSync(answerPath(root, request))) {
      heard = true
      out('session-tests: waits for a free machine')
    }
    if (!existsSync(requestPath(root, request))) return false // the channel is closed
    return heard || performance.now() - askedAt < unheardMs
  }
  /** Why the files that wait for a machine start here now; null: they wait on. */
  const waitIsOver = (run: FaultRun): string | null => {
    if (id === null || !mayBeAnswered(id, run.unheardMs)) return 'nobody answers'
    return performance.now() - askedAt < run.waitMs ? null : 'no machine is free yet'
  }
  const onSignal = (signal: NodeJS.Signals) => {
    withdraw()
    for (const child of children) child.kill('SIGTERM')
    process.exit(128 + constants.signals[signal])
  }
  process.once('SIGTERM', onSignal)
  process.once('SIGINT', onSignal)
  try {
    startMore() // before the snapshot: no file waits for a machine that may not exist
    const offered = files.filter(f => !budget || budget.files.has(f))
    if (fault || offered.some(f => state.get(f)?.at === 'queued'))
      id = ask(root, fault, offered, env, out)
    askedAt = performance.now()
    if (id === null) takeBack(isWaiting)
    let answer = id === null ? null : lineReader(answerPath(root, id))
    for (;;) {
      if (answer && !answer().every(apply)) answer = null
      const why = fault && filesAt('waiting').length > 0 ? waitIsOver(fault) : null
      if (why !== null) {
        takeBack(isWaiting)
        out(`session-tests: ${why}; the files run here`)
      }
      startMore()
      const elsewhere = filesAt('waiting').length + (budget ? 0 : filesAt('handed').length)
      if (children.size === 0 && elsewhere === 0) break
      await new Promise<void>(next => {
        const timer = setTimeout(next, POLL_MS)
        wake = () => (clearTimeout(timer), next())
      })
    }
  } finally {
    withdraw()
    process.off('SIGTERM', onSignal)
    process.off('SIGINT', onSignal)
  }

  const here = new Map<string, RunHere>()
  const proven = new Map<string, string>()
  const red = new Map<string, { node: string; red: Red }>()
  const notRun: string[] = []
  for (const [file, s] of state)
    if (s.at === 'ran-here') here.set(file, s)
    else if (s.at === 'proven') proven.set(file, s.node)
    else if (s.at === 'red') red.set(file, s)
    else notRun.push(file)
  return { here, proven, red, notRun, elapsedMs: performance.now() - began }
}

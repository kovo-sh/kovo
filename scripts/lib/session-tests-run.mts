/**
 * The worker's half of "a coding session's test files run on a free tests-only machine" (coordinator: session-tests-broker.mts).
 *
 * Session (`runTestFiles`, behind scripts/session-tests.mts and the self-check's worker-self-check-run.mts): start the
 * files here at once, snapshot the worktree as a commit object, and put a request for the files that had to wait into the
 * channel folder. The answer file decides what still starts here:
 *
 *   {"kind":"taken","node":"m","files":[..]}        a machine took these files: none of them starts here any more
 *   {"kind":"back","files":[..]}                    it will not run these: they run here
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
 * The channel is a folder of the worktree (`SESSION_TESTS_DIR`, git-excluded with the inbox) that `worker-exec`, the
 * parent of the session, opens and removes (`openSessionTests`). It announces each request as one stderr line, and again once
 * the request is withdrawn or its session process is gone. Without the folder everything runs here.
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
} from 'node:fs'
import { availableParallelism, constants } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { writeFileAtomic } from './atomic-write.mts'
import { legacyPidOnlyAlive } from './boot-safe-lock.mts'
import { WORKTREE_CHECKPOINT_EXCLUDES } from './kovo-dispatch-timeout-rescue.mjs'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { readStateRecord } from './state-record-read.mts'
import { SESSION_TESTS_DIR } from './worker-inbox.mts'

type Env = NodeJS.ProcessEnv
type Say = (line: string) => void
const errText = (err: unknown) => String((err as Error)?.message ?? err).split('\n')[0]
const isStrings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(s => typeof s === 'string')

// --- the protocol ---------------------------------------------------------------------------------------------

export interface SessionTestsRequest {
  readonly id: string
  /** The commit of the worktree as it is, and the commit it is compared with (an ancestor). */
  readonly sha: string
  readonly base: string
  readonly files: readonly string[]
}
export type SessionTestsNotice =
  | {
      readonly state: 'asked'
      readonly stream: string
      readonly node: string
      readonly worktree: string
      readonly request: SessionTestsRequest
    }
  | { readonly state: 'over'; readonly stream: string; readonly id: string }

export type AnswerLine =
  | { readonly kind: 'taken'; readonly node: string; readonly files: readonly string[] }
  | { readonly kind: 'back' | 'proven'; readonly files: readonly string[] }
  | {
      readonly kind: 'open'
      readonly files: readonly { readonly file: string; readonly reason: string }[]
    }
  | { readonly kind: 'end' }

const ID_RE = /^[0-9a-f]{24}$/
const SHA_RE = /^[0-9a-f]{40}$/
const REQUEST = '.request.json'
const channelDir = (worktree: string) => join(worktree, SESSION_TESTS_DIR)
export const requestPath = (worktree: string, id: string): string =>
  join(channelDir(worktree), `${id}${REQUEST}`)
export const answerPath = (worktree: string, id: string): string =>
  join(channelDir(worktree), `${id}.answer.jsonl`)

function readRequest(v: unknown): SessionTestsRequest | null {
  const o = v as Partial<SessionTestsRequest> | null
  if (typeof o?.id !== 'string' || !ID_RE.test(o.id) || !isStrings(o.files)) return null
  if (!SHA_RE.test(String(o.sha)) || !SHA_RE.test(String(o.base))) return null
  return { id: o.id, sha: String(o.sha), base: String(o.base), files: o.files }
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
  const request = readRequest(o.request)
  if (state !== 'asked' || !request) return null
  if (typeof node !== 'string' || typeof worktree !== 'string') return null
  return { state, stream, node, worktree, request }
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
    case 'proven':
      return known(files) ? { kind, files } : null
    case 'open': {
      if (!Array.isArray(files)) return null
      const rows = files.map(f => ({ file: f?.file as unknown, reason: String(f?.reason ?? '') }))
      return known(rows.map(r => r.file))
        ? { kind, files: rows as { file: string; reason: string }[] }
        : null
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
  /** Announced requests -> their session process. */
  const open = new Map<string, number>()
  const over = (id: string) => {
    open.delete(id)
    i.announce(noticeLine({ state: 'over', stream: i.stream, id }))
  }
  const scan = () => {
    const names = existsSync(dir) ? readdirSync(dir).filter(n => n.endsWith(REQUEST)) : []
    for (const [id, pid] of open)
      if (!names.includes(`${id}${REQUEST}`) || !legacyPidOnlyAlive(pid)) {
        for (const path of [requestPath(worktree, id), answerPath(worktree, id)])
          rmSync(path, { force: true })
        over(id)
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
      open.set(id, pid)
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

/** The worktree as a commit object on top of HEAD; branch, index and files stay as they are. */
export function snapshotWorktree(worktree: string, env: Env): string {
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-session-tests-'))
  try {
    const index = join(tmp, 'index')
    // A copy of the real index spares git from hashing every unchanged file.
    const real = resolve(worktree, git(worktree, ['rev-parse', '--git-path', 'index'], env))
    if (existsSync(real)) copyFileSync(real, index)
    const who = { NAME: 'kovo-session-tests', EMAIL: 'kovo-session-tests@localhost' }
    const own = {
      ...env,
      GIT_INDEX_FILE: index,
      ...{ GIT_AUTHOR_NAME: who.NAME, GIT_AUTHOR_EMAIL: who.EMAIL },
      ...{ GIT_COMMITTER_NAME: who.NAME, GIT_COMMITTER_EMAIL: who.EMAIL },
    }
    git(worktree, ['read-tree', '--reset', 'HEAD'], own) // nothing staged under an excluded path comes along
    const excludes = WORKTREE_CHECKPOINT_EXCLUDES.map(p => `:(exclude)${p}`)
    git(worktree, ['add', '-A', '--', '.', ...excludes], own)
    const tree = git(worktree, ['write-tree'], own)
    return git(worktree, ['commit-tree', tree, '-p', 'HEAD', '-m', 'session tests snapshot'], own)
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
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
function ask(worktree: string, files: readonly string[], env: Env, out: Say): string | null {
  if (!existsSync(channelDir(worktree))) return null
  try {
    const id = randomBytes(12).toString('hex')
    const request = { id, sha: snapshotWorktree(worktree, env), base: baseOf(worktree, env), files }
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
  /** A machine has it. */
  | { readonly at: 'handed'; readonly node: string }
  | { readonly at: 'ran-here'; readonly ok: boolean; readonly output: string }
  | { readonly at: 'proven'; readonly node: string }

const POLL_MS = 50

/** `files` are not started here any more once `ms` have passed since the first start; only they are offered to a machine. */
interface TestBudget {
  readonly files: ReadonlySet<string>
  readonly ms: number
}

interface TestFilesResult {
  readonly here: ReadonlyMap<string, { readonly ok: boolean; readonly output: string }>
  /** Files that a machine ran and proved -> its name. */
  readonly proven: ReadonlyMap<string, string>
  /** Without a verdict when the budget was spent; always empty without a budget. */
  readonly notRun: readonly string[]
  readonly elapsedMs: number
}

/** Run `named` (paths as given from `cwd`); resolves to the exit code. */
export async function runSessionTests(
  named: readonly string[],
  io: { readonly cwd: string; readonly env: Env; readonly out: Say },
): Promise<number> {
  const { out } = io
  const top = spawnSync('git', ['-C', io.cwd, 'rev-parse', '--show-toplevel'], {
    encoding: 'utf8',
    env: io.env,
  })
  const cwd = realpathSync(io.cwd) // as git names the top level
  const root = top.status === 0 ? top.stdout.trim() : cwd
  const files = [...new Set(named.map(f => relative(root, resolve(cwd, f))))]
  const { here, proven } = await runTestFiles(files, {
    ...{ root, env: io.env, out, budget: null, showPassed: false },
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
export function ranWhere({ here, proven }: Pick<TestFilesResult, 'here' | 'proven'>): string {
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
  },
): Promise<TestFilesResult> {
  const { root, out, budget } = io
  const jobs = Math.max(1, io.jobs)
  const state = new Map<string, FileState>(files.map(f => [f, { at: 'queued' }]))
  const asked = new Set(files)
  const children = new Set<ChildProcess>()
  const { NODE_TEST_CONTEXT: _parent, ...env } = io.env // else the files report to a runner around us and exit 0
  const began = performance.now()
  const mayStart = (file: string) =>
    !budget?.files.has(file) || performance.now() - began < budget.ms
  /** Ends the current wait of the loop below. */
  let wake = () => {}

  const start = (file: string) => {
    state.set(file, { at: 'running' })
    const t0 = performance.now()
    const child = spawn(process.execPath, ['--test', '--test-reporter=spec', file], {
      ...{ cwd: root, env },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    children.add(child)
    const chunks: Buffer[] = []
    child.stdout.on('data', (c: Buffer) => chunks.push(c))
    child.stderr.on('data', (c: Buffer) => chunks.push(c))
    const ended = (ok: boolean, why: string) => {
      if (!children.delete(child)) return
      const output = `${Buffer.concat(chunks).toString('utf8')}${why}`
      state.set(file, { at: 'ran-here', ok, output })
      const s = ((performance.now() - t0) / 1000).toFixed(1)
      if (ok && io.showPassed) out(output.trimEnd())
      out(ok ? `ok ${file} (${s}s)` : `FAILED ${file} (${s}s; output below)`)
      wake()
    }
    child.on('error', err => ended(false, `${err.message}\n`))
    child.on('close', (code, signal) => ended(code === 0, signal ? `ended by ${signal}\n` : ''))
  }

  /** Files that a machine has, or also those it proved, run here after all. */
  const takeBack = (which: (file: string, s: FileState) => boolean) => {
    for (const [file, s] of state) if (which(file, s)) state.set(file, { at: 'queued' })
  }
  const handed = (only: readonly string[] | null) => (file: string, s: FileState) =>
    s.at === 'handed' && (only === null || only.includes(file))
  /** Apply one answer line; false: nothing more is read. */
  const apply = (line: string): boolean => {
    const a = parseAnswerLine(line, asked)
    switch (a?.kind) {
      case 'taken':
        for (const f of a.files)
          if (state.get(f)?.at === 'queued') state.set(f, { at: 'handed', node: a.node })
        out(`session-tests: ${a.node} took the run`)
        return true
      case 'back':
        takeBack(handed(a.files))
        return true
      case 'open':
        for (const { file, reason } of a.files)
          if (state.get(file)?.at === 'handed')
            out(`${mayStart(file) ? 'runs here again' : 'no verdict'}: ${file} (${reason})`)
        takeBack(handed(a.files.map(f => f.file)))
        return true
      case 'proven':
        for (const f of a.files) {
          const s = state.get(f)
          if (s?.at !== 'handed') continue // it was started here first: that run decides
          state.set(f, { at: 'proven', node: s.node })
          out(`ok ${f} (${s.node})`)
        }
        return true
      case 'end':
        takeBack(handed(null))
        return false
      case undefined:
        out('session-tests: the answer is damaged; its files run here')
        takeBack((_f, s) => s.at === 'handed' || s.at === 'proven')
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

  let id: string | null = null
  const withdraw = () => {
    if (id === null) return
    rmSync(requestPath(root, id), { force: true })
    rmSync(answerPath(root, id), { force: true })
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
    if (offered.some(f => state.get(f)?.at === 'queued')) id = ask(root, offered, env, out)
    let answer = id === null ? null : lineReader(answerPath(root, id))
    for (;;) {
      if (answer && !answer().every(apply)) answer = null
      startMore()
      if (children.size === 0 && (budget || filesAt('handed').length === 0)) break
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

  const here = new Map<string, { ok: boolean; output: string }>()
  const proven = new Map<string, string>()
  const notRun: string[] = []
  for (const [file, s] of state)
    if (s.at === 'ran-here') here.set(file, { ok: s.ok, output: s.output })
    else if (s.at === 'proven') proven.set(file, s.node)
    else notRun.push(file)
  return { here, proven, notRun, elapsedMs: performance.now() - began }
}

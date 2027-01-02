/**
 * The coordinator's half of "a coding session's test files run on a free tests-only machine" (session: session-tests-run.mts).
 *
 * Dispatcher (`serveSessionTests`): follow the job logs, where `worker-exec` announces the requests of its session, and run
 * each request in a process of its own (this file as a CLI). That process gets the request on its stdin, and the pipe stays
 * open for as long as the request counts: it ends when the session withdraws the request, the job ends, or the dispatcher
 * dies. Nobody waits for the process, and its faults are one line in the dispatch log: the job never notices.
 *
 * Run (`serveRequest`):
 *   1. fetch the snapshot commit from the worker's worktree into a ref of its own, deleted at the end;
 *   2. lease one tests-only machine, once no merge gate and no pre-queue check waits for one (`machinesWanted`). It looks
 *      again when one is given back (tests-only-wake.mts), and on a timer;
 *   3. run the files there as the pre-queue check's test-only shard (tests-only-gate.mts `runOnMachine`), one batch of as
 *      many files as the machine has free cores after the other, last file first: the session starts with the first one.
 *      When a gate or a check waits by the next batch, the rest goes back to the session;
 *   4. tell the session what `openFiles` proves, and what it does not: of each batch as soon as it is done, by its own
 *      receipt, and at the end of the files no such receipt settled. A file gets one verdict, the first.
 *
 * A planted-fault request (`kind: 'fault'`, session-tests-fault.mts) differs in three ways: its session waits for a machine for
 * a while before it starts anything, so the answer is open from the start; what the session then starts comes in on stdin and
 * leaves the queue; and it lets the ordinary requests and the earlier fault requests go first (session-tests-line.mts). Each
 * request has a process and a machine of its own, however many a session has open.
 *
 * A fault list (`behind`, session-tests-fault-list.mts) may have every machine: they take their batches from one queue. After
 * each machine it goes to the end of the line for the next. A machine that has to give way leaves the queue as it is, and
 * the list waits for one again; the session hears when none has it (`waits`). One that ended without a result for a file gets
 * no more of this list. What is left once no machine may join goes back to the session.
 *
 * Trust: the machine gets what a pre-queue shard gets, a commit and a file list, and its text passes `untrustedText` and
 * `quoteUntrusted` before a word of it reaches the session. The job log is a worker's word, so a request names its node
 * only, and the ssh host is the one of our own registry.
 */
import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  closeSync,
  existsSync,
  fstatSync,
  mkdtempSync,
  openSync,
  readSync,
  realpathSync,
  rmSync,
} from 'node:fs'
import type { Socket } from 'node:net'
import { isAbsolute, join } from 'node:path'
import { createInterface } from 'node:readline'
import { StringDecoder } from 'node:string_decoder'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { legacyPidOnlyAlive } from './boot-safe-lock.mts'
import { parseShardTestList } from './gate-batch-dispatch.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { execFilePromise, sshConnectArgs } from './pool-remote-run.mts'
import { SSH_KEEPALIVE_OPTS } from './pool-remote-ship.mts'
import { withPlacementLane } from './pool-scheduler-priority.mts'
import { preEnqueuePoolLibs } from './pre-enqueue-shard-run.mts'
import { spawnShardProcess } from './remote-sharded-gate.mts'
import { redOfPlanted, redOnMachine } from './session-tests-fault.mts'
import { joinSessionLine, type SessionLine, sessionLine } from './session-tests-line.mts'
import {
  type AnswerLine,
  answerPath,
  parseSessionTestsNotice,
  requestPath,
  type SessionTestsNotice,
  type SessionTestsRequest,
} from './session-tests-run.mts'
import { shellQuote } from './shell-quote.mts'
import {
  machinesWanted,
  openTestsOnlySide,
  runOnMachine,
  type TestsOnlyNode,
  type TestsOnlySide,
} from './tests-only-gate.mts'
import type { OpenFile } from './tests-only-failures.mts'
import { findJobLog } from './worker-inbox.mts'

const CLI = fileURLToPath(import.meta.url)
type Env = NodeJS.ProcessEnv
type Say = (line: string) => void
const errText = (err: unknown) => String((err as Error)?.message ?? err).split('\n')[0]

/** The first line the run's process reads from its stdin. Each later one is a list of files that the session started. */
interface BrokerJob {
  readonly repo: string
  /** ssh host of the worker; null: the worktree is on this node. */
  readonly host: string | null
  readonly worktree: string
  readonly request: SessionTestsRequest
}

// --- the dispatcher -------------------------------------------------------------------------------------------

const LOG_POLL_MS = 250
/** A job log appears once the job is placed, long before its session can ask for anything. */
const LOG_LOOK_MS = 2_000

interface Tail {
  readonly stream: string
  /** The newest log of this stream before this run. */
  readonly old: string | null
  path: string | null
  offset: number
  partial: string
  readonly decoder: StringDecoder
}

function newLines(t: Tail): string[] {
  if (t.path === null) return []
  const fd = openSync(t.path, 'r')
  try {
    const buf = Buffer.alloc(Math.max(0, fstatSync(fd).size - t.offset))
    const got = readSync(fd, buf, 0, buf.length, t.offset)
    t.offset += got
    const lines = (t.partial + t.decoder.write(buf.subarray(0, got))).split('\n')
    t.partial = lines.pop() ?? ''
    return lines
  } finally {
    closeSync(fd)
  }
}

/** Serve the test requests of the sessions of `streams` until the returned stop. Never throws. */
export function serveSessionTests(o: {
  readonly streams: readonly string[]
  readonly jobLogDir: string
  readonly repo: string
  readonly env: Env
  /** The ssh host of a pool node; null: no such node. */
  readonly hostOf: (node: string) => string | null
  readonly say: Say
}): () => void {
  /** Requests -> the stdin of their run; its end ends the run. */
  const runs = new Map<string, Socket>()
  const fault = (stream: string, err: unknown) =>
    o.say(
      `[kovo-dispatch] SESSION_TESTS_FAILED job=${stream} reason=${JSON.stringify(errText(err))}`,
    )

  let lastAt = 0
  const start = (n: Extract<SessionTestsNotice, { state: 'asked' }>, logPath: string) => {
    const { request, worktree, stream } = n
    if (runs.has(request.id)) return
    const host = n.node === 'local' ? null : o.hostOf(n.node)
    if (host === null && n.node !== 'local') throw new Error(`no pool node ${n.node}`)
    if (!isAbsolute(worktree)) throw new Error(`worktree ${worktree} is no absolute path`)
    const log = openSync(`${logPath}.session-tests`, 'a', 0o600)
    try {
      const child = spawn(process.execPath, [CLI], {
        cwd: o.repo,
        env: withPlacementLane(o.env, 'low'),
        stdio: ['pipe', log, log],
      })
      const stdin = child.stdin as Socket
      child.on('error', err => fault(stream, err))
      stdin.on('error', () => {}) // it ended first: its exit says why
      child.on('exit', code => {
        if (code !== 0) fault(stream, `run of request ${request.id} exited ${code}`)
      })
      if (child.pid !== undefined) {
        lastAt = Math.max(Date.now(), lastAt + 1)
        const at = { pid: child.pid, since: lastAt }
        guarded(stream, () => joinSessionLine(o.env, request, at)) // else it runs without an order
      }
      const job: BrokerJob = { repo: o.repo, host, worktree, request }
      stdin.write(`${JSON.stringify(job)}\n`)
      child.unref()
      stdin.unref()
      runs.set(request.id, stdin)
    } finally {
      closeSync(log)
    }
    o.say(
      `[kovo-dispatch] SESSION_TESTS job=${stream} id=${request.id} files=${request.files.length}`,
    )
  }
  const follow = (t: Tail) => {
    for (const line of newLines(t)) {
      const n = parseSessionTestsNotice(line)
      if (n?.stream !== t.stream) continue
      if (n.state === 'asked') start(n, t.path as string)
      else if (n.state === 'over') runs.get(n.id)?.end()
      else runs.get(n.id)?.write(`${JSON.stringify(n.files)}\n`)
    }
  }

  const tails: Tail[] = []
  const guarded = (stream: string, run: () => void) => {
    try {
      run()
    } catch (err) {
      fault(stream, err)
    }
  }
  const find = (stream: string) => findJobLog(o.jobLogDir, process.pid, stream)
  for (const stream of o.streams)
    guarded(stream, () =>
      tails.push({
        ...{ stream, old: find(stream), path: null, offset: 0, partial: '' },
        decoder: new StringDecoder('utf8'),
      }),
    )
  const look = setInterval(() => {
    for (const t of tails)
      if (t.path === null)
        guarded(t.stream, () => {
          const path = find(t.stream)
          if (path !== t.old) t.path = path
        })
  }, LOG_LOOK_MS)
  const read = setInterval(() => {
    for (const t of tails) guarded(t.stream, () => follow(t))
  }, LOG_POLL_MS)
  look.unref()
  read.unref()
  return () => {
    clearInterval(look)
    clearInterval(read)
    for (const stdin of runs.values()) stdin.end()
  }
}

// --- one request ----------------------------------------------------------------------------------------------

/** The files of a request that neither a machine nor the session has started, the next one for a machine last. */
function openQueue() {
  const files: string[] = []
  const started = new Set<string>()
  return {
    files,
    fill: (asked: readonly string[]) =>
      void files.push(...asked.filter(f => !started.has(f)).reverse()),
    /** The session started these. */
    drop: (names: readonly string[]) => {
      for (const f of names) started.add(f)
      files.splice(0, files.length, ...files.filter(f => !started.has(f)))
    },
  }
}

const SSH_CONNECT_MS = 15_000
const LINE_POLL_MS = 250
const REFS = 'refs/kovo/session-tests/'

const sshBin = (env: Env) => env.KOVO_SSH_BIN || 'ssh'
const sshOpts = [...sshConnectArgs(SSH_CONNECT_MS), ...SSH_KEEPALIVE_OPTS, '--']

async function git(repo: string, args: readonly string[], env: Env): Promise<string> {
  const r = await execFilePromise('git', ['-C', repo, ...args], { env })
  if (r.code !== 0) throw new Error(`git ${args[0]}: ${r.stderr.trim() || r.error}`)
  return r.stdout
}

/** Delete the refs of runs that were killed: their name starts with the pid of their process. */
async function dropDeadRefs(repo: string, env: Env): Promise<void> {
  const refs = await git(repo, ['for-each-ref', '--format=%(refname)', REFS], env)
  for (const ref of refs.split('\n').filter(Boolean))
    if (!legacyPidOnlyAlive(Number(ref.slice(REFS.length).split('-')[0])))
      await git(repo, ['update-ref', '-d', ref], env)
}

/** Fetch the snapshot, which no ref of the worker's repo names, and its history into `ref`. */
async function fetchSnapshot(job: BrokerJob, ref: string, env: Env): Promise<void> {
  const { repo, host, worktree, request } = job
  const ssh = [sshBin(env), ...sshOpts].map(shellQuote).join(' ')
  await git(
    repo,
    [
      ...['fetch', '--quiet', '--no-tags', '--no-write-fetch-head', '--no-auto-maintenance'],
      '--no-recurse-submodules',
      '--upload-pack=git -c uploadpack.allowAnySHA1InWant=true upload-pack',
      ...['--', host === null ? worktree : `${host}:${worktree}`, `${request.sha}:${ref}`],
    ],
    { ...env, GIT_SSH_COMMAND: ssh, GIT_SSH_VARIANT: 'simple' }, // `simple`: git adds no option after our `--`
  )
  await git(repo, ['merge-base', '--is-ancestor', request.base, request.sha], env)
}

interface Answer {
  say(line: AnswerLine): void
  /** Aborted when nothing more can be written. */
  readonly gone: AbortSignal
  end(): Promise<void>
}

/**
 * The one write into the answer file, open for as long as the run lasts. The shell on the worker adds the last line itself
 * once its input ends, so the session hears of the end also when this process, its ssh or this whole node is gone.
 */
function openAnswer(job: BrokerJob, env: Env): Answer {
  const { host, worktree, request } = job
  const [asked, answer] = [requestPath, answerPath].map(p => shellQuote(p(worktree, request.id)))
  const script = `umask 077; [ -e ${asked} ] && { cat; printf '\\n{"kind":"end"}\\n'; } >> ${answer}`
  const [cmd, args] =
    host === null ? ['sh', ['-c', script]] : [sshBin(env), [...sshOpts, host, script]]
  // Its own process group: a signal to this process must not cut the last line off.
  const child = spawn(cmd, args, { env, detached: true, stdio: ['pipe', 'ignore', 'inherit'] })
  child.stdin.on('error', () => {}) // the worker is gone: `gone` says so
  const gone = new AbortController()
  const closed = new Promise<void>(resolve => {
    child.once('error', () => resolve())
    child.once('close', () => resolve())
  }).then(() => gone.abort())
  return {
    gone: gone.signal,
    say: line => void child.stdin.write(`${JSON.stringify(line)}\n`),
    end: () => (child.stdin.end(), closed),
  }
}

/** One machine, as soon as one is free and nobody else waits for one; null: `stop` came first. */
async function placeOne(
  side: TestsOnlySide,
  line: SessionLine,
  taken: readonly string[],
  env: Env,
  stop: AbortSignal,
): Promise<TestsOnlyNode | null> {
  const pollMs = (await preEnqueuePoolLibs()).placementTunables().pollSec * 1000
  const placed = new AbortController()
  const over = AbortSignal.any([stop, placed.signal])
  const timer = (ms: number) =>
    delay(ms, undefined, { signal: over }).catch((err: unknown) => {
      if (!over.aborted) throw err
    })
  const wake = side.wake()
  let due: Promise<void> | null = null
  try {
    wake.looks()
    while (!stop.aborted) {
      if (line.behind()) {
        await timer(LINE_POLL_MS)
        continue
      }
      const [node] = machinesWanted(env) ? [] : await side.place(taken, 'one')
      if (node && !stop.aborted) return node
      await node?.release()
      due ??= timer(pollMs)
      if ((await wake.wait(due)) === 'due') due = null
    }
    return null
  } finally {
    placed.abort()
    wake.close()
  }
}

async function runThere(
  job: BrokerJob,
  answer: Answer,
  line: SessionLine,
  side: TestsOnlySide,
  node: TestsOnlyNode,
  /** What no machine has yet, the next one last. Shared by the machines of a fault list. */
  queue: string[],
  env: Env,
  withdrawn: AbortSignal,
  say: Say,
): Promise<{ readonly lost: boolean }> {
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-session-tests-run-'))
  const stop = AbortSignal.any([withdrawn, answer.gone])
  const isList = job.request.behind !== null
  const asked = queue.length
  const batch = () => {
    const files = queue.splice(0, Math.max(1, Math.floor(node.capacity)))
    // Another machine may have been said to have them.
    if (isList) answer.say({ kind: 'taken', node: node.name, files })
    return files
  }
  const wanted = () => {
    try {
      return machinesWanted(env) || line.yields()
    } catch (err) {
      say(`the waiting gates and checks cannot be read (${errText(err)}): the machine goes back`)
      return true
    }
  }
  const back = () => {
    if (isList) return // the next machine gets them
    if (queue.length > 0 && !stop.aborted) answer.say({ kind: 'back', files: queue.splice(0) })
  }
  const logPath = join(tmp, 'machine.log')
  const t0 = performance.now()
  const ms = () => Math.round(performance.now() - t0)
  const told = new Set<string>()
  let firstMs: number | null = null
  const tell = (ran: readonly string[], open: readonly OpenFile[]) => {
    if (stop.aborted) return // nobody waits for it: what was told stands, the rest gets no verdict
    const fresh = ran.filter(f => !told.has(f))
    for (const f of fresh) told.add(f)
    const why = new Map(open.map(f => [f.file, f]))
    const proven = fresh.filter(f => !why.has(f))
    const rest = fresh.flatMap(file => {
      const left = why.get(file)
      if (left === undefined) return []
      const own = () => (left.why === 'failed' ? redOnMachine(file, left.reason) : null)
      const red = isList ? redOfPlanted(left) : own()
      const reason = `${left.why} on ${node.name}: ${left.reason}`
      return [{ file, reason, ...(red ? { red } : {}) }]
    })
    if (proven.length > 0) answer.say({ kind: 'proven', files: proven })
    if (rest.length > 0) answer.say({ kind: 'open', files: rest })
    if (fresh.length > 0) firstMs ??= ms()
  }
  try {
    answer.say({ kind: 'taken', node: node.name, files: [...queue] })
    const { handed, open } = await runOnMachine({
      ...{ side, node, head: batch(), logPath },
      onList: tell,
      token: `st-${randomBytes(6).toString('hex')}`,
      more: () => {
        if (queue.length > 0 && !stop.aborted && !wanted()) return batch()
        back()
        return null
      },
      spawn: argv => {
        if (stop.aborted) throw new Error('the request was withdrawn')
        const handle = spawnShardProcess(argv, logPath, { cwd: job.repo, env })
        const cancel = () => handle.cancel()
        stop.addEventListener('abort', cancel)
        void handle.done.then(() => stop.removeEventListener('abort', cancel))
        return handle
      },
    })
    back() // the run ended before it asked for them
    tell(handed, open)
    say(
      `node=${node.name} asked=${asked} handed=${handed.length} open=${open.length} ` +
        `first_ms=${firstMs ?? '-'} wall_ms=${ms()}`,
    )
    return { lost: open.some(f => f.why === 'unrun') }
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

/** Run a fault list on every machine that comes while the list has work that nobody has started. */
async function shareList(o: {
  readonly machines: number
  left(): number
  run(node: TestsOnlyNode, line: SessionLine): Promise<{ readonly lost: boolean }>
  /** One machine outside `taken`; null: `over` came first. */
  place(
    taken: readonly string[],
    over: AbortSignal,
  ): Promise<{ readonly node: TestsOnlyNode; readonly line: SessionLine } | null>
  /** The last machine is gone, and the list has work left. */
  alone(): void
  readonly stop: AbortSignal
  readonly say: Say
}): Promise<void> {
  const busy = new Map<string, Promise<void>>()
  const lost = new Set<string>()
  /** Ends the wait for a machine: one of ours is done, or the work is gone. */
  let look = new AbortController()
  const start = (node: TestsOnlyNode, line: SessionLine) => {
    const run = o
      .run(node, line)
      .then(
        r => void (r.lost && lost.add(node.name)),
        err => {
          lost.add(node.name)
          o.say(`the run on ${node.name} failed: ${errText(err)}`)
        },
      )
      .finally(() => {
        busy.delete(node.name)
        if (busy.size === 0 && o.left() > 0 && !o.stop.aborted) o.alone()
        look.abort()
      })
    busy.set(node.name, run)
  }
  const drained = setInterval(() => void (o.left() === 0 && look.abort()), LINE_POLL_MS)
  try {
    while (o.left() > 0 && !o.stop.aborted && lost.size < o.machines) {
      look = new AbortController()
      const over = AbortSignal.any([o.stop, look.signal])
      const next = await o.place([...busy.keys(), ...lost], over)
      if (next && o.left() > 0) start(next.node, next.line)
      else await next?.node.release()
    }
  } finally {
    clearInterval(drained)
    await Promise.all(busy.values())
  }
}

async function serveRequest(
  job: BrokerJob,
  work: ReturnType<typeof openQueue>,
  env: Env,
  withdrawn: AbortSignal,
  say: Say,
): Promise<void> {
  const { repo, request } = job
  let line = sessionLine(env, request)
  let answer = request.kind === 'fault' ? openAnswer(job, env) : null
  const stop = answer ? AbortSignal.any([withdrawn, answer.gone]) : withdrawn
  const ref = `${REFS}${process.pid}-${request.id}`
  try {
    await dropDeadRefs(repo, env)
    await fetchSnapshot(job, ref, env)
    const isTest = (f: string) => parseShardTestList(JSON.stringify([f])) !== null
    const behind = new Map(request.files.map((f, i) => [f, request.behind?.[i] ?? f]))
    const tests = [...new Set([...behind].flat())].filter(isTest)
    const range = { repo, baseSha: request.base, tipSha: request.sha, baseRef: 'main' }
    const side = await openTestsOnlySide(range, { files: tests }, say)
    const may = (f: string | undefined) => f !== undefined && isTest(f) && side?.may(f) === true
    const files = request.files.filter(f => may(f) && may(behind.get(f)))
    if (!side || files.length === 0) return say('no machine may run any of these files')
    work.fill(files)
    const queue = work.files
    const run = (to: Answer) => (node: TestsOnlyNode, at: SessionLine) =>
      runThere(job, to, at, side, node, queue, env, stop, say)
    if (request.behind === null || answer === null) {
      const node = await placeOne(side, line, [], env, stop)
      line.leave()
      if (!node) return say('withdrawn before a machine was free')
      if (queue.length > 0) return void (await run((answer ??= openAnswer(job, env)))(node, line))
      await node.release()
      return say('the session started every file before a machine was free')
    }
    const to = answer
    let joined = true // by the dispatcher
    await shareList({
      ...{ machines: side.machines, left: () => queue.length, run: run(to), stop, say },
      alone: () => to.say({ kind: 'waits', files: queue }),
      place: async (taken, over) => {
        if (!joined) {
          joinSessionLine(env, request, { pid: process.pid, since: Date.now() })
          line = sessionLine(env, request)
        }
        joined = false
        const mine = line
        const node = await placeOne(side, mine, taken, env, over).finally(() => mine.leave())
        return node && { node, line: mine }
      },
    })
    if (queue.length > 0 && !stop.aborted) to.say({ kind: 'back', files: queue })
  } finally {
    line.leave()
    await answer?.end()
    await git(repo, ['update-ref', '-d', ref], env)
  }
}

async function main(): Promise<void> {
  const say: Say = line => console.log(`[session-tests] ${line}`)
  const over = new AbortController()
  process.on('SIGTERM', () => over.abort())
  process.on('SIGINT', () => over.abort())
  const input = createInterface({ input: process.stdin })
  input.once('close', () => over.abort())
  const work = openQueue()
  const first = new Promise<string | null>(resolve => {
    input.once('line', line => {
      resolve(line)
      input.on('line', more => {
        const files = JSON.parse(more) as string[]
        work.drop(files)
        say(`the session started ${files.join(' ')}`)
      })
    })
    input.once('close', () => resolve(null))
  })
  const text = await first
  if (text === null) return
  try {
    await serveRequest(JSON.parse(text) as BrokerJob, work, process.env, over.signal, say)
  } finally {
    input.close()
    process.stdin.destroy()
  }
}

const invokedAs = process.argv[1]
if (invokedAs && existsSync(invokedAs) && realpathSync(invokedAs) === CLI)
  main().catch((err: unknown) => {
    console.error(`[session-tests] failed: ${errText(err)}`)
    process.exitCode = 1
  })

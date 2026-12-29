/**
 * Remote worker session resume (kovo-dispatch-worker-session.mts + kovo-dispatch-resume.mts): a pool node stashes the
 * Claude transcript in its stream-keyed store, the dispatcher ledgers `{ sessionId, node, stream, remoteWorktreeDir }`,
 * and a repair round is pinned back to that node with `--resume <id>`; an offline node, a node that takes no job, a
 * placement refusal or another dispatch's ledger record falls back loudly to a fresh worker. Pure in-process: real
 * files under a temp HOME / KOVO_STATE_DIR, stubbed git / ssh / run-batch (no child process).
 */
import { describe, it, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { createWorkerSessionTracker } from '../scripts/lib/kovo-dispatch-resume.mts'
import {
  REMOTE_SESSION_TTL_MS,
  openWorkerExecSession,
  parseSessionMarker,
  remoteSessionDropCommand,
  remoteSessionPorts,
  remoteSessionStoreDir,
  type RemoteSessionPorts,
} from '../scripts/lib/kovo-dispatch-worker-session.mts'

const SID = '0f8fad5b-d9cb-469f-a165-70867728950e'
const STREAM = 'feat-remote-resume'
const CLAUDE_ARGS = [
  '-p',
  '--output-format',
  'stream-json',
  '--no-session-persistence',
  '--model',
  'opus',
]
const UNAVAILABLE = 75

let root: string
let env: Record<string, string>
let lines: string[]
const say = (l: string) => void lines.push(l)

beforeEach(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-remote-session-')))
  env = {
    HOME: join(root, 'home'),
    CLAUDE_CONFIG_DIR: join(root, 'claude'),
    KOVO_STATE_DIR: join(root, 'state'),
  }
  lines = []
})
afterEach(() => rmSync(root, { recursive: true, force: true }))

const transcriptOf = (cwd: string) =>
  join(env.CLAUDE_CONFIG_DIR, 'projects', cwd.replace(/[^A-Za-z0-9]/g, '-'), `${SID}.jsonl`)

function worktree(name: string): string {
  const dir = join(root, 'kovo-tmp', name, 'wt')
  mkdirSync(dir, { recursive: true })
  return dir
}

/** One remote worker-exec run: claude (the spawn stub) writes a transcript that names its cwd. */
function remoteRun(kind: 'fresh' | 'resume', cwd: string) {
  const session = openWorkerExecSession({
    implement: true,
    remote: true,
    claude: true,
    env: { ...env, KOVO_JOB_SESSION: `${kind}:${SID}` },
    node: 'node-b',
    worktree: cwd,
    stream: STREAM,
    say,
    nowMs: Date.now(),
  })
  let argv: readonly string[] = []
  session.wrap((_cmd, args, options) => {
    argv = args
    const file = transcriptOf(String(options.cwd))
    mkdirSync(dirname(file), { recursive: true })
    const prior = existsSync(file) ? readFileSync(file, 'utf8') : ''
    writeFileSync(file, `${prior}${JSON.stringify({ cwd: options.cwd, turn: kind })}\n`)
    return null
  })('claude', CLAUDE_ARGS, { cwd, env })
  session.settle()
  return { argv, marker: session.marker() }
}

describe('remote worker-exec session custody', () => {
  it('stashes the transcript in the stream store and reports remote facts on the marker', () => {
    const wt = worktree('kovo-remote-AAAAAA')
    const { argv, marker } = remoteRun('fresh', wt)
    assert.deepEqual(argv.slice(3, 5), ['--session-id', SID])
    const facts = parseSessionMarker(String(marker))
    assert.deepEqual(facts, {
      kind: 'remote',
      sessionId: SID,
      node: 'node-b',
      stream: STREAM,
      remoteWorktreeDir: wt,
      storeFile: join(remoteSessionStoreDir(STREAM, env), `${SID}.jsonl`),
    })
    assert.equal(existsSync(transcriptOf(wt)), false, 'the one-off projects copy is dropped')
  })

  it('re-roots the stored transcript onto the repair worktree and resumes it', () => {
    remoteRun('fresh', worktree('kovo-remote-AAAAAA'))
    const next = worktree('kovo-remote-BBBBBB')
    const { argv } = remoteRun('resume', next)
    assert.deepEqual(argv.slice(3, 5), ['--resume', SID])
    assert.ok(lines.some(l => l.includes('REMOTE_SESSION_STAGED') && l.includes('rerooted=true')))
    const stored = readFileSync(join(remoteSessionStoreDir(STREAM, env), `${SID}.jsonl`), 'utf8')
    assert.equal(
      stored.includes('kovo-remote-AAAAAA'),
      false,
      'every old-cwd reference now names the new worktree',
    )
    assert.equal(stored.trim().split('\n').length, 2)
  })

  it('a resume whose transcript is not on this node falls back to a fresh session', () => {
    const { argv } = remoteRun('resume', worktree('kovo-remote-CCCCCC'))
    assert.deepEqual(argv.slice(3, 5), ['--session-id', SID])
    assert.ok(
      lines.some(l =>
        /REPAIR_RESUME_FALLBACK job=feat-remote-resume reason=session_gone node=node-b/.test(l),
      ),
    )
  })

  it('sweeps other streams idle past the TTL, never the running one', () => {
    const stale = remoteSessionStoreDir('old-stream', env)
    mkdirSync(stale, { recursive: true })
    openWorkerExecSession({
      implement: true,
      remote: true,
      claude: true,
      env: { ...env, KOVO_JOB_SESSION: `fresh:${SID}` },
      node: 'node-b',
      worktree: worktree('w'),
      stream: STREAM,
      say,
      nowMs: Date.now() + REMOTE_SESSION_TTL_MS + 1000,
    })
    assert.equal(existsSync(stale), false)
    assert.ok(lines.some(l => l.includes('REMOTE_SESSION_SWEPT node=node-b streams=old-stream')))
  })
})

interface Calls {
  readonly runs: { pool: string | undefined; session: string | null; pinNode: string | null }[]
  readonly drops: string[]
}

function tracker(ports: Partial<RemoteSessionPorts>, calls: Calls) {
  return createWorkerSessionTracker({
    env,
    git: () => ({ code: 1, stdout: '' }),
    say,
    isLocalCliModel: () => false,
    localDisabled: () => true,
    abortExit: 130,
    remote: {
      remoteNode: () => ({ kind: 'online' }),
      dropRemoteSession: (node, stream) => {
        calls.drops.push(`${node}:${stream}`)
        return null
      },
      ...ports,
    },
    unavailableExit: UNAVAILABLE,
    isPlacementRefusal: err => err instanceof RangeError,
  })
}

const planJob = () => ({
  stream: STREAM,
  mode: 'implement',
  model: 'opus',
  branch: `agents/${STREAM}`,
  autoMerge: true,
  baseSha: 'a'.repeat(40),
  local: { worktree: join(root, 'coord-wt') },
  runBatchJob: { cmd: 'exec node worker-exec' },
})

/** A dispatched remote job: armed, run on node-b (its worker-exec log carries the marker), observed. */
function dispatchedRemote(t: ReturnType<typeof tracker>) {
  const plan = { repoRoot: root, jobs: [planJob()] }
  t.arm(plan)
  assert.equal('cpuFloor' in plan.jobs[0].runBatchJob, false, 'a fresh worker waits for headroom')
  const sessionId = /KOVO_JOB_SESSION=fresh:([0-9a-f-]+)/.exec(plan.jobs[0].runBatchJob.cmd)?.[1]
  assert.ok(
    sessionId,
    'the remote job command carries the session env line (no KOVO_POOL_REMOTE guard)',
  )
  const log = join(root, 'job.log')
  const marker = {
    kind: 'remote',
    sessionId,
    node: 'node-b',
    stream: STREAM,
    remoteWorktreeDir: '/n/wt',
    storeFile: '/n/s',
  }
  writeFileSync(
    log,
    `[kovo-dispatch] WORKER_SESSION b64=${Buffer.from(JSON.stringify(marker)).toString('base64')}\n`,
  )
  t.observe({ name: STREAM, node: 'node-b', logPath: log })
  return sessionId
}

const ledger = () =>
  JSON.parse(readFileSync(join(env.KOVO_STATE_DIR, 'dispatch-jobs', `${STREAM}.json`), 'utf8'))
const repairOpts = () => ({ jobs: [{ stream: STREAM }], pool: 'auto' })

function recorder(calls: Calls, exit = 0, t?: ReturnType<typeof tracker>) {
  return async (
    opts: { pool?: string },
    session: { sessionId: string } | null,
    pinNode: string | null,
  ) => {
    calls.runs.push({ pool: opts.pool, session: session?.sessionId ?? null, pinNode })
    if (t && session) {
      const plan = t.pin({ jobs: [planJob()] }, { kind: 'resume', sessionId: session.sessionId })
      t.arm({ repoRoot: root, ...plan })
      assert.match(
        plan.jobs[0].runBatchJob.cmd,
        new RegExp(`KOVO_JOB_SESSION=resume:${session.sessionId}`),
      )
      const { cpuFloor } = plan.jobs[0].runBatchJob as { cpuFloor?: true }
      assert.equal(cpuFloor, true, 'the pinned turn never waits for CPU headroom alone')
    }
    return { rows: [{ exit: session ? exit : 0 }] }
  }
}

describe('dispatcher: remote session ledger + pinned repair', () => {
  it('ledgers the remote session and pins the repair to its node with --resume', async () => {
    const calls: Calls = { runs: [], drops: [] }
    const t = tracker({}, calls)
    const sid = dispatchedRemote(t)
    const rec = ledger()
    assert.deepEqual(
      { ...rec.session, node: rec.node, stream: rec.stream },
      {
        kind: 'remote',
        sessionId: sid,
        node: 'node-b',
        stream: STREAM,
        remoteWorktreeDir: '/n/wt',
        storeFile: '/n/s',
      },
    )
    assert.equal(typeof rec.updatedAt, 'string')
    await t.runRepair(repairOpts(), recorder(calls, 0, t))
    assert.deepEqual(calls.runs, [{ pool: 'remote', session: sid, pinNode: 'node-b' }])
    assert.ok(
      lines.some(l =>
        l.includes(`REPAIR_RESUME_SESSION job=${STREAM} session=${sid} node=node-b pool=remote`),
      ),
    )
  })

  it('an offline pinned node falls back to a fresh worker on any node', async () => {
    const calls: Calls = { runs: [], drops: [] }
    const t = tracker(
      {
        remoteNode: () => ({
          kind: 'offline',
          reason: 'node node-b is parked: lifecycle_draining',
        }),
      },
      calls,
    )
    dispatchedRemote(t)
    await t.runRepair(repairOpts(), recorder(calls))
    assert.deepEqual(calls.runs, [{ pool: 'auto', session: null, pinNode: null }])
    assert.ok(
      lines.some(l =>
        /REPAIR_RESUME_FALLBACK job=\S+ reason=node_unreachable detail=".*lifecycle_draining"/.test(
          l,
        ),
      ),
    )
  })

  it('a pinned node that takes no job, or a placement refusal, falls back without crashing', async () => {
    const calls: Calls = { runs: [], drops: [] }
    const t = tracker({}, calls)
    dispatchedRemote(t)
    const res = await t.runRepair(repairOpts(), recorder(calls, UNAVAILABLE))
    assert.equal(res.rows[0].exit, 0)
    assert.deepEqual(
      calls.runs.map(r => r.pinNode),
      ['node-b', null],
    )
    assert.ok(lines.some(l => l.includes('reason=node_unreachable') && l.includes('took no job')))
    const refusing = async (o: { pool?: string }, s: unknown, pin: string | null) => {
      if (pin) throw new RangeError('agents/x has uncommitted edits')
      return recorder(calls)(o, null, pin)
    }
    await t.runRepair(repairOpts(), refusing)
    assert.ok(
      lines.some(l => l.includes('reason=placement_refused') && l.includes('uncommitted edits')),
    )
  })

  it("another dispatch's ledger record (different pid / branch) is never resumed", async () => {
    const calls: Calls = { runs: [], drops: [] }
    const t = tracker({}, calls)
    dispatchedRemote(t)
    const file = join(env.KOVO_STATE_DIR, 'dispatch-jobs', `${STREAM}.json`)
    writeFileSync(file, JSON.stringify({ ...ledger(), branch: 'agents/other-base', pid: 1 }))
    await t.runRepair(repairOpts(), recorder(calls))
    assert.deepEqual(calls.runs, [{ pool: 'auto', session: null, pinNode: null }])
    assert.ok(
      lines.some(l => l.includes('reason=session_gone') && l.includes("another dispatch's")),
    )
  })

  it('terminal close drops the remote store on its node and settles the ledger', () => {
    const calls: Calls = { runs: [], drops: [] }
    const t = tracker({}, calls)
    dispatchedRemote(t)
    t.settled([{ stream: STREAM, exit: 1, detail: 'merge-failed' }])
    t.close()
    assert.deepEqual(calls.drops, [`node-b:${STREAM}`])
    assert.equal(ledger().state.kind, 'failed')
    assert.ok(
      lines.some(l =>
        l.includes(`WORKER_SESSION_CLOSED job=${STREAM} state=failed session=removed`),
      ),
    )
  })
})

describe('remoteSessionPorts', () => {
  const registry = () =>
    [
      { name: 'node-b', local: false, host: 'b.lan', interactive: false },
      { name: 'node-c', local: false, host: 'c.lan', interactive: false, state: 'draining' },
    ] as never

  it('judges placeability from the registry lifecycle and drops the store over one ssh call', () => {
    const spawned: { cmd: string; args: readonly string[] }[] = []
    const ports = remoteSessionPorts({
      registry,
      env: {},
      spawnSync: (cmd, args) => (spawned.push({ cmd, args }), { status: 0, stderr: '' }),
    })
    assert.deepEqual(ports.remoteNode('node-b'), { kind: 'online' })
    assert.equal(ports.remoteNode('node-c').kind, 'offline')
    assert.equal(ports.remoteNode('gone').kind, 'offline')
    assert.equal(ports.dropRemoteSession('node-b', STREAM), null)
    assert.deepEqual(spawned[0].args.slice(-2), ['b.lan', remoteSessionDropCommand(STREAM)])
    assert.equal(
      remoteSessionDropCommand(STREAM),
      `rm -rf -- "$HOME"/.cache/kovo/worker-sessions/'${STREAM}'`,
    )
    assert.throws(() => remoteSessionDropCommand('../etc'))
  })
})

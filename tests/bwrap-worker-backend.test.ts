/**
 * The rootless `bwrap` worker backend and the split-script model, both against the real thing: real sandboxes, the real
 * worker bridge and, last, the production engine over them on an empty Store.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir, userInfo } from 'node:os'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { after, describe, it, type TestContext } from 'node:test'
import { promisify } from 'node:util'
import {
  BwrapWorkerBackend,
  createBwrapEngine,
  joinArgv,
} from '../scripts/lib/bwrap-worker-backend.mts'
import { withSessionBus } from '../scripts/lib/session-bus-env.mts'
import {
  PrefixDriftError,
  ScriptEndedError,
  splitLlm,
} from '../scripts/lib/micro-exercise-split-llm.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { runCell } from '../src/server/app/run-cell.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type {
  SwarmLlmMessage,
  SwarmLlmPort,
  SwarmLlmRequest,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createBroker } from '../src/server/execution.ts'
import {
  workerContainerCreateArgs,
  type WorkerSession,
  type WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  prepareRunSharedDir,
  prepareStickyScratchDir,
} from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { listenDisposable as listenUnix } from '../src/server/runtime/disposable-handles.ts'
import { Store } from '../src/server/store.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { withEnv } from './helpers/with-env.ts'

const skip =
  process.platform === 'linux' && existsSync('/usr/bin/bwrap') ? false : 'needs Linux with bwrap'
const never = new AbortController().signal

const dirs: string[] = []
after(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true })
})
function tempDir(name: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-bwrap-${name}-`))
  dirs.push(dir)
  return dir
}

function makeRepo(): string {
  const repo = join(tempDir('repo'), 'app-a')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src', 'app.mjs'), 'export const marker = "bwrap-repo-marker"\n')
  return repo
}

async function openSession(
  t: TestContext,
  options: WorkerSessionOptions = {},
  backend = new BwrapWorkerBackend(),
): Promise<WorkerSession> {
  const session = await backend.openSession(randomUUID(), never, options)
  t.after(async () => {
    await session.close()
    await backend.closeWarmPool()
  })
  return session
}

async function sh(session: WorkerSession, command: string): Promise<string> {
  const r = await session.shellExec({ command }, never)
  assert.equal(r.truncated, false)
  return `${r.stdout}${r.stderr}`.trim()
}

/** Python prints how many children it could start before the kernel refused one. */
const COUNT_FORKS = `python3 -c '
import os, signal, time
kids = []
try:
    while len(kids) < 1000:
        pid = os.fork()
        if pid == 0:
            time.sleep(30)
            os._exit(0)
        kids.append(pid)
except OSError:
    pass
print(len(kids))
for pid in kids: os.kill(pid, signal.SIGKILL)
'`

/** Four busy processes for a fixed wall time; prints CPU seconds used per wall second. */
const CPU_SHARE = `python3 -c '
import os, time
start = time.monotonic()
for _ in range(4):
    if os.fork() == 0:
        while time.monotonic() - start < 0.5: pass
        os._exit(0)
for _ in range(4): os.wait()
used = os.times()
print((used.children_user + used.children_system) / (time.monotonic() - start))
'`

describe('bwrap worker backend', { skip, concurrency: true }, () => {
  it('hides the host: no home, data dir, checkout, network or host environment', async t => {
    const dataDir = tempDir('data')
    writeFileSync(join(dataDir, 'credential'), 'host-only')
    const canary = `canary-${randomUUID()}`
    using _env = withEnv({ KOVO_DATA_DIR: dataDir, KOVO_BWRAP_TEST_CANARY: canary })
    const session = await openSession(t)
    for (const path of [homedir(), dataDir, process.cwd(), '/etc/passwd', '/var', '/home'])
      assert.match(await sh(session, `ls -d ${path}`), /No such file or directory/, path)
    const runtime = ['bin', 'sbin', 'lib', 'lib64', 'usr', 'dev', 'proc', 'tmp', 'opt']
    const extra = (await sh(session, 'ls /')).split('\n').filter(name => !runtime.includes(name))
    // `/etc` holds Debian's `/etc/alternatives` links alone.
    assert.deepEqual(existsSync('/etc/alternatives') ? extra.slice(1) : extra, ['kovo-ipc'])
    // `bwrap` is PID 1 in there, and the environment it was started with stays readable.
    // Keys only: a failure must not print the host's values.
    const keys = await sh(session, 'cat /proc/1/environ | tr "\\0" "\\n" | cut -d= -f1 | sort -u')
    assert.deepEqual(
      keys.split('\n').filter(key => !['PATH', 'PWD', 'SHLVL', '_'].includes(key)),
      [],
    )
    const leaked = `cat /proc/[0-9]*/environ | grep -c ${canary}`
    assert.equal(await sh(session, leaked), '0')
    assert.equal(await sh(session, 'tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d " "'), 'lo')
    assert.match(await sh(session, 'grep CapBnd /proc/self/status'), /\t0+$/)
    assert.match(await sh(session, 'unshare -U true'), /unshare failed/)
  })

  it('mounts /repos and /kovo-shared read-only and /kovo-scratch read/write', async t => {
    const scratch = prepareStickyScratchDir(process.env)
    const shared = prepareRunSharedDir(process.env)
    t.after(() => {
      scratch.cleanup()
      shared.cleanup()
    })
    writeFileSync(join(shared.sharedDir, 'index.txt'), 'plane', { mode: 0o640 })
    const mounts = { scratchDir: scratch.scratchDir, sharedDir: shared.sharedDir }
    const session = await openSession(t, { reposDir: makeRepo(), ...mounts })
    assert.match(
      await sh(session, 'pwd; rg -N marker src/app.mjs'),
      /^\/repos\n.*bwrap-repo-marker/,
    )
    assert.equal(await sh(session, 'cat $KOVO_SHARED/index.txt'), 'plane')
    for (const dir of ['/repos', '/kovo-shared', '/kovo-sdk', '/', '/usr', '/usr/local', '/dev'])
      assert.match(await sh(session, `touch ${dir}/x`), /Read-only file system/, dir)
    await sh(session, 'echo kept > $KOVO_SCRATCH/note')
    assert.equal(readFileSync(join(scratch.scratchDir, 'note'), 'utf8'), 'kept\n')
  })

  it('reaches a host Unix socket in its scratch, as the builtin relay needs', async t => {
    const scratch = prepareStickyScratchDir(process.env)
    t.after(() => scratch.cleanup())
    const socketPath = join(scratch.scratchDir, 'r.sock')
    await listenUnix(fromTest(t), (_req, res) => res.end('from the host'), { socketPath })
    const session = await openSession(t, { scratchDir: scratch.scratchDir })
    const get = `require("http").get({ socketPath: "/kovo-scratch/r.sock" }, r => r.pipe(process.stdout))`
    assert.equal(await sh(session, `node -e '${get}'`), 'from the host')
  })

  it('limits processes, memory and CPU, and survives a command that hits them', async t => {
    const session = await openSession(t, { pidsLimit: 64, memoryMb: 512, cpus: 0.5 })
    const forks = Number(await sh(session, COUNT_FORKS))
    assert.ok(forks > 0 && forks < 64, `${forks} children under a limit of 64 processes`)
    const grab = "python3 -c 'b = bytearray(700 << 20); print(len(b))'"
    const oom = await session.shellExec({ command: grab }, never)
    assert.equal(oom.truncated ? '' : oom.stdout, '', 'the allocation never finished')
    assert.notEqual(oom.exitCode, 0)
    const share = Number(await sh(session, CPU_SHARE))
    assert.ok(share > 0 && share < 0.8, `${share} CPUs used under a limit of 0.5`)
    assert.equal(await sh(session, 'echo alive'), 'alive')
  })

  it('a closed session leaves no process behind', async t => {
    const scratch = prepareStickyScratchDir(process.env)
    t.after(() => scratch.cleanup())
    const session = await openSession(t, { scratchDir: scratch.scratchDir })
    const beat = 'while :; do date +%N > /kovo-scratch/beat; sleep 0.02; done'
    await sh(session, `setsid bash -c '${beat}' >/dev/null 2>&1 & sleep 0.1`)
    const beatFile = join(scratch.scratchDir, 'beat')
    const first = readFileSync(beatFile, 'utf8')
    await sleep(100)
    assert.notEqual(readFileSync(beatFile, 'utf8'), first, 'the daemon outlives its command')
    await session.close()
    const last = readFileSync(beatFile, 'utf8')
    await sleep(100)
    assert.equal(readFileSync(beatFile, 'utf8'), last)
  })

  it('runs a one-shot job through the same engine', async () => {
    const backend = new BwrapWorkerBackend()
    const job = {
      assignmentId: randomUUID(),
      files: [{ name: 'in.json', content: '{"n":41}' }],
      command: 'jq ".n + 1" /evidence/in.json | tee out.txt',
      outputs: ['out.txt'],
    }
    const result = await backend.run(job, never)
    assert.equal(result.exitCode, 0, result.stderr)
    assert.deepEqual(result.outputs, { 'out.txt': '42\n' })
    assert.deepEqual(backend.counters(), { 'bwrap.sandboxes_started': 1 })
  })

  it('refuses a create argument it would otherwise ignore', async () => {
    const { docker } = createBwrapEngine()
    const args = workerContainerCreateArgs({
      ...{ image: 'bwrap', name: `kovo-${randomUUID()}` },
      ...{ assignmentId: 'a', runLabel: 'r' },
    })
    const without = (flag: string) => args.toSpliced(args.indexOf(flag), 2)
    await assert.rejects(docker(args.toSpliced(2, 0, '--privileged', 'yes'), never), /--privileged/)
    for (const flag of ['--memory', '--cpus', '--pids-limit', '--network'])
      await assert.rejects(docker(without(flag), never), new RegExp(`created with ${flag}`))
  })
})

/**
 * What an ssh session is to the user manager's cgroups: a caller whose common ancestor with the sandbox's cgroup is not
 * writable. Here the scope's root is that ancestor. First the caller's own write, then the given command.
 */
const FROM_ANOTHER_SCOPE = `
IFS=: read -r _ _ path < /proc/self/cgroup
root=/sys/fs/cgroup$path
mkdir "$root/caller" "$root/sandbox" && echo $$ > "$root/caller/cgroup.procs" || exit 2
chmod a-w "$root/cgroup.procs"
(echo 0 > "$root/sandbox/cgroup.procs") 2>&1
exec "$@"`

describe('bwrap sandbox cgroup', { skip }, () => {
  it('is joined by a caller that the kernel refuses to move there itself (EACCES)', async () => {
    const scope = `kovo-join-${randomUUID()}.scope`
    const join = joinArgv(`/sys/fs/cgroup/${scope}/sandbox`, ['cat', '/proc/self/cgroup'])
    const XDG_RUNTIME_DIR = process.env.XDG_RUNTIME_DIR || `/run/user/${userInfo().uid}`
    const { stdout } = await promisify(execFile)(
      'systemd-run',
      [
        ...['--user', '--scope', '--quiet', '--collect', `--unit=${scope}`, '-p', 'Delegate=yes'],
        ...[
          '--expand-environment=no',
          '--',
          '/bin/bash',
          '-c',
          FROM_ANOTHER_SCOPE,
          'bash',
          ...join,
        ],
      ],
      { env: { ...withSessionBus(process.env), XDG_RUNTIME_DIR } },
    )
    const [refused, joined] = stdout.trim().split('\n')
    assert.match(refused ?? '', /Permission denied/)
    assert.ok(joined?.endsWith(`/${scope}/sandbox`), joined)
  })

  it('starts nothing when the join fails', async () => {
    const [command, ...args] = joinArgv(`/sys/fs/cgroup/kovo-${randomUUID()}.scope/sandbox`, [
      ...['echo', 'ran without limits'],
    ])
    await assert.rejects(promisify(execFile)(command, args), { code: 1, stdout: '' })
  })
})

describe('bwrap sandbox startup', { skip }, () => {
  it('starts 16 at a time with the production limits', async () => {
    const engine = createBwrapEngine(['/usr/bin/echo', 'ready'])
    const quote = (arg: string) => `'${arg.replaceAll("'", "'\\''")}'`
    const names = Array.from({ length: 64 }, () => `kovo-${randomUUID()}`)
    for (const name of names) {
      const labels = { assignmentId: 'a', runLabel: 'startup' }
      await engine.docker(workerContainerCreateArgs({ image: 'bwrap', name, ...labels }), never)
    }
    // A shell starts and times them: `spawn` blocks Node for longer than a sandbox takes, one call after the other.
    const timed = names.map(
      name => `from=$EPOCHREALTIME
[ "$(${engine.launchArgv(name).map(quote).join(' ')})" = ready ] || exit 1
to=$EPOCHREALTIME
echo $(( \${to/./} - \${from/./} ))`,
    )
    const lanes = Array.from({ length: 16 }, (_, lane) => timed.filter((_, i) => i % 16 === lane))
    const script = join(tempDir('startup'), 'start.sh')
    writeFileSync(script, `${lanes.map(l => `(\n${l.join('\n')}\n) &`).join('\n')}\nwait\n`)
    const { stdout } = await promisify(execFile)('bash', [script])
    const times = stdout
      .trim()
      .split('\n')
      .map(us => Number(us) / 1000)
    assert.equal(times.length, names.length, 'every sandbox answered')
    const p95 = times.sort((x, y) => x - y)[Math.floor(times.length * 0.95)]!
    const check = { file: import.meta.filename, name: 'bwrap startup p95 at 16', budgetMs: 29 }
    checkPerfBudget({ ...check, ms: p95 })
    for (const name of names) await engine.docker(['container', 'rm', '--force', name], never)
    assert.equal(await engine.docker(['container', 'ls'], never), '')
  })
})

const message = (role: SwarmLlmMessage['role'], content: string): SwarmLlmMessage => ({
  ...{ role, content },
})
const livePort = (seen: SwarmLlmRequest[]): SwarmLlmPort => ({
  model: 'live-model',
  contextWindow: 200_000,
  calls: () => seen.length,
  spendUsd: () => 0.25,
  complete: async req => {
    seen.push(req)
    return {
      ...{ text: 'live', toolCalls: [], finishReason: 'stop', model: 'live-model' },
      usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0.25 },
    }
  },
})

describe('split script', () => {
  const opening = [message('system', 'rules'), message('user', 'brief')]
  const ask = (turn: number, messages: readonly SwarmLlmMessage[], id = 'w1', from?: string) => ({
    messages,
    conversation: { id, turn, ...(from === undefined ? {} : { forkedFrom: from }) },
  })
  const scripts = { w1: [{ text: 'scripted' }] }

  it('hands the same history to the live model after the last scripted turn', async () => {
    const seen: SwarmLlmRequest[] = []
    const split = splitLlm(scripts, { kind: 'live' })
    assert.equal(split.binding.kind, 'split_scripted')
    const port = split.binding.kind === 'split_scripted' && split.binding.wrap(livePort(seen))
    assert.ok(port)
    const first = await port.complete(ask(0, opening))
    assert.deepEqual([first.text, first.usage.costUsd, seen.length], ['scripted', 0, 0])
    const next = [...opening, message('assistant', 'scripted'), message('user', 'go on')]
    assert.equal((await port.complete(ask(1, next))).text, 'live')
    assert.deepEqual(seen[0]?.messages, next)
    // A conversation outside the script is live from its first turn.
    assert.equal((await port.complete(ask(0, opening, 'w1.r1'))).text, 'live')
    const counts = { 'llm.scripted_turns': 1, 'llm.live_turns': 2, 'llm.prefix_drift': 0 }
    assert.deepEqual(split.counters(), counts)
    assert.deepEqual([port.calls(), port.spendUsd(), port.contextWindow], [3, 0.25, 200_000])
  })

  it('refuses a rewritten history at the handoff, and a fork with another head', async () => {
    const seen: SwarmLlmRequest[] = []
    const split = splitLlm(scripts, { kind: 'live' })
    assert.ok(split.binding.kind === 'split_scripted')
    const port = split.binding.wrap(livePort(seen))
    await port.complete(ask(0, opening))
    const rewritten = [message('system', 'other rules'), ...opening.slice(1)]
    await assert.rejects(port.complete(ask(0, rewritten, 'w2', 'w1')), PrefixDriftError)
    const tail = [message('assistant', 'scripted'), message('user', 'go on')]
    await assert.rejects(port.complete(ask(1, [...rewritten, ...tail])), PrefixDriftError)
    assert.equal(seen.length, 0)
    assert.equal(split.counters()['llm.prefix_drift'], 2)
  })

  it('fails past the script when no live model is bound', async () => {
    const split = splitLlm(scripts, { kind: 'none', contextWindow: 200_000 })
    assert.ok(split.binding.kind === 'scripted_offline')
    const { llm } = split.binding
    await llm.complete(ask(0, opening))
    const next = [...opening, message('assistant', 'scripted')]
    await assert.rejects(llm.complete(ask(1, next)), ScriptEndedError)
    await assert.rejects(llm.complete({ messages: opening }), ScriptEndedError)
  })
})

describe('production engine, scripted and offline', { skip }, () => {
  it('runs the Root over bwrap on a Store without any model profile', async t => {
    const target = await listenDisposable(t, (_req, res) => res.end('{}'))
    const dataDir = tempDir('store')
    const storage = new Store(dataDir)
    const runtime = getAppRuntime({ dataDir, store: storage })
    const backend = new BwrapWorkerBackend()
    const services = runtime.composeExecutionServices(storage, { backend }, createBroker)
    t.after(async () => {
      if (services.ownsBrowser) await services.browser.close()
      await runtime.dispose()
      storage.close()
    })
    const finish = { disposition: 'inconclusive', summary: 'done' }
    const split = splitLlm(
      {
        coordinator: [
          { toolCalls: [{ name: 'bash', arguments: { command: 'rg -N marker /repos' } }] },
          { toolCalls: [{ name: 'finish_scan', arguments: finish }] },
        ],
      },
      { kind: 'none', contextWindow: 200_000 },
    )
    assert.ok(split.binding.kind === 'scripted_offline')
    const { llm } = split.binding
    const requests: SwarmLlmRequest[] = []
    const complete: SwarmLlmPort['complete'] = req => {
      requests.push(req)
      return llm.complete(req)
    }
    const result = await runCell({
      ...{ storage, services, engine: codingSwarmEngine, target: target.origin },
      repo: { kind: 'whitebox', repoDir: makeRepo() },
      llm: { kind: 'scripted_offline', llm: { ...llm, complete } },
      ...{ targetHosting: 'host_process', environment: 'local-lab', capabilityTier: 2 },
      goal: 'scripted offline cell',
      personas: [
        {
          ...{ id: 'alice', tenantId: 't1', role: 'member', privilegeTier: 'low' },
          ...{ authKind: 'bearer', secret: `tok_${randomUUID()}` },
        },
      ],
      ...{ budgetUsd: 1, maxDurationMs: 60_000, signal: never },
    })
    assert.equal(result.error, null)
    assert.equal(result.hostCounters['run_cell.llm_scripted_offline'], 1)
    assert.ok(backend.counters()['bwrap.sandboxes_started'] > 0)
    assert.equal(split.counters()['llm.prefix_drift'], 0)
    const toolOutput = requests[1]?.messages.findLast(m => m.role === 'tool')?.content
    assert.match(toolOutput ?? '', /bwrap-repo-marker/, 'the Root read the source in the sandbox')
  })
})

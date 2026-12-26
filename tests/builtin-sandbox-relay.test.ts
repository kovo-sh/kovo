/**
 * Builtin sandbox relay (`builtin-sandbox-relay.ts`): a REAL `bash` parses quoting / heredocs / `2>&1` / `|` / `||`
 * and the generated `kovo-run` / `kovo-board` shims hand only argv + stdin to the host dispatch over the scratch Unix
 * socket, authenticated by the per-lease capability token; the seam workspace mounts it on every sticky lease; the
 * digest reads the execution-time `workspace.relay.dispatch.*` counters back as typed `dispatchOutcome` tallies.
 * Loopback only: the shims run with the host `node` against a scratch dir mounted "at" its own host path.
 */
import { afterEach, beforeEach, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { request } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { MAX_SHELL_COMMAND_BYTES } from '../src/server/core/budgets/run-safety-budgets-shell.ts'
import {
  type BuiltinSandboxRelay,
  openBuiltinSandboxRelay,
  RELAY_DIRNAME,
  RELAY_SOCKET_NAME,
  type RelayBuiltinCall,
  type RelayDispatch,
  refuseInContainerBuiltin,
} from '../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { resolveRunScratchRoot } from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { buildShellEnv } from '../worker/shell-exec.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DIGEST = join(REPO_ROOT, 'scripts', 'bench-trajectory-digest.mts')

let base = ''
beforeEach(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-relay-')))
})
afterEach(() => rmSync(base, { recursive: true, force: true }))

const counterSink = () => {
  const counts: Record<string, number> = {}
  return {
    counts,
    bump: (name: string, delta = 1) => void (counts[name] = (counts[name] ?? 0) + delta),
  }
}

async function openRelay(
  t: TestContext,
  scratchDir: string,
  dispatch: RelayDispatch,
  mountedAt = scratchDir,
): Promise<{ relay: BuiltinSandboxRelay; counts: Record<string, number> }> {
  mkdirSync(scratchDir, { recursive: true })
  const c = counterSink()
  const relay = await openBuiltinSandboxRelay({
    scratchDir,
    mountedAt,
    dispatch,
    bump: c.bump,
  })
  t.after(() => relay.close())
  return { relay, counts: c.counts }
}

/**
 * Real `bash -c` with the relay shims first on PATH (host node resolves the shim's `#!/usr/bin/env node`); async, so
 * the in-process relay server keeps serving while the shell runs.
 */
function bash(
  t: TestContext,
  scratchDir: string,
  command: string,
): Promise<{ code: number | null; out: string; err: string }> {
  const PATH = `${join(scratchDir, RELAY_DIRNAME, 'bin')}:${dirname(process.execPath)}:/usr/bin:/bin`
  // stdin `ignore`, exactly like the worker's `shell_exec` child.
  const { child } = spawnDisposable(t, 'bash', ['-c', command], {
    env: { PATH },
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 4_000,
  })
  let out = ''
  let err = ''
  child.stdout?.on('data', (b: Buffer) => void (out += b.toString()))
  child.stderr?.on('data', (b: Buffer) => void (err += b.toString()))
  return new Promise(res => child.on('close', code => res({ code, out, err })))
}

/** One raw request straight to the socket (what a shim sends), resolving the parsed reply. */
function rawFrame(
  scratchDir: string,
  payload: string,
): Promise<{ exitCode: number; text: string }> {
  return new Promise((res, rej) => {
    const socketPath = join(scratchDir, RELAY_SOCKET_NAME)
    const req = request({ socketPath, path: '/relay', method: 'POST' }, r => {
      const chunks: Buffer[] = []
      r.on('data', (c: Buffer) => chunks.push(c))
      r.on('end', () => res(JSON.parse(Buffer.concat(chunks).toString('utf8'))))
    })
    req.on('error', rej)
    req.end(payload)
  })
}

const tokenOf = (scratchDir: string): string =>
  readFileSync(join(scratchDir, RELAY_DIRNAME, 'token'), 'utf8').trim()

test('real bash parses heredoc / 2>&1 / | / || before the shim hands argv + stdin to the host', async t => {
  const scratch = join(base, 's')
  const calls: RelayBuiltinCall[] = []
  const { relay, counts } = await openRelay(t, scratch, async call => {
    calls.push(call)
    return call.builtin === 'kovo-run'
      ? { outcome: 'relay_builtin', exitCode: 0, text: `served ${call.argv.join(',')}` }
      : { outcome: 'relay_builtin', exitCode: 3, text: 'board said no' }
  })
  relay.rotateToken()
  const run = await bash(
    t,
    scratch,
    `kovo-run --prove 'cross tenant' <<'EOF' 2>&1 | tr a-z A-Z\nconst a = "x; y | z" > b\nEOF`,
  )
  assert.equal(run.code, 0, run.err)
  assert.equal(run.out, 'SERVED --PROVE,CROSS TENANT\n')
  assert.deepEqual(calls[0], {
    builtin: 'kovo-run',
    argv: ['--prove', 'cross tenant'],
    stdin: 'const a = "x; y | z" > b\n',
  })
  const chained = await bash(t, scratch, `kovo-board note "a; b" || echo fallback-$?; echo done`)
  assert.equal(chained.code, 0, chained.err)
  assert.equal(chained.out, 'board said no\nfallback-3\ndone\n')
  assert.deepEqual(calls[1], { builtin: 'kovo-board', argv: ['note', 'a; b'], stdin: undefined })
  assert.equal(counts['workspace.relay.dispatch.relay_builtin'], 2)
  // The shim PATH is the worker image's own PATH (pinned against the real worker `buildShellEnv`) behind the shims.
  const imagePath = buildShellEnv('/kovo-scratch', undefined, {}).PATH
  assert.equal(relay.shellPath, `${scratch}/${RELAY_DIRNAME}/bin:${imagePath}`)
  assert.equal(buildShellEnv('/kovo-scratch', { PATH: relay.shellPath }, {}).PATH, relay.shellPath)
})

test('zero credential exposure: the container sees only shims, a lease token, argv / stdin and dispatch text', async t => {
  // A host credential the host builtin dispatch holds (broker / vault custody); it must never cross the relay.
  const CANARY = 'kovo-host-credential-canary-7f3a9c41'
  const previous = process.env.KOVO_RELAY_TEST_HOST_CREDENTIAL
  process.env.KOVO_RELAY_TEST_HOST_CREDENTIAL = `Bearer ${CANARY}`
  t.after(() => {
    if (previous === undefined) delete process.env.KOVO_RELAY_TEST_HOST_CREDENTIAL
    else process.env.KOVO_RELAY_TEST_HOST_CREDENTIAL = previous
  })
  const scratch = join(base, 's')
  const calls: RelayBuiltinCall[] = []
  const { relay } = await openRelay(t, scratch, async call => {
    calls.push(call)
    const authorized = process.env.KOVO_RELAY_TEST_HOST_CREDENTIAL?.includes(CANARY) === true
    return { outcome: 'relay_builtin', exitCode: 0, text: `authorized=${authorized}` }
  })
  relay.rotateToken()
  // Everything the container can observe: builtin output, its own env, and every file the host wrote into scratch.
  const run = await bash(
    t,
    scratch,
    `kovo-run --prove bola | cat; env; find ${scratch} -type f -exec cat {} +`,
  )
  assert.equal(run.code, 0, run.err)
  assert.match(run.out, /^authorized=true\n/, 'the host dispatch used its credential host-side')
  assert.ok(!`${run.out}\n${run.err}`.includes(CANARY), 'no host credential reaches the container')
  // The frame the host dispatch receives is exactly builtin + argv + stdin (no env, no token).
  assert.deepEqual(calls, [{ builtin: 'kovo-run', argv: ['--prove', 'bola'], stdin: undefined }])
  // The only host-minted secret in the scratch is the lease token itself (64 hex chars, nothing else).
  assert.match(readFileSync(join(scratch, RELAY_DIRNAME, 'token'), 'utf8'), /^[0-9a-f]{64}\n$/)
  const reply = await rawFrame(
    scratch,
    JSON.stringify({ v: 1, token: tokenOf(scratch), builtin: 'kovo-board', argv: ['list'] }),
  )
  assert.deepEqual(
    Object.keys(reply).sort(),
    ['exitCode', 'text'],
    'a reply carries exit + text only',
  )
})

test('capability token: refused before the first lease and after rotation; frames are bounded', async t => {
  const scratch = join(base, 's')
  const { relay, counts } = await openRelay(t, scratch, async () => ({
    outcome: 'relay_builtin',
    exitCode: 0,
    text: 'ok',
  }))
  const frame = (token: string) =>
    `${JSON.stringify({ v: 1, token, builtin: 'kovo-run', argv: ['--help'] })}\n`
  assert.equal((await rawFrame(scratch, frame(''))).exitCode, 126, 'no lease => no token')
  relay.rotateToken()
  const first = tokenOf(scratch)
  assert.equal((await rawFrame(scratch, frame(first))).exitCode, 0)
  relay.rotateToken()
  assert.notEqual(tokenOf(scratch), first)
  assert.equal((await rawFrame(scratch, frame(first))).exitCode, 126, 'stale lease token')
  assert.equal(counts['workspace.relay.token_rejected'], 2)
  assert.equal(counts['workspace.relay.token_rotated'], 2)
  assert.equal(statSync(join(scratch, RELAY_DIRNAME, 'token')).mode & 0o7, 0, 'no other bits')

  const bad = await rawFrame(scratch, '{"v":1,"token":"x","builtin":"rm","argv":[]}\n')
  assert.equal(bad.exitCode, 2)
  assert.match(bad.text, /names no host builtin/)
  const huge = await rawFrame(scratch, 'x'.repeat(MAX_SHELL_COMMAND_BYTES + 1))
  assert.equal(huge.exitCode, 2)
  assert.match(huge.text, /command ceiling \(refused, not sliced\)/)
  assert.equal(counts['workspace.relay.frame_over_ceiling'], 1)
  assert.equal(counts['workspace.relay.dispatch.usage_refused'], 1)
})

test('hostile scratch: planted relay-dir / token symlinks fail closed, never redirect host writes', async t => {
  const scratch = join(base, 's')
  const victim = join(base, 'victim')
  mkdirSync(victim)
  writeFileSync(join(victim, 'token'), 'host secret\n', { mode: 0o600 })
  const victimFile = join(victim, 'precious')
  writeFileSync(victimFile, 'keep me\n', { mode: 0o600 })
  const untouched = () => {
    assert.equal(readFileSync(join(victim, 'token'), 'utf8'), 'host secret\n')
    assert.equal(readFileSync(victimFile, 'utf8'), 'keep me\n')
    assert.equal(statSync(victimFile).mode & 0o777, 0o600)
    assert.deepEqual(readdirSync(victim).sort(), ['precious', 'token'])
  }
  const { relay, counts } = await openRelay(t, scratch, async () => ({
    outcome: 'relay_builtin',
    exitCode: 0,
    text: 'ok',
  }))
  const frame = (token: string) =>
    `${JSON.stringify({ v: 1, token, builtin: 'kovo-run', argv: [] })}\n`
  relay.rotateToken()
  const leaked = tokenOf(scratch)
  // A broken container left `token` as a symlink at a host file: rename replaces the link, the target is untouched.
  const relayDir = join(scratch, RELAY_DIRNAME)
  rmSync(join(relayDir, 'token'))
  symlinkSync(victimFile, join(relayDir, 'token'))
  relay.rotateToken()
  assert.equal(lstatSync(join(relayDir, 'token')).isFile(), true)
  untouched()
  // ...or swapped the whole relay dir for a symlink into a host dir: rotation throws and revokes every token.
  const fresh = tokenOf(scratch)
  renameSync(relayDir, join(scratch, 'moved'))
  symlinkSync(victim, relayDir)
  assert.throws(() => relay.rotateToken(), /ENOTDIR|ELOOP/)
  untouched()
  for (const tok of [leaked, fresh])
    assert.equal((await rawFrame(scratch, frame(tok))).exitCode, 126)
  assert.equal(counts['workspace.relay.token_rotated'], 2)

  // A planted relay dir at open time fails the open closed: no shim is ever written through the link.
  const planted = join(base, 'p')
  mkdirSync(planted)
  symlinkSync(victim, join(planted, RELAY_DIRNAME))
  await assert.rejects(
    openBuiltinSandboxRelay({
      scratchDir: planted,
      mountedAt: planted,
      dispatch: refuseInContainerBuiltin,
      bump: () => {},
    }),
    { code: 'EEXIST' },
  )
  untouched()
})

test('wave-0 dispatch refuses in-container builtins as usage_refused; close() unplugs the shims', async t => {
  // A scratch path past `sun_path` (107 bytes) still binds (via `/proc/self/fd/<dirfd>`).
  const scratch = join(base, 'd'.repeat(60), 'e'.repeat(60))
  assert.ok(Buffer.byteLength(join(scratch, RELAY_SOCKET_NAME)) > 107)
  // The client side stays short, as `/kovo-scratch` is in the container: a symlink plays the mount.
  const short = join(base, 'm')
  mkdirSync(scratch, { recursive: true })
  symlinkSync(scratch, short)
  const { relay, counts } = await openRelay(t, scratch, refuseInContainerBuiltin, short)
  relay.rotateToken()
  const r = await bash(t, short, `for i in 1; do kovo-run <<'EOF'\nx\nEOF\ndone`)
  assert.equal(r.code, 2)
  assert.match(r.out, /^kovo-run: host builtin; not served from inside the sandbox shell/)
  assert.equal(counts['workspace.relay.dispatch.usage_refused'], 1)
  await relay.close()
  assert.equal(existsSync(join(scratch, RELAY_SOCKET_NAME)), false)
  assert.equal(existsSync(join(scratch, RELAY_DIRNAME)), false)
  assert.throws(() => relay.rotateToken(), /closed/)
})

test('seam workspace: each sticky lease gets the shim PATH + a fresh token; release closes the relay', async () => {
  const envs: (Readonly<Record<string, string>> | undefined)[] = []
  const tokens: string[] = []
  let scratch = ''
  let breakNext = true
  const c = counterSink()
  const session = {
    shellExec: async (req: { env?: Readonly<Record<string, string>> }) => {
      envs.push(req.env)
      tokens.push(tokenOf(scratch))
      if (breakNext) {
        breakNext = false
        throw new Error('container died')
      }
      return { exitCode: 0, stdout: '', stderr: '', truncated: false as const }
    },
  }
  const sandbox = createSeamSandbox({
    timeline: UNRECORDED_TURN0,
    leaseMode: 'sticky_workspace',
    pool: { acquire: async () => ({ session, release: async () => undefined }) as never },
    bump: c.bump,
    seedSharedPlane: () => undefined,
    runScratchDir: resolveRunScratchRoot(join(base, 'data'), 'run_relay_0001', {}),
  })
  const ws = await sandbox.openWorkspace('w1', new AbortController().signal)
  scratch = ws.scratchDir
  // The first container dies under the command: it runs again, once, in the replacement.
  await ws.sandbox.execBash({ command: 'true', env: { KOVO_SCRATCH: '/kovo-scratch' } })
  assert.equal(envs.length, 2)
  assert.equal(c.counts['workspace.shell_replaced'], 1)
  assert.equal(envs[0]?.PATH?.startsWith(`/kovo-scratch/${RELAY_DIRNAME}/bin:`), true)
  assert.equal(envs[1]?.KOVO_SCRATCH, '/kovo-scratch')
  assert.equal(envs[1]?.PATH, envs[0]?.PATH)
  assert.notEqual(tokens[0], tokens[1], 'the replacement lease runs on a rotated token')
  assert.equal(c.counts['workspace.relay.opened'], 1)
  await ws.release()
  await sandbox.dispose()
  assert.equal(existsSync(scratch), true, 'persistent scratch survives release')
  assert.equal(existsSync(join(scratch, RELAY_SOCKET_NAME)), false)
  assert.equal(existsSync(join(scratch, RELAY_DIRNAME)), false)
})

test('digest CLI reports typed dispatch outcomes: parser routes + execution-time relay counters', () => {
  const dataDir = join(base, 'runs', 'app-a')
  mkdirSync(join(dataDir, 'agent-sessions'), { recursive: true })
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.exec(`CREATE TABLE runs (id TEXT PRIMARY KEY, status TEXT, spent_usd REAL, created_at INTEGER);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT NOT NULL,
      message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);`)
  db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?)').run('run-1', 'complete', 0, 1)
  const engineCounters = {
    'workspace.relay.dispatch.relay_builtin': 2,
    'workspace.relay.dispatch.usage_refused': 1,
  }
  db.prepare(
    'INSERT INTO events (run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, ?)',
  ).run('run-1', 'v9.option7.counters_checkpoint', 'm', JSON.stringify({ engineCounters }), 2)
  db.close()
  const s = new DatabaseSync(join(dataDir, 'agent-sessions', 's.sqlite'))
  s.exec('CREATE TABLE entries (id INTEGER PRIMARY KEY, commit_seq INTEGER, record TEXT)')
  // A direct builtin, a plain shell command, a compound relay call (sandbox bash) and a parser usage error.
  const commands = [
    'kovo-run --help',
    'rg -n foo src',
    'kovo-run --help; for x in 1; do :; done',
    'kovo-run --hypothesis "open',
  ]
  const model = [
    {
      role: 'assistant',
      timestamp: 3,
      content: commands.map((command, i) => ({
        type: 'toolCall',
        id: `c${i}`,
        name: 'bash',
        arguments: { command },
      })),
    },
    ...commands.map((_, i) => ({
      role: 'toolResult',
      toolCallId: `c${i}`,
      content: [{ type: 'text', text: 'exit=0\nok' }],
    })),
  ]
  const record = { model, data: { branchId: 'run-1:w1', turn: 1 } }
  s.prepare('INSERT INTO entries (commit_seq, record) VALUES (1, ?)').run(JSON.stringify(record))
  s.close()
  const res = spawnSync(
    process.execPath,
    [DIGEST, '--db', join(dataDir, 'kovo.sqlite'), '--json'],
    {
      encoding: 'utf8',
      timeout: 4_000,
    },
  )
  assert.equal(res.status, 0, res.stderr)
  const [run] = JSON.parse(res.stdout).runs
  assert.deepEqual(run.dispatch, {
    calls: { host_builtin: 1, sandbox_shell: 2, relay_builtin: 0, usage_refused: 1 },
    relay: { host_builtin: 0, sandbox_shell: 0, relay_builtin: 2, usage_refused: 1 },
  })
})

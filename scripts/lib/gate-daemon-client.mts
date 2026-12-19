#!/usr/bin/env node
/**
 * Client for the resident per-node `kovo-gate-daemon` (c89 W0-S5; server: `scripts/lib/gate-daemon-server.mts`).
 *
 * `runViaGateDaemon(request, options)` never hangs a gate and never serves stale checker logic:
 *   - It fingerprints the checker build from disk (`computeGateCheckerIdentity`) and sends it with every request; a
 *     daemon with any other identity answers `checker_skew` and retires, and the client re-forks a fresh daemon once
 *     (`gate_daemon.daemon_staleness_reforks`). A second skew falls back cold.
 *   - Liveness is an idle timer reset on every received line (the daemon heartbeats while it works). Connect, spawn
 *     readiness and request phases are all bounded; on expiry the client unlinks the wedged daemon's socket path (the
 *     daemon notices and retires itself) and answers from the cold path.
 *   - The cold path runs the SAME `handleGateRequest` on a fresh private context: identical output, no daemon.
 *   - A missing socket auto-spawns a detached daemon (when `spawn.kind === 'auto'`). The socket dir must be 0700 and
 *     owned by this uid, else the request goes cold.
 *
 * Usage:
 *   node scripts/lib/gate-daemon-client.mts --repo <dir> --tree <treeSha> --path <rel>... [--socket <path>]
 *        [--liveness-ms <n>] [--no-spawn] [--checker-file <abs>]...   # prints {path, output, counters} JSON
 *   node scripts/lib/gate-daemon-client.mts --shutdown [--socket <path>]
 */
import { spawn } from 'node:child_process'
import { lstatSync, mkdirSync, openSync, closeSync } from 'node:fs'
import { createConnection, type Socket } from 'node:net'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  GATE_DAEMON_CACHE_BYTES,
  computeGateCheckerIdentity,
  createGateDaemonContext,
  defaultGateCheckerFiles,
  handleGateRequest,
  onWireLines,
  type GateCheckOutput,
  type GateCheckRequest,
  type GateCheckerIdentity,
  type GateDaemonCounters,
  type GateWireRequest,
  type GateWireResponse,
} from './gate-daemon-server.mts'
import { observeSocket, releaseObservedSocket } from './gate-daemon-socket.mts'

/** Idle liveness window: no line from the daemon for this long (connect, readiness or mid-request) => cold path. */
export const GATE_DAEMON_LIVENESS_MS = 2_000
/** Wall-clock window for an auto-spawned daemon to bind its socket (it loads the compiler first). */
export const GATE_DAEMON_SPAWN_READY_MS = 10_000
const SPAWN_POLL_MS = 25
const CLIENT_ENTRY = fileURLToPath(import.meta.url)
const SERVER_ENTRY = join(dirname(CLIENT_ENTRY), 'gate-daemon-server.mts')

export type GateDaemonSpawnPolicy =
  | { kind: 'auto'; serverEntry: string; logPath: string }
  | { kind: 'never' }

export interface GateDaemonClientOptions {
  socketPath: string
  livenessTimeoutMs: number
  spawnReadyMs: number
  spawn: GateDaemonSpawnPolicy
  /** Files whose bytes define the checker build (`checkerTreeOid`); the daemon is spawned with the same list. */
  checkerFiles: readonly string[]
}

export type GateColdReason =
  | 'socket_dir_insecure'
  | 'daemon_absent'
  | 'spawn_failed'
  | 'liveness_timeout'
  | 'connection_lost'
  | 'protocol_error'
  | 'daemon_error'
  | 'checker_skew_persisted'

export type GateDaemonRun =
  | {
      path: 'daemon'
      daemonPid: number
      reforked: boolean
      output: GateCheckOutput
      counters: GateDaemonCounters
    }
  | {
      path: 'cold'
      reason: GateColdReason
      detail: string
      output: GateCheckOutput
      counters: GateDaemonCounters
    }

/** Node-local socket: `$XDG_RUNTIME_DIR/kovo-gate-daemon/gate-daemon.sock`, else under `~/.cache/kovo`. */
export function defaultGateDaemonSocketPath(env: NodeJS.ProcessEnv = process.env): string {
  const runtime = env.XDG_RUNTIME_DIR?.trim()
  const base = runtime
    ? join(runtime, 'kovo-gate-daemon')
    : join(homedir(), '.cache', 'kovo', 'gate-daemon')
  return join(base, 'gate-daemon.sock')
}

export function defaultGateDaemonClientOptions(
  env: NodeJS.ProcessEnv = process.env,
): GateDaemonClientOptions {
  const socketPath = defaultGateDaemonSocketPath(env)
  return {
    socketPath,
    livenessTimeoutMs: GATE_DAEMON_LIVENESS_MS,
    spawnReadyMs: GATE_DAEMON_SPAWN_READY_MS,
    spawn: {
      kind: 'auto',
      serverEntry: SERVER_ENTRY,
      logPath: join(dirname(socketPath), 'gate-daemon.log'),
    },
    checkerFiles: defaultGateCheckerFiles(),
  }
}

/** Create the socket dir 0700 if absent; `null` when it exists but is not a 0700 dir owned by this uid. */
function secureSocketDir(socketPath: string): string | null {
  const dir = dirname(socketPath)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const st = lstatSync(dir)
  const uid = process.getuid?.()
  if (!st.isDirectory()) return `${dir} is not a directory`
  if (uid !== undefined && st.uid !== uid) return `${dir} is owned by uid ${st.uid}, not ${uid}`
  if ((st.mode & 0o077) !== 0) return `${dir} has mode ${(st.mode & 0o777).toString(8)} (need 0700)`
  return null
}

type Exchange =
  | { kind: 'response'; response: GateWireResponse }
  | { kind: 'unreachable'; code: string }
  | { kind: 'timeout'; phase: 'connect' | 'response' }
  | { kind: 'lost'; detail: string }

/** One request/response exchange; the idle timer resets on every line (heartbeats included). */
function exchange(socketPath: string, msg: GateWireRequest, livenessMs: number): Promise<Exchange> {
  return new Promise(done => {
    let settled = false
    let connected = false
    const socket: Socket = createConnection(socketPath)
    const finish = (result: Exchange): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      done(result)
    }
    let timer = setTimeout(() => finish({ kind: 'timeout', phase: 'connect' }), livenessMs)
    const rearm = (): void => {
      clearTimeout(timer)
      timer = setTimeout(
        () => finish({ kind: 'timeout', phase: connected ? 'response' : 'connect' }),
        livenessMs,
      )
    }
    socket.once('connect', () => {
      connected = true
      rearm()
      socket.write(`${JSON.stringify(msg)}\n`)
    })
    onWireLines(
      socket,
      line => {
        rearm()
        let res: GateWireResponse
        try {
          res = JSON.parse(line) as GateWireResponse
        } catch (error) {
          return finish({ kind: 'lost', detail: `malformed daemon line: ${String(error)}` })
        }
        if (res.kind !== 'heartbeat') finish({ kind: 'response', response: res })
      },
      () => finish({ kind: 'lost', detail: 'daemon wire line overflow' }),
    )
    socket.on('error', (err: NodeJS.ErrnoException) => {
      if (!connected && (err.code === 'ENOENT' || err.code === 'ECONNREFUSED'))
        finish({ kind: 'unreachable', code: err.code })
      else finish({ kind: 'lost', detail: `${err.code ?? 'socket_error'}: ${err.message}` })
    })
    socket.on('close', () =>
      finish({ kind: 'lost', detail: 'daemon closed the connection without a response' }),
    )
  })
}

/** Spawn a detached daemon and wait (bounded) until it answers a ping; `null` on success, else the failure detail. */
async function spawnDaemon(
  opts: GateDaemonClientOptions,
  policy: Extract<GateDaemonSpawnPolicy, { kind: 'auto' }>,
): Promise<string | null> {
  const args = [
    policy.serverEntry,
    '--socket',
    opts.socketPath,
    ...opts.checkerFiles.flatMap(f => ['--checker-file', f]),
  ]
  const log = openSync(policy.logPath, 'a', 0o600)
  const state: { exited: string | null } = { exited: null }
  try {
    const child = spawn(process.execPath, args, { detached: true, stdio: ['ignore', log, log] })
    child.once('error', err => (state.exited = `spawn error: ${err.message}`))
    child.once('exit', (code, signal) => {
      state.exited = `daemon exited early (code ${code}, signal ${signal}); see ${policy.logPath}`
    })
    child.unref()
  } finally {
    closeSync(log)
  }
  const deadline = Date.now() + opts.spawnReadyMs
  while (Date.now() < deadline) {
    if (state.exited !== null) {
      // An "already running" exit is fine when the socket now answers (another client won the spawn race).
      const ping = await exchange(opts.socketPath, { op: 'ping' }, opts.livenessTimeoutMs)
      return ping.kind === 'response' && ping.response.kind === 'pong' ? null : state.exited
    }
    const ping = await exchange(opts.socketPath, { op: 'ping' }, opts.livenessTimeoutMs)
    if (ping.kind === 'response' && ping.response.kind === 'pong') return null
    if (ping.kind === 'timeout')
      return `spawned daemon did not answer a ping within ${opts.livenessTimeoutMs}ms`
    await new Promise(r => setTimeout(r, SPAWN_POLL_MS))
  }
  return `spawned daemon did not bind ${opts.socketPath} within ${opts.spawnReadyMs}ms`
}

/** The cold path: the same handler on a fresh private context (no daemon, no shared cache). */
async function runCold(
  request: GateCheckRequest,
  identity: GateCheckerIdentity,
  reason: GateColdReason,
  detail: string,
  reforks: number,
): Promise<GateDaemonRun> {
  const ctx = createGateDaemonContext(identity, GATE_DAEMON_CACHE_BYTES)
  const res = await handleGateRequest(ctx, { op: 'check', identity, heartbeatMs: 0, request })
  if (res.kind !== 'ok')
    throw new Error(
      `gate check failed (cold path after ${reason}: ${detail}): ${JSON.stringify(res)}`,
    )
  const counters = { ...res.counters, 'gate_daemon.daemon_staleness_reforks': reforks }
  return { path: 'cold', reason, detail, output: res.output, counters }
}

/**
 * Run a parser-only gate check through the node-local daemon, auto-spawning / re-forking it as needed, and fall back
 * to the cold path on any daemon failure. A request the cold path itself rejects (bad tree, missing path) throws.
 */
export async function runViaGateDaemon(
  request: GateCheckRequest,
  opts: GateDaemonClientOptions,
): Promise<GateDaemonRun> {
  const identity = computeGateCheckerIdentity(opts.checkerFiles)
  const insecure = secureSocketDir(opts.socketPath)
  if (insecure !== null) return runCold(request, identity, 'socket_dir_insecure', insecure, 0)
  const heartbeatMs = Math.max(1, Math.floor(opts.livenessTimeoutMs / 4))
  const msg: GateWireRequest = { op: 'check', identity, heartbeatMs, request }
  let reforks = 0
  let spawned = false
  for (;;) {
    const observed = observeSocket(opts.socketPath)
    const ex = await exchange(opts.socketPath, msg, opts.livenessTimeoutMs)
    switch (ex.kind) {
      case 'unreachable': {
        if (opts.spawn.kind === 'never')
          return runCold(request, identity, 'daemon_absent', ex.code, reforks)
        if (spawned)
          return runCold(
            request,
            identity,
            'spawn_failed',
            `socket ${ex.code} after spawn`,
            reforks,
          )
        const failure = await spawnDaemon(opts, opts.spawn)
        if (failure !== null) return runCold(request, identity, 'spawn_failed', failure, reforks)
        spawned = true
        continue
      }
      case 'timeout': {
        // Release the wedged daemon's path so the next request re-forks (it retires on its own): a CAS on `observed`.
        const released = releaseObservedSocket(opts.socketPath, observed)
        return runCold(
          request,
          identity,
          'liveness_timeout',
          `no daemon line within ${opts.livenessTimeoutMs}ms (${ex.phase}); socket ${released}`,
          reforks,
        )
      }
      case 'lost':
        return runCold(request, identity, 'connection_lost', ex.detail, reforks)
      case 'response':
        break
    }
    const res = ex.response
    switch (res.kind) {
      case 'ok':
        return {
          path: 'daemon',
          daemonPid: res.pid,
          reforked: reforks > 0,
          output: res.output,
          counters: { ...res.counters, 'gate_daemon.daemon_staleness_reforks': reforks },
        }
      case 'reject':
        // The skewed daemon released the socket path before answering: re-fork exactly once.
        if (reforks > 0) {
          return runCold(
            request,
            identity,
            'checker_skew_persisted',
            `daemon identity ${JSON.stringify(res.daemonIdentity)}`,
            reforks,
          )
        }
        reforks += 1
        spawned = false
        continue
      case 'error':
        return runCold(request, identity, 'daemon_error', `${res.code}: ${res.message}`, reforks)
      case 'pong':
      case 'stats':
      case 'bye':
      case 'heartbeat':
        return runCold(
          request,
          identity,
          'protocol_error',
          `unexpected ${res.kind} reply to check`,
          reforks,
        )
    }
  }
}

/** Ask the daemon on `socketPath` to retire; resolves to its pid, or `null` when no daemon answered. */
export async function shutdownGateDaemon(
  socketPath: string,
  livenessMs: number = GATE_DAEMON_LIVENESS_MS,
): Promise<number | null> {
  const ex = await exchange(socketPath, { op: 'shutdown' }, livenessMs)
  return ex.kind === 'response' && ex.response.kind === 'bye' ? ex.response.pid : null
}

interface ClientCli {
  mode: 'check' | 'shutdown'
  request: GateCheckRequest
  opts: GateDaemonClientOptions
}

function parseClientCli(argv: readonly string[]): ClientCli {
  const opts = defaultGateDaemonClientOptions()
  let mode: ClientCli['mode'] = 'check'
  let repoRoot = process.cwd()
  let treeSha = ''
  const paths: string[] = []
  const extraChecker: string[] = []
  let noSpawn = false
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]
    if (flag === '--shutdown') mode = 'shutdown'
    else if (flag === '--no-spawn') noSpawn = true
    else {
      const value = argv[++i]
      if (value === undefined) throw new Error(`gate-daemon-client: ${flag} needs a value`)
      if (flag === '--repo') repoRoot = resolve(value)
      else if (flag === '--tree') treeSha = value
      else if (flag === '--path') paths.push(value)
      else if (flag === '--socket') opts.socketPath = resolve(value)
      else if (flag === '--liveness-ms') opts.livenessTimeoutMs = Number(value)
      else if (flag === '--checker-file') extraChecker.push(resolve(value))
      else throw new Error(`gate-daemon-client: unknown flag ${flag}`)
    }
  }
  if (!Number.isSafeInteger(opts.livenessTimeoutMs) || opts.livenessTimeoutMs <= 0) {
    throw new Error('gate-daemon-client: --liveness-ms must be a positive integer')
  }
  if (extraChecker.length > 0) opts.checkerFiles = [...opts.checkerFiles, ...extraChecker]
  opts.spawn = noSpawn
    ? { kind: 'never' }
    : {
        kind: 'auto',
        serverEntry: SERVER_ENTRY,
        logPath: join(dirname(opts.socketPath), 'gate-daemon.log'),
      }
  return { mode, request: { repoRoot, treeSha, paths }, opts }
}

async function main(argv: readonly string[]): Promise<number> {
  const cli = parseClientCli(argv)
  if (cli.mode === 'shutdown') {
    const pid = await shutdownGateDaemon(cli.opts.socketPath, cli.opts.livenessTimeoutMs)
    process.stdout.write(`${JSON.stringify({ shutdown: pid !== null, pid })}\n`)
    return 0
  }
  const run = await runViaGateDaemon(cli.request, cli.opts)
  process.stdout.write(`${JSON.stringify(run)}\n`)
  process.stderr.write(
    `${JSON.stringify({ event: 'gate_daemon.counters', path: run.path, counters: run.counters })}\n`,
  )
  return 0
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === CLIENT_ENTRY) {
  main(process.argv.slice(2)).then(
    code => process.exit(code),
    (error: unknown) => {
      process.stderr.write(
        `gate-daemon-client: ${error instanceof Error ? error.message : String(error)}\n`,
      )
      process.exit(1)
    },
  )
}

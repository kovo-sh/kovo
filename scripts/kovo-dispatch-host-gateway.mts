#!/usr/bin/env node
/**
 * kovo-dispatch-host-gateway: the coordinator-side end of a node-relayed `kovo-dispatch` (NODES-DISPATCH: c;
 * node side: scripts/lib/dispatch-from-node.mts). Reached ONLY through an SSH forced command, so a node key
 * can run this gateway and nothing else:
 *
 *   node scripts/kovo-dispatch-host-gateway.mts --authorized-keys-line <node-key.pub>
 *     -> restrict,command="cd '<repo>' && exec '<node>' scripts/kovo-dispatch-host-gateway.mts" ssh-ed25519 AAAA... kovo-worker-1
 *
 * (append that line to the coordinator's ~/.ssh/authorized_keys; `restrict` = no pty, no agent / X11 / port
 * forwarding, no ~/.ssh/rc. Prepend `from="<node-ip>",` to pin the source address too.)
 *
 * Per request: read ONE JSON request from stdin (<= RELAY_ENVELOPE_MAX_BYTES), validate it with the shared
 * allowlist validator, materialize the carried prompt / DAG files under `~/.cache/kovo/node-dispatch/<reqId>/`
 * (dir 0700, files 0600; never /tmp), then spawn `scripts/kovo-dispatch.mjs` on the host with execFile
 * semantics (no shell) and `KOVO_DISPATCH_GATEWAY_ACTIVE=1` + the node's `KOVO_ROOM_ID`. Host pool placement,
 * leases, quota lanes, agy node registry and the merge train are the host dispatcher's own; stdout is the
 * dispatcher's byte-for-byte, stderr gains one `[kovo-dispatch-gateway] relay ...` line, the exit code is the
 * dispatcher's (128 + signal when killed). SIGTERM / SIGINT / SIGHUP are forwarded to the dispatcher.
 *
 * Lifetime: the request dir is removed when the dispatcher exits, except after a successful `--append`: the live
 * DAG run reads appended prompt files later, so that dir is retained (`retain.json` = run id) and swept by the next
 * gateway call once the run's descriptor is gone or its pid is dead. Dirs of a gateway that died (SIGKILL) are
 * swept once their owner pid is dead.
 */
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  DISPATCH_HOST_ENV,
  GATEWAY_ACTIVE_ENV,
  RELAY_ENVELOPE_MAX_BYTES,
  RELAY_REJECT_EXIT_CODE,
} from './lib/dispatch-from-node.mts'
import {
  RelayRejectError,
  assertEnvelopeSize,
  childExitCode,
  rebaseRelayFileArgs,
} from './lib/dispatch-from-node.mts'
import { validateRelayRequest, type RelayRequest } from './lib/dispatch-from-node.mts'
import { APPEND_FLAG, dagRunsDir, readDagRunMeta } from './lib/kovo-dispatch-dag-inbox.mts'

const SELF = fileURLToPath(import.meta.url)
const REPO_ROOT = resolve(dirname(SELF), '..')
const DISPATCHER = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const PRE = '[kovo-dispatch-gateway]'
const KEYS_FLAG = '--authorized-keys-line'
const RETAIN_FILE = 'retain.json'
const APPENDED_RE = /\bAPPENDED run_id=([A-Za-z0-9][A-Za-z0-9.-]*)/
const PUBKEY_RE =
  /^(ssh-[a-z0-9-]+|ecdsa-[a-z0-9-]+|sk-[A-Za-z0-9@.-]+) [A-Za-z0-9+/=]+( [^\n"]*)?$/

type Env = Record<string, string | undefined>

/** `~/.cache/kovo/node-dispatch` on the host (disk, never the RAM-backed /tmp). */
export function nodeDispatchRoot(): string {
  return join(homedir(), '.cache', 'kovo', 'node-dispatch')
}

function pidAlive(pid: unknown): boolean {
  if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM'
  }
}

function readJson(path: string): Record<string, unknown> | null {
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/** Remove request dirs (`<gateway-pid>-<uuid>`) whose gateway died, and retained append dirs whose run is over. */
function sweepRequestDirs(root: string, env: Env, say: (l: string) => void): void {
  for (const ent of readdirSync(root, { withFileTypes: true })) {
    if (!ent.isDirectory()) continue
    const name = ent.name
    const dir = join(root, name)
    const retain = readJson(join(dir, RETAIN_FILE))
    let stale: boolean
    if (retain) {
      const meta = readDagRunMeta(join(dagRunsDir(env), String(retain.runId)))
      stale = !meta.ok || !pidAlive(meta.meta.pid)
    } else stale = !pidAlive(Number(name.split('-')[0]))
    if (!stale) continue
    rmSync(dir, { recursive: true, force: true })
    say(
      `${PRE} swept request dir ${name}${retain ? ` (run ${String(retain.runId)} finished)` : ' (gateway gone)'}`,
    )
  }
}

/** Write the carried files into a fresh 0700 request dir (named by this gateway's pid) and return it. */
function materialize(req: RelayRequest, root: string): { reqId: string; dir: string } {
  const reqId = `${process.pid}-${randomUUID()}`
  const dir = join(root, reqId)
  mkdirSync(dir, { mode: 0o700 })
  chmodSync(dir, 0o700) // independent of the umask
  for (const f of req.files)
    writeFileSync(join(dir, f.name), f.content, { mode: 0o600, flag: 'wx' })
  return { reqId, dir }
}

async function readRequest(stdin: NodeJS.ReadableStream): Promise<unknown> {
  const chunks: Buffer[] = []
  let bytes = 0
  for await (const chunk of stdin) {
    bytes += (chunk as Buffer).length
    assertEnvelopeSize(bytes) // fail fast mid-stream; the message carries the bytes read so far
    chunks.push(chunk as Buffer)
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch (err) {
    throw new RelayRejectError(`request is not JSON: ${(err as Error).message}`)
  }
}

/** Gateway main: one request in, one host dispatcher run out; resolves to the exit code. */
export async function runGateway(env: Env = process.env): Promise<number> {
  const say = (l: string) => process.stderr.write(`${l}\n`)
  let req: RelayRequest
  try {
    req = validateRelayRequest(await readRequest(process.stdin))
  } catch (err) {
    if (!(err instanceof RelayRejectError)) throw err
    say(`${PRE} error: ${err.message}`)
    return RELAY_REJECT_EXIT_CODE
  }
  const root = nodeDispatchRoot()
  mkdirSync(root, { recursive: true, mode: 0o700 })
  sweepRequestDirs(root, env, say)
  const { reqId, dir } = materialize(req, root)
  const isAppend = req.argv.includes(APPEND_FLAG)
  say(
    `${PRE} relay req=${reqId} node=${req.origin.node} room=${req.origin.room} max_bytes=${RELAY_ENVELOPE_MAX_BYTES}`,
  )
  const childEnv: Env = { ...env, [GATEWAY_ACTIVE_ENV]: '1', KOVO_ROOM_ID: req.origin.room }
  delete childEnv[DISPATCH_HOST_ENV]
  const child = spawn(process.execPath, [DISPATCHER, ...rebaseRelayFileArgs(req, dir)], {
    cwd: REPO_ROOT,
    env: childEnv,
    stdio: ['ignore', isAppend ? 'pipe' : 'inherit', 'inherit'],
  })
  let appendOut = '' // an --append run prints a few lines; the APPENDED line names the run that owns the dir
  child.stdout?.on('data', (chunk: Buffer) => {
    process.stdout.write(chunk)
    appendOut += chunk.toString('utf8')
  })
  const signals: NodeJS.Signals[] = ['SIGTERM', 'SIGINT', 'SIGHUP']
  const forward = (sig: NodeJS.Signals) => child.kill(sig)
  for (const sig of signals) process.on(sig, forward)
  const exit = await new Promise<number>(settle => {
    child.on('error', err => {
      say(`${PRE} error: cannot spawn ${DISPATCHER}: ${err.message}`)
      settle(1)
    })
    child.on('close', (code, signal) => settle(childExitCode(code, signal)))
  })
  for (const sig of signals) process.off(sig, forward)
  const appendedRunId = APPENDED_RE.exec(appendOut)?.[1]
  if (exit === 0 && appendedRunId) {
    writeFileSync(join(dir, RETAIN_FILE), `${JSON.stringify({ runId: appendedRunId })}\n`, {
      mode: 0o600,
    })
    say(`${PRE} retained req=${reqId} for live run ${appendedRunId} (swept once the run ends)`)
  } else rmSync(dir, { recursive: true, force: true })
  return exit
}

/** The `authorized_keys` forced-command line binding one node public key to this gateway only. */
export function authorizedKeysLine(pubkey: string): string {
  const key = pubkey.trim()
  if (!PUBKEY_RE.test(key))
    throw new RelayRejectError('not a single OpenSSH public key line (no options prefix)')
  for (const p of [REPO_ROOT, process.execPath])
    if (/["'\\\n]/.test(p))
      throw new RelayRejectError(`path ${JSON.stringify(p)} cannot be quoted in a forced command`)
  const command = `cd '${REPO_ROOT}' && exec '${process.execPath}' scripts/kovo-dispatch-host-gateway.mts`
  return `restrict,command="${command}" ${key}`
}

async function main(argv: string[]): Promise<number> {
  if (argv[0] === KEYS_FLAG && argv.length === 2) {
    try {
      process.stdout.write(`${authorizedKeysLine(readFileSync(argv[1], 'utf8'))}\n`)
      return 0
    } catch (err) {
      process.stderr.write(`${PRE} error: ${(err as Error).message}\n`)
      return RELAY_REJECT_EXIT_CODE
    }
  }
  if (argv.length) {
    process.stderr.write(
      `${PRE} usage: (request JSON on stdin) | ${SELF}\n       ${SELF} ${KEYS_FLAG} <node-key.pub>\n`,
    )
    return RELAY_REJECT_EXIT_CODE
  }
  return runGateway()
}

// Realpath on both sides: a symlinked checkout behind the forced command must still run (never a silent exit 0).
if (process.argv[1] && realpathSync(resolve(process.argv[1])) === realpathSync(SELF)) {
  main(process.argv.slice(2)).then(
    code => (process.exitCode = code),
    err => {
      process.stderr.write(`${PRE} fatal: ${(err as Error)?.stack ?? err}\n`)
      process.exitCode = 1
    },
  )
}

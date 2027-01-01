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
 * allowlist validator, materialize the carried prompt / DAG / attached files under `~/.cache/kovo/node-dispatch/<reqId>/`
 * (dir 0700, files 0600; never /tmp), then spawn `scripts/kovo-dispatch.mjs` on the host with execFile
 * semantics (no shell) and `KOVO_DISPATCH_GATEWAY_ACTIVE=1` + the node's `KOVO_ROOM_ID`. Host pool placement,
 * leases, quota lanes, agy node registry and the merge train are the host dispatcher's own; stdout is the
 * dispatcher's byte-for-byte, stderr gains one `[kovo-dispatch-gateway] relay ...` line, the exit code is the
 * dispatcher's (128 + signal when killed). SIGTERM / SIGINT / SIGHUP are forwarded to the dispatcher.
 *
 * Host paths never come from the node: `--repo <name>` maps a known repo name (`guardian` = this checkout,
 * `foundry` = the host layout's foundry dir) to its host dir, and `--out <placeholder>` is rebased into the request
 * dir. Once the dispatcher exits, each produced out file (<= RELAY_OUT_MAX_BYTES, else exit 1 when it was 0) is
 * printed on stdout as one `[kovo-dispatch-gateway] out <name> b64:<base64>` line for the node to write back.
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
  lstatSync,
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
import { RELAY_OUT_MAX_BYTES, formatGatewayOutLine } from './lib/dispatch-from-node.mts'
import { isRelayAttachmentName, materializeAttachment } from './lib/dispatch-relay-attachments.mts'
import type { RelayRepoName } from './lib/dispatch-from-node.mts'
import { APPEND_FLAG, dagRunsDir } from './lib/kovo-dispatch-dag-inbox.mts'
import { readDagRunDir } from './lib/dag-run-dir-reap.mts'
import { ownerAlive } from './lib/boot-safe-lock.mts'
import { envLayoutPath } from './lib/pool-registry.mts'
import { writeFileAtomic } from './lib/atomic-write.mts'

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

/** A request dir's `retain.json`: absent, a run id, or corrupt (that one dir's fault, never the whole sweep's). */
type RetainState =
  | { kind: 'absent' }
  | { kind: 'run'; runId: string }
  | { kind: 'corrupt'; reason: string }

function readRetain(path: string): RetainState {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { kind: 'absent' }
    throw err
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch (err) {
    return { kind: 'corrupt', reason: (err as Error).message }
  }
  const runId = (parsed as { runId?: unknown } | null)?.runId
  if (typeof runId !== 'string' || !runId)
    return { kind: 'corrupt', reason: 'runId is not a non-empty string' }
  return { kind: 'run', runId }
}

/** Remove request dirs (`<gateway-pid>-<uuid>`) whose gateway died, and retained append dirs whose run is over. */
function sweepRequestDirs(root: string, env: Env, say: (l: string) => void): void {
  for (const ent of readdirSync(root, { withFileTypes: true })) {
    if (!ent.isDirectory()) continue
    const name = ent.name
    const dir = join(root, name)
    const retain = readRetain(join(dir, RETAIN_FILE))
    let why: string | null
    switch (retain.kind) {
      case 'run': {
        // A run dir whose owner may be live (readable, or unreadable but unjudgeable) keeps its retained dir.
        const run = readDagRunDir(join(dagRunsDir(env), retain.runId), ownerAlive)
        const live = run.kind === 'unjudgeable' || (run.kind === 'readable' && run.ownerLive)
        why = live ? null : `run ${retain.runId} finished`
        break
      }
      case 'corrupt': // torn write (ENOSPC / crash before flush): expire this dir, keep sweeping the rest
        why = `unreadable ${RETAIN_FILE}: ${retain.reason}`
        break
      case 'absent': // request dir name: no identity recorded
        why = ownerAlive(Number(name.split('-')[0]), null) ? null : 'gateway gone'
        break
      default: {
        const never: never = retain
        throw new Error(`unknown retain state ${JSON.stringify(never)}`)
      }
    }
    if (why === null) continue
    rmSync(dir, { recursive: true, force: true })
    say(`${PRE} swept request dir ${name} (${why})`)
  }
}

/**
 * Write the carried files into a fresh 0700 request dir (named by this gateway's pid) and return it. A refused
 * attachment removes the dir again and throws RelayRejectError.
 */
function materialize(req: RelayRequest, root: string): { reqId: string; dir: string } {
  const reqId = `${process.pid}-${randomUUID()}`
  const dir = join(root, reqId)
  mkdirSync(dir, { mode: 0o700 })
  chmodSync(dir, 0o700) // independent of the umask
  try {
    for (const f of req.files)
      if (isRelayAttachmentName(f.name)) materializeAttachment(f, dir, RelayRejectError)
      else writeFileSync(join(dir, f.name), f.content, { mode: 0o600, flag: 'wx' })
  } catch (err) {
    rmSync(dir, { recursive: true, force: true })
    throw err
  }
  return { reqId, dir }
}

/** Host dir of a relayed `--repo` name: this checkout, or the host layout's foundry dir (`$KOVO_FOUNDRY_DIR`). */
function relayRepoDir(name: RelayRepoName, env: Env): string {
  switch (name) {
    case 'guardian':
      return REPO_ROOT
    case 'foundry':
      return envLayoutPath('foundry', env)
    default: {
      const never: never = name
      throw new RelayRejectError(`unknown host repo ${String(never)}`)
    }
  }
}

/** Print each produced `--out` file as one out line; false when a file is unreadable or over the ceiling. */
function emitOutFiles(dir: string, names: readonly string[], say: (l: string) => void): boolean {
  let ok = true
  for (const name of names) {
    const path = join(dir, name)
    let size: number
    try {
      const st = lstatSync(path)
      if (!st.isFile()) throw new Error('not a regular file')
      size = st.size
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        say(`${PRE} out ${name} not produced`)
        continue
      }
      say(`${PRE} error: out ${name}: ${(err as Error).message}`)
      ok = false
      continue
    }
    if (size > RELAY_OUT_MAX_BYTES) {
      say(
        `${PRE} error: out ${name} is ${size} bytes (max RELAY_OUT_MAX_BYTES=${RELAY_OUT_MAX_BYTES}); not returned`,
      )
      ok = false
      continue
    }
    process.stdout.write(formatGatewayOutLine(name, readFileSync(path)))
  }
  return ok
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
  const root = nodeDispatchRoot()
  let req: RelayRequest
  let placed: { reqId: string; dir: string }
  try {
    req = validateRelayRequest(await readRequest(process.stdin))
    mkdirSync(root, { recursive: true, mode: 0o700 })
    sweepRequestDirs(root, env, say)
    placed = materialize(req, root)
  } catch (err) {
    if (!(err instanceof RelayRejectError)) throw err
    say(`${PRE} error: ${err.message}`)
    return RELAY_REJECT_EXIT_CODE
  }
  const { reqId, dir } = placed
  const isAppend = req.argv.includes(APPEND_FLAG)
  say(
    `${PRE} relay req=${reqId} node=${req.origin.node} room=${req.origin.room} max_bytes=${RELAY_ENVELOPE_MAX_BYTES}`,
  )
  const childEnv: Env = { ...env, [GATEWAY_ACTIVE_ENV]: '1', KOVO_ROOM_ID: req.origin.room }
  delete childEnv[DISPATCH_HOST_ENV]
  const rebased = rebaseRelayFileArgs(req, dir, name => relayRepoDir(name, env))
  const child = spawn(process.execPath, [DISPATCHER, ...rebased.argv], {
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
  const outsOk = emitOutFiles(dir, rebased.outNames, say)
  const appendedRunId = APPENDED_RE.exec(appendOut)?.[1]
  if (exit === 0 && appendedRunId) {
    writeFileAtomic(join(dir, RETAIN_FILE), `${JSON.stringify({ runId: appendedRunId })}\n`)
    say(`${PRE} retained req=${reqId} for live run ${appendedRunId} (swept once the run ends)`)
  } else rmSync(dir, { recursive: true, force: true })
  return exit === 0 && !outsOk ? 1 : exit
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

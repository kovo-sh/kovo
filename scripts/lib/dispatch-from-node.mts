/**
 * dispatch-from-node: relay `scripts/kovo-dispatch.mjs` from a pool worker node to the coordinator host
 * (NODES-DISPATCH: c). One source of truth: the node never replicates the worker registry, merge-train
 * queue, agy node registry, leases, quota ledgers or provider credentials. Instead it packages the
 * validated argv plus the local prompt / DAG files into one bounded JSON request and pipes it over a
 * narrow forced-command SSH channel to `scripts/kovo-dispatch-host-gateway.mts`, which re-validates the
 * same request (this module is the one validator both sides run) and executes the real dispatcher on
 * the host. stdout / stderr stream back through ssh untouched; the exit code is the host dispatcher's.
 *
 * Opt-in per session: `KOVO_DISPATCH_HOST=<ssh destination>` (an ssh config alias or `user@host`) on
 * the node. The gateway sets `KOVO_DISPATCH_GATEWAY_ACTIVE=1` (and drops `KOVO_DISPATCH_HOST`) for the
 * host dispatcher, so a relayed dispatch can never relay again.
 *
 * Relayable flags are an explicit allowlist; host-path flags (`--repo`, `--out`, `--target-mirror`),
 * subcommands (`worker-exec`, `job-done`) and DAG `cmd` jobs are refused. Every string value is checked
 * for command-forming metacharacters (`; & | \` $ < > \\`, control chars) even though the gateway never
 * runs a shell, and file references must name a file carried in the request (never a host path).
 */
import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { constants, hostname } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { ALLOW_PROACTIVE_CYBER_KEY } from './dispatch-proactive-cyber.mts'
import { GEMINI_OPT_IN_KEYS } from './dispatch-agy.mts'
import { HOLD_FLAG } from './kovo-dispatch-auto-merge.mts'
import { ANY_ROOM_FLAG, dagOwnerRoom } from './kovo-dispatch-dag-room.mts'

type Env = Readonly<Record<string, string | undefined>>

export const DISPATCH_HOST_ENV = 'KOVO_DISPATCH_HOST'
export const GATEWAY_ACTIVE_ENV = 'KOVO_DISPATCH_GATEWAY_ACTIVE'
/** Fixed remote command (the forced command ignores it; without one the host fails closed: no such command). */
export const GATEWAY_REMOTE_COMMAND = 'kovo-dispatch-host-gateway'
/** Same code as kovo-dispatch's usage exit: the request was refused before anything ran. */
export const RELAY_REJECT_EXIT_CODE = 2
/** Serialized request ceiling (prompt briefs are <= 48 KiB each; a large DAG stays far below). */
export const RELAY_ENVELOPE_MAX_BYTES = 16 * 1024 * 1024
const RELAY_VERSION = 1

export class RelayRejectError extends Error {}

export interface RelayFile {
  name: string
  content: string
}

export interface RelayRequest {
  version: 1
  origin: { node: string; room: string }
  argv: string[]
  files: RelayFile[]
}

type ValueKind =
  | 'stream'
  | 'promptFile'
  | 'dagFile'
  | 'token'
  | 'int'
  | 'text'
  | 'branch'
  | 'runRef'
  | 'leaseList'
  | 'idList'

const VALUE_FLAGS: Readonly<Record<string, ValueKind>> = {
  '--stream': 'stream',
  '--prompt-file': 'promptFile',
  '--dag': 'dagFile',
  '--append': 'runRef',
  '--mode': 'token',
  '--model': 'token',
  '--pool': 'token',
  '--effort': 'token',
  '--title': 'text',
  '--why': 'text',
  '--wave-title': 'text',
  '--lease': 'leaseList',
  '--depends-on': 'idList',
  '--auto-repair': 'int',
  '--timeout-sec': 'int',
  '--target-branch': 'branch',
}
const BOOL_FLAGS: ReadonlySet<string> = new Set([
  '--allow-kernel',
  '--kernel-review',
  ANY_ROOM_FLAG,
  HOLD_FLAG,
  '--dry-run',
  '--help',
  '-h',
])
/** DAG entry keys a node may relay: `cmd` (host shell), `out` / `targetMirror` (host paths) are excluded. */
const DAG_ENTRY_KEYS: ReadonlySet<string> = new Set([
  'id',
  'dependsOn',
  'autoMerge',
  'hold',
  'lease',
  'allowLedgers',
  'stream',
  'promptFile',
  'model',
  'mode',
  'kernelReview',
  'allowKernel',
  'jobKind',
  'lane',
  'title',
  'why',
  'effort',
  'mergePriority',
  'autoEscalate',
  'serviceTier',
  'allowRawSecurityTerms',
  ALLOW_PROACTIVE_CYBER_KEY,
  ...Object.values(GEMINI_OPT_IN_KEYS),
])
const DAG_OBJECT_KEYS: ReadonlySet<string> = new Set(['title', 'jobs'])

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const ROOM_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/
const RUN_REF_RE = /^(latest|[A-Za-z0-9][A-Za-z0-9.-]{0,95})$/
const INT_RE = /^\d{1,7}$/
const BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$/
const LEASE_RE = /^[A-Za-z0-9_.*{}-][A-Za-z0-9_.*{}/-]*$/
const FILE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/
const SSH_DEST_RE = /^[A-Za-z0-9_][A-Za-z0-9._@-]*$/
// eslint-disable-next-line no-control-regex -- control characters are exactly what this rejects
const COMMAND_META_RE = /[;&|`$<>\\\u0000-\u001f\u007f]/

function reject(msg: string): never {
  throw new RelayRejectError(msg)
}
const hasDotDotSegment = (s: string) => s.split('/').includes('..')
const isObject = (v: unknown): v is Record<string, unknown> =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v)

/** True when this `kovo-dispatch` invocation must relay to the coordinator instead of running locally. */
export function shouldRelayDispatchToHost(env: Env): boolean {
  return Boolean(env[DISPATCH_HOST_ENV]) && env[GATEWAY_ACTIVE_ENV] !== '1'
}

/** `--flag=value` -> `--flag value`, so both sides walk one grammar. */
function splitInlineValues(argv: readonly string[]): string[] {
  return argv.flatMap(a => {
    const eq = a.startsWith('--') ? a.indexOf('=') : -1
    return eq > 0 ? [a.slice(0, eq), a.slice(eq + 1)] : [a]
  })
}

interface ArgvStep {
  flag: string
  kind: ValueKind | null
  valueIndex: number
}

/** Walk argv against the allowlist (a value flag always consumes the next token, as kovo-dispatch does). */
function walkRelayArgv(argv: readonly string[]): ArgvStep[] {
  const steps: ArgvStep[] = []
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]
    if (BOOL_FLAGS.has(flag)) {
      steps.push({ flag, kind: null, valueIndex: -1 })
      continue
    }
    if (!Object.hasOwn(VALUE_FLAGS, flag)) {
      reject(
        flag.startsWith('-')
          ? `${flag} is not relayable from a node (allowed: ${[...Object.keys(VALUE_FLAGS), ...BOOL_FLAGS].join(' ')})`
          : `unexpected argument ${JSON.stringify(flag)} (subcommands never relay)`,
      )
    }
    if (i + 1 >= argv.length) reject(`${flag} requires a value`)
    steps.push({ flag, kind: VALUE_FLAGS[flag], valueIndex: ++i })
  }
  return steps
}

function checkLease(where: string, glob: string): void {
  if (!LEASE_RE.test(glob) || hasDotDotSegment(glob))
    reject(
      `${where}: lease glob ${JSON.stringify(glob)} must be repo-relative (no .., no leading /)`,
    )
}

function checkValue(kind: ValueKind, flag: string, v: string, files: ReadonlySet<string>): void {
  if (COMMAND_META_RE.test(v))
    reject(`${flag}: value contains a shell metacharacter or control character`)
  const ok = (re: RegExp) => re.test(v) || reject(`${flag}: invalid value ${JSON.stringify(v)}`)
  if (kind === 'stream' || kind === 'token') ok(NAME_RE)
  else if (kind === 'int') ok(INT_RE)
  else if (kind === 'runRef') ok(RUN_REF_RE)
  else if (kind === 'branch') {
    ok(BRANCH_RE)
    if (hasDotDotSegment(v)) reject(`${flag}: path traversal in ${JSON.stringify(v)}`)
  } else if (kind === 'leaseList') v.split(',').forEach(g => checkLease(flag, g.trim()))
  else if (kind === 'idList')
    v.split(',').forEach(
      id => NAME_RE.test(id.trim()) || reject(`${flag}: invalid id ${JSON.stringify(id)}`),
    )
  else if (kind === 'promptFile' || kind === 'dagFile') {
    if (!files.has(v))
      reject(`${flag}: ${JSON.stringify(v)} is not a file carried in the relay request`)
  }
}

/** Every string anywhere in a DAG value must be free of command-forming metacharacters. */
function checkDagStrings(where: string, v: unknown): void {
  if (typeof v === 'string') {
    if (COMMAND_META_RE.test(v))
      reject(`${where}: value contains a shell metacharacter or control character`)
  } else if (Array.isArray(v)) v.forEach((x, i) => checkDagStrings(`${where}[${i}]`, x))
  else if (isObject(v)) for (const [k, x] of Object.entries(v)) checkDagStrings(`${where}.${k}`, x)
}

/** DAG manifest entries of a relayed `--dag` file (array or `{title, jobs}`). */
function dagEntries(where: string, parsed: unknown): unknown[] {
  if (Array.isArray(parsed)) return parsed
  if (!isObject(parsed)) return reject(`${where} must be a JSON array or {"jobs": [...]}`)
  const bad = Object.keys(parsed).filter(k => !DAG_OBJECT_KEYS.has(k))
  if (bad.length) reject(`${where}: unknown key(s) ${bad.join(', ')}`)
  return Array.isArray(parsed.jobs) ? parsed.jobs : reject(`${where}: jobs must be an array`)
}

function checkDagFile(file: RelayFile, files: ReadonlySet<string>, referenced: Set<string>): void {
  let parsed: unknown
  try {
    parsed = JSON.parse(file.content)
  } catch (err) {
    reject(`--dag ${file.name}: invalid JSON (${(err as Error).message})`)
  }
  checkDagStrings(`--dag ${file.name}`, parsed)
  dagEntries(`--dag ${file.name}`, parsed).forEach((raw, i) => {
    const where = `--dag ${file.name}[${i}]`
    if (!isObject(raw)) return reject(`${where} must be an object`)
    for (const key of Object.keys(raw))
      if (!DAG_ENTRY_KEYS.has(key))
        reject(`${where}: key ${JSON.stringify(key)} is not relayable from a node`)
    if (raw.lease !== undefined)
      (Array.isArray(raw.lease) ? raw.lease : [raw.lease]).forEach(g =>
        checkLease(where, String(g)),
      )
    const pf = raw.promptFile
    if (typeof pf !== 'string' || !files.has(pf))
      return reject(
        `${where}: promptFile ${JSON.stringify(pf)} is not a file carried in the relay request`,
      )
    referenced.add(pf)
  })
}

/** The one request validator (node pre-check and host gateway): returns the typed request or throws. */
export function validateRelayRequest(raw: unknown): RelayRequest {
  if (!isObject(raw)) return reject('request must be a JSON object')
  const keys = Object.keys(raw).sort().join(',')
  if (keys !== 'argv,files,origin,version')
    reject(`request keys must be exactly version, origin, argv, files (got ${keys})`)
  if (raw.version !== RELAY_VERSION)
    reject(`unsupported request version ${JSON.stringify(raw.version)}`)
  const { origin, argv, files } = raw
  if (!isObject(origin) || Object.keys(origin).sort().join(',') !== 'node,room')
    reject('origin must be {node, room}')
  const o = origin as Record<string, unknown>
  if (typeof o.node !== 'string' || !NAME_RE.test(o.node))
    reject(`invalid origin node ${JSON.stringify(o.node)}`)
  if (typeof o.room !== 'string' || !ROOM_RE.test(o.room))
    reject(`invalid origin room ${JSON.stringify(o.room)}`)
  if (!Array.isArray(argv) || !argv.every(a => typeof a === 'string'))
    reject('argv must be an array of strings')
  if (!Array.isArray(files)) return reject('files must be an array')
  const names = new Set<string>()
  for (const f of files) {
    if (
      !isObject(f) ||
      typeof f.name !== 'string' ||
      typeof f.content !== 'string' ||
      Object.keys(f).length !== 2
    )
      reject('each file must be {name, content} strings')
    const name = String((f as Record<string, unknown>).name)
    if (!FILE_NAME_RE.test(name) || name.includes('..'))
      reject(`invalid relayed file name ${JSON.stringify(name)} (path traversal?)`)
    if (names.has(name)) reject(`duplicate relayed file name ${name}`)
    names.add(name)
  }
  const req: RelayRequest = {
    version: RELAY_VERSION,
    origin: { node: String(o.node), room: String(o.room) },
    argv: [...(argv as string[])],
    files: (files as RelayFile[]).map(f => ({ name: f.name, content: f.content })),
  }
  const referenced = new Set<string>()
  for (const step of walkRelayArgv(req.argv)) {
    if (step.kind === null) continue
    const v = req.argv[step.valueIndex]
    checkValue(step.kind, step.flag, v, names)
    if (step.kind === 'promptFile') referenced.add(v)
    if (step.kind === 'dagFile') {
      referenced.add(v)
      checkDagFile(req.files.find(f => f.name === v) as RelayFile, names, referenced)
    }
  }
  const stray = [...names].filter(n => !referenced.has(n))
  if (stray.length) reject(`relayed file(s) not referenced by argv or DAG: ${stray.join(', ')}`)
  return req
}

function envelopeBytes(req: RelayRequest): number {
  return Buffer.byteLength(JSON.stringify(req), 'utf8')
}

/** Fail fast (with the measured size) when a serialized request crosses RELAY_ENVELOPE_MAX_BYTES. */
export function assertEnvelopeSize(bytes: number): void {
  if (bytes > RELAY_ENVELOPE_MAX_BYTES)
    reject(
      `relay request is ${bytes} bytes (max RELAY_ENVELOPE_MAX_BYTES=${RELAY_ENVELOPE_MAX_BYTES}); split the DAG`,
    )
}

interface BuildOptions {
  cwd: string
  env: Env
  readFile?: (path: string) => string
  node?: string
}

/** Node side: package argv + every referenced prompt / DAG file into one validated request (no env, no creds). */
export function buildRelayRequest(argv: readonly string[], o: BuildOptions): RelayRequest {
  const readFile = o.readFile ?? ((p: string) => readFileSync(p, 'utf8'))
  const read = (flag: string, path: string) => {
    try {
      return readFile(path)
    } catch (err) {
      return reject(`cannot read ${flag} ${path}: ${(err as Error).message}`)
    }
  }
  const args = splitInlineValues(argv)
  const files: RelayFile[] = []
  const carry = (content: string, ext: string) => {
    const name = `f${files.length}${ext}`
    files.push({ name, content })
    return name
  }
  for (const step of walkRelayArgv(args)) {
    const path =
      step.kind === 'promptFile' || step.kind === 'dagFile'
        ? resolve(o.cwd, args[step.valueIndex])
        : ''
    if (step.kind === 'promptFile') args[step.valueIndex] = carry(read(step.flag, path), '.md')
    if (step.kind !== 'dagFile') continue
    let parsed: unknown
    try {
      parsed = JSON.parse(read(step.flag, path))
    } catch (err) {
      reject(`--dag ${path}: invalid JSON (${(err as Error).message})`)
    }
    for (const entry of dagEntries(`--dag ${path}`, parsed)) {
      if (isObject(entry) && typeof entry.promptFile === 'string')
        entry.promptFile = carry(
          read('promptFile', resolve(dirname(path), entry.promptFile)),
          '.md',
        )
    }
    args[step.valueIndex] = carry(`${JSON.stringify(parsed, null, 2)}\n`, '.json')
  }
  const req: RelayRequest = {
    version: RELAY_VERSION,
    origin: { node: o.node ?? hostname(), room: dagOwnerRoom(o.env) },
    argv: args,
    files,
  }
  assertEnvelopeSize(envelopeBytes(req))
  return validateRelayRequest(req)
}

/** Host side: argv with every carried-file reference rebased onto the materialized request dir. */
export function rebaseRelayFileArgs(req: RelayRequest, dir: string): string[] {
  const argv = [...req.argv]
  for (const step of walkRelayArgv(argv))
    if (step.kind === 'promptFile' || step.kind === 'dagFile')
      argv[step.valueIndex] = join(dir, argv[step.valueIndex])
  return argv
}

/** Fixed, non-interactive ssh argv: no pty, no agent / X11 / port forwarding, no password prompts. */
export function relaySshArgs(dest: string): string[] {
  if (!SSH_DEST_RE.test(dest))
    reject(`${DISPATCH_HOST_ENV}=${JSON.stringify(dest)} must be an ssh alias or user@host`)
  const opts = ['BatchMode=yes', 'ForwardAgent=no', 'ForwardX11=no', 'ClearAllForwardings=yes']
  return ['-T', ...opts.flatMap(x => ['-o', x]), '--', dest, GATEWAY_REMOTE_COMMAND]
}

/** Exit code of a finished child: its code, else 128 + signal number (shell convention). */
export function childExitCode(code: number | null, signal: NodeJS.Signals | null): number {
  if (code !== null) return code
  return 128 + (signal ? (constants.signals[signal] ?? 0) : 0)
}

interface RelayOptions {
  env: Env
  cwd: string
  stderr: NodeJS.WritableStream
}

/** Node-side CLI path: relay this dispatch to the coordinator gateway and return its exact exit code. */
export async function relayDispatchToHost(
  argv: readonly string[],
  o: RelayOptions,
): Promise<number> {
  let req: RelayRequest
  let sshArgs: string[]
  try {
    req = buildRelayRequest(argv, { cwd: o.cwd, env: o.env })
    sshArgs = relaySshArgs(String(o.env[DISPATCH_HOST_ENV]))
  } catch (err) {
    if (!(err instanceof RelayRejectError)) throw err
    o.stderr.write(`[kovo-dispatch] relay error: ${err.message}\n`)
    return RELAY_REJECT_EXIT_CODE
  }
  return new Promise<number>(settle => {
    const child = spawn('ssh', sshArgs, {
      stdio: ['pipe', 'inherit', 'inherit'],
      env: { ...o.env },
    })
    child.on('error', err => {
      o.stderr.write(`[kovo-dispatch] relay error: cannot run ssh: ${err.message}\n`)
      settle(1)
    })
    // EPIPE here means the gateway closed early; its exit status (or ssh's 255) is the surfaced failure.
    child.stdin.on('error', err =>
      o.stderr.write(`[kovo-dispatch] relay: request write failed: ${err.message}\n`),
    )
    child.on('close', (code, signal) => settle(childExitCode(code, signal)))
    child.stdin.end(JSON.stringify(req))
  })
}

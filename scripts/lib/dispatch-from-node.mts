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
 * Relayable flags are an explicit allowlist; `--target-mirror`, subcommands (`worker-exec`, `job-done`) and
 * DAG `cmd` / `out` / `targetMirror` keys are refused. Every string value is checked for command-forming
 * metacharacters (`; & | \` $ < > \\`, control chars) even though the gateway never runs a shell, and file
 * references must name a file carried in the request (never a host path). Host-path flags never carry a path:
 *   - `--repo <name>` names a known host repo (RELAY_REPO_NAMES); the gateway maps it to its own checkout / layout
 *     dir. Absolute paths, `..`, slashes and unknown names are refused.
 *   - `--out <path>` is remembered on the node and replaced by a placeholder (`out0`) the gateway rebases into its
 *     private request dir. After the host dispatcher exits the gateway prints one
 *     `[kovo-dispatch-gateway] out <name> b64:<base64>` line per produced file (<= RELAY_OUT_MAX_BYTES); the node
 *     strips those lines from the relayed stdout and writes each file back to the caller's original path.
 *   - `--attach <path>` (and a DAG job's `attach`) is validated and read on the node, then carried as a file the
 *     gateway writes into that request dir (dispatch-relay-attachments.mts).
 */
import { spawn } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { constants, hostname } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { ALLOW_PROACTIVE_CYBER_KEY } from './dispatch-proactive-cyber.mts'
import { GEMINI_OPT_IN_KEYS } from './dispatch-agy.mts'
import { ATTACH_FLAG } from './dispatch-attachments.mts'
import {
  attachmentCarrier,
  isRelayAttachmentName,
  relayAttachmentFault,
} from './dispatch-relay-attachments.mts'
import { separateFlagValue } from './dispatch-flag-value.mts'
import { HOLD_FLAG } from './kovo-dispatch-auto-merge.mts'
import { ANY_ROOM_FLAG, dagOwnerRoom } from './kovo-dispatch-dag-room.mts'

const APPEND_FLAG = '--append'

type Env = Readonly<Record<string, string | undefined>>

export const DISPATCH_HOST_ENV = 'KOVO_DISPATCH_HOST'
export const GATEWAY_ACTIVE_ENV = 'KOVO_DISPATCH_GATEWAY_ACTIVE'
/** Fixed remote command (the forced command ignores it; without one the host fails closed: no such command). */
export const GATEWAY_REMOTE_COMMAND = 'kovo-dispatch-host-gateway'
/** Same code as kovo-dispatch's usage exit: the request was refused before anything ran. */
export const RELAY_REJECT_EXIT_CODE = 2
/** Serialized request ceiling (prompt briefs are <= 48 KiB each; a large DAG stays far below). */
export const RELAY_ENVELOPE_MAX_BYTES = 16 * 1024 * 1024
/** Ceiling of one `--out` result file the gateway returns (base64 on one stdout line). */
export const RELAY_OUT_MAX_BYTES = 16 * 1024 * 1024
/** stdout line prefix of a returned `--out` file: `<prefix><name> b64:<base64>\n`. */
export const GATEWAY_OUT_PREFIX = '[kovo-dispatch-gateway] out '
const OUT_B64_SEP = ' b64:'
/** Host repos a node may name with `--repo` (the gateway resolves each to a host dir; never a node path). */
export const RELAY_REPO_NAMES = ['guardian', 'foundry'] as const
export type RelayRepoName = (typeof RELAY_REPO_NAMES)[number]
const RELAY_VERSION = 1

export class RelayRejectError extends Error {}

export interface RelayFile {
  name: string
  /** UTF-8 text of a prompt / DAG file; base64 for an attachment (`isRelayAttachmentName`). */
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
  | 'attachFile'
  | 'token'
  | 'ident'
  | 'outFile'
  | 'repoName'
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
  '--batch': 'dagFile',
  [ATTACH_FLAG]: 'attachFile',
  '--out': 'outFile',
  '--repo': 'repoName',
  '--job-kind': 'ident',
  '--lane': 'ident',
  '--service-tier': 'ident',
  [APPEND_FLAG]: 'runRef',
  '--mode': 'token',
  '--model': 'token',
  '--pool': 'token',
  '--effort': 'token',
  '--title': 'text',
  '--why': 'text',
  '--wave-title': 'text',
  '--emergency': 'ident',
  '--emergency-ref': 'text',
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
  '--auto-merge',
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
  'leaseOrigin',
  'stream',
  'promptFile',
  'attach',
  'model',
  'mode',
  'kernelReview',
  'emergency', // repeat-patch tripwire; systemicRedesign is a host path, never relayed
  'emergencyRef',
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
const IDENT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/
const OUT_NAME_RE = /^out[0-9]$/
const B64_RE = /^[A-Za-z0-9+/]*={0,2}$/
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

/** `--flag=value` -> `--flag value`; a value starting with `--` stays inline, the only form the dispatcher accepts. */
function splitInlineValues(argv: readonly string[]): string[] {
  return argv.flatMap(a => {
    const eq = a.startsWith('--') ? a.indexOf('=') : -1
    return eq > 0 && !a.startsWith('--', eq + 1) ? [a.slice(0, eq), a.slice(eq + 1)] : [a]
  })
}

interface ArgvStep {
  flag: string
  kind: ValueKind | null
  /** The argv token holding the value, after `prefix` (`--flag=` for an inline value, else empty). */
  valueIndex: number
  prefix: string
}

const stepValue = (argv: readonly string[], s: ArgvStep) =>
  argv[s.valueIndex].slice(s.prefix.length)
const setStepValue = (argv: string[], s: ArgvStep, v: string) => {
  argv[s.valueIndex] = s.prefix + v
}

/** Walk argv against the allowlist (value flags follow kovo-dispatch: `--flag value` or `--flag=value`). */
function walkRelayArgv(argv: readonly string[]): ArgvStep[] {
  const steps: ArgvStep[] = []
  for (let i = 0; i < argv.length; i++) {
    const eq = argv[i].startsWith('--') ? argv[i].indexOf('=') : -1
    const flag = eq > 0 ? argv[i].slice(0, eq) : argv[i]
    if (eq <= 0 && BOOL_FLAGS.has(flag)) {
      steps.push({ flag, kind: null, valueIndex: -1, prefix: '' })
      continue
    }
    if (!Object.hasOwn(VALUE_FLAGS, flag)) {
      reject(
        flag.startsWith('-')
          ? `${flag} is not relayable from a node (allowed: ${[...Object.keys(VALUE_FLAGS), ...BOOL_FLAGS].join(' ')})`
          : `unexpected argument ${JSON.stringify(flag)} (subcommands never relay)`,
      )
    }
    if (eq <= 0) separateFlagValue(flag, argv[++i], RelayRejectError)
    steps.push({ flag, kind: VALUE_FLAGS[flag], valueIndex: i, prefix: eq > 0 ? `${flag}=` : '' })
  }
  return steps
}

function checkLease(where: string, glob: string): void {
  if (!LEASE_RE.test(glob) || hasDotDotSegment(glob))
    reject(
      `${where}: lease glob ${JSON.stringify(glob)} must be repo-relative (no .., no leading /)`,
    )
}

/** A prompt / DAG reference must name a carried text file, an attach reference a carried attachment. */
function checkCarried(
  where: string,
  v: unknown,
  files: ReadonlySet<string>,
  attachment: boolean,
): string {
  if (typeof v !== 'string' || !files.has(v) || isRelayAttachmentName(v) !== attachment)
    return reject(
      `${where}: ${JSON.stringify(v)} is not ${attachment ? 'an attachment' : 'a file'} carried in the relay request`,
    )
  return v
}

function checkValue(kind: ValueKind, flag: string, v: string, files: ReadonlySet<string>): void {
  if (COMMAND_META_RE.test(v))
    reject(`${flag}: value contains a shell metacharacter or control character`)
  const ok = (re: RegExp) => re.test(v) || reject(`${flag}: invalid value ${JSON.stringify(v)}`)
  if (kind === 'stream' || kind === 'token') ok(NAME_RE)
  else if (kind === 'ident') ok(IDENT_RE)
  else if (kind === 'repoName') checkRepoName(flag, v)
  else if (kind === 'outFile') {
    if (!OUT_NAME_RE.test(v) || files.has(v))
      reject(`${flag}: ${JSON.stringify(v)} is not a relay out placeholder (out0..out9)`)
  } else if (kind === 'int') ok(INT_RE)
  else if (kind === 'runRef') ok(RUN_REF_RE)
  else if (kind === 'branch') {
    ok(BRANCH_RE)
    if (hasDotDotSegment(v)) reject(`${flag}: path traversal in ${JSON.stringify(v)}`)
  } else if (kind === 'leaseList') v.split(',').forEach(g => checkLease(flag, g.trim()))
  else if (kind === 'idList')
    v.split(',').forEach(
      id => NAME_RE.test(id.trim()) || reject(`${flag}: invalid id ${JSON.stringify(id)}`),
    )
  else if (kind === 'promptFile' || kind === 'dagFile') checkCarried(flag, v, files, false)
  else if (kind === 'attachFile') checkCarried(flag, v, files, true)
}

const isRelayRepoName = (v: string): v is RelayRepoName =>
  (RELAY_REPO_NAMES as readonly string[]).includes(v)

/** `--repo` carries a known host repo name only: never an absolute path, a `..` or any slash. */
function checkRepoName(flag: string, v: string): void {
  if (v.startsWith('/') || v.startsWith('~'))
    reject(
      `${flag}: ${JSON.stringify(v)} is a path; name a host repo (${RELAY_REPO_NAMES.join(' | ')})`,
    )
  if (v.includes('..') || v.includes('/'))
    reject(`${flag}: path traversal in ${JSON.stringify(v)} (name a host repo, never a path)`)
  if (!isRelayRepoName(v))
    reject(
      `${flag}: unknown host repo ${JSON.stringify(v)} (known: ${RELAY_REPO_NAMES.join(' | ')})`,
    )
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

function checkDagFile(
  flag: string,
  file: RelayFile,
  files: ReadonlySet<string>,
  referenced: Set<string>,
): void {
  let parsed: unknown
  try {
    parsed = JSON.parse(file.content)
  } catch (err) {
    reject(`${flag} ${file.name}: invalid JSON (${(err as Error).message})`)
  }
  checkDagStrings(`${flag} ${file.name}`, parsed)
  dagEntries(`${flag} ${file.name}`, parsed).forEach((raw, i) => {
    const where = `${flag} ${file.name}[${i}]`
    if (!isObject(raw)) return reject(`${where} must be an object`)
    for (const key of Object.keys(raw))
      if (!DAG_ENTRY_KEYS.has(key))
        reject(`${where}: key ${JSON.stringify(key)} is not relayable from a node`)
    if (raw.lease !== undefined)
      (Array.isArray(raw.lease) ? raw.lease : [raw.lease]).forEach(g =>
        checkLease(where, String(g)),
      )
    referenced.add(checkCarried(`${where}: promptFile`, raw.promptFile, files, false))
    if (raw.attach === undefined) return
    if (!Array.isArray(raw.attach)) return reject(`${where}: attach must be a list of files`)
    for (const a of raw.attach) referenced.add(checkCarried(`${where}: attach`, a, files, true))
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
    if (isRelayAttachmentName(name)) {
      const fault = relayAttachmentFault(name, String((f as Record<string, unknown>).content))
      if (fault) reject(fault)
    } else if (!FILE_NAME_RE.test(name) || name.includes('..'))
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
  let outs = 0
  for (const step of walkRelayArgv(req.argv)) {
    if (step.kind === null) continue
    const v = stepValue(req.argv, step)
    checkValue(step.kind, step.flag, v, names)
    if (step.kind === 'outFile') outs++
    if (step.kind === 'promptFile' || step.kind === 'attachFile') referenced.add(v)
    if (step.kind === 'dagFile') {
      referenced.add(v)
      checkDagFile(step.flag, req.files.find(f => f.name === v) as RelayFile, names, referenced)
    }
  }
  if (outs > 1) reject('--out given more than once (one result file per dispatch)')
  if (outs && req.argv.includes(APPEND_FLAG))
    reject(
      `--out cannot be relayed with ${APPEND_FLAG} (the appended job finishes after the gateway returns)`,
    )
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
      `relay request is ${bytes} bytes (max RELAY_ENVELOPE_MAX_BYTES=${RELAY_ENVELOPE_MAX_BYTES}); split the DAG or attach less`,
    )
}

interface BuildOptions {
  cwd: string
  env: Env
  readFile?: (path: string) => string
  node?: string
}

/** A node-side request plus the caller's local `--out` path behind each placeholder (never sent on the wire). */
export interface RelayBuild {
  request: RelayRequest
  outPaths: ReadonlyMap<string, string>
}

/** Node side: package argv + every referenced prompt / DAG / attached file into one validated request (no env, no creds). */
export function buildRelayRequest(argv: readonly string[], o: BuildOptions): RelayBuild {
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
  const outPaths = new Map<string, string>()
  const carry = (content: string, ext: string) => {
    const name = `f${files.length}${ext}`
    files.push({ name, content })
    return name
  }
  const carryAttachments = attachmentCarrier(files, RelayRejectError)
  const steps = walkRelayArgv(args)
  const attachSteps = steps.filter(s => s.kind === 'attachFile')
  if (attachSteps.length) {
    // One call for the whole flag list: basenames must be unique per job.
    const paths = attachSteps.map(s => stepValue(args, s))
    const names = carryAttachments(paths, o.cwd, ATTACH_FLAG)
    attachSteps.forEach((s, i) => setStepValue(args, s, names[i]))
  }
  for (const step of steps) {
    if (step.kind === 'outFile') {
      const name = `out${outPaths.size}`
      outPaths.set(name, resolve(o.cwd, stepValue(args, step)))
      setStepValue(args, step, name)
      continue
    }
    const path =
      step.kind === 'promptFile' || step.kind === 'dagFile'
        ? resolve(o.cwd, stepValue(args, step))
        : ''
    if (step.kind === 'promptFile') setStepValue(args, step, carry(read(step.flag, path), '.md'))
    if (step.kind !== 'dagFile') continue
    let parsed: unknown
    try {
      parsed = JSON.parse(read(step.flag, path))
    } catch (err) {
      reject(`${step.flag} ${path}: invalid JSON (${(err as Error).message})`)
    }
    for (const [i, entry] of dagEntries(`${step.flag} ${path}`, parsed).entries()) {
      if (!isObject(entry)) continue
      if (entry.attach !== undefined)
        entry.attach = carryAttachments(entry.attach, dirname(path), `${step.flag} ${path}[${i}]`)
      if (typeof entry.promptFile === 'string')
        entry.promptFile = carry(
          read('promptFile', resolve(dirname(path), entry.promptFile)),
          '.md',
        )
    }
    setStepValue(args, step, carry(`${JSON.stringify(parsed, null, 2)}\n`, '.json'))
  }
  const req: RelayRequest = {
    version: RELAY_VERSION,
    origin: { node: o.node ?? hostname(), room: dagOwnerRoom(o.env) },
    argv: args,
    files,
  }
  assertEnvelopeSize(envelopeBytes(req))
  return { request: validateRelayRequest(req), outPaths }
}

/** Host side of a validated request: the dispatcher argv plus the `--out` placeholders to return. */
export interface RebasedRelay {
  argv: string[]
  outNames: string[]
}

/**
 * Host side: carried-file and `--out` references rebased onto the materialized request dir, and every `--repo`
 * name mapped to its host dir by `repoDir` (the gateway's checkout / layout; never a node-supplied path).
 */
export function rebaseRelayFileArgs(
  req: RelayRequest,
  dir: string,
  repoDir: (name: RelayRepoName) => string,
): RebasedRelay {
  const argv = [...req.argv]
  const outNames: string[] = []
  for (const step of walkRelayArgv(argv)) {
    if (step.kind === null) continue
    const v = stepValue(argv, step)
    if (step.kind === 'outFile') outNames.push(v)
    if (
      step.kind === 'promptFile' ||
      step.kind === 'dagFile' ||
      step.kind === 'attachFile' ||
      step.kind === 'outFile'
    )
      setStepValue(argv, step, join(dir, v))
    if (step.kind === 'repoName') {
      if (!isRelayRepoName(v)) return reject(`--repo: unknown host repo ${JSON.stringify(v)}`)
      setStepValue(argv, step, repoDir(v))
    }
  }
  return { argv, outNames }
}

/** The one producer of a returned `--out` line (gateway); the node's demux parses exactly this shape. */
export function formatGatewayOutLine(name: string, content: Buffer): string {
  if (!OUT_NAME_RE.test(name)) reject(`invalid out placeholder ${JSON.stringify(name)}`)
  if (content.length > RELAY_OUT_MAX_BYTES)
    reject(
      `--out ${name} is ${content.length} bytes (max RELAY_OUT_MAX_BYTES=${RELAY_OUT_MAX_BYTES})`,
    )
  return `${GATEWAY_OUT_PREFIX}${name}${OUT_B64_SEP}${content.toString('base64')}\n`
}

/** Longest well-formed out line: prefix + placeholder + separator + base64 of RELAY_OUT_MAX_BYTES + newline. */
const OUT_LINE_MAX_BYTES =
  GATEWAY_OUT_PREFIX.length + 8 + OUT_B64_SEP.length + Math.ceil(RELAY_OUT_MAX_BYTES / 3) * 4 + 1
const OUT_PREFIX_BUF = Buffer.from(GATEWAY_OUT_PREFIX, 'utf8')

interface OutDemux {
  push(chunk: Buffer): void
  /** Ends the stream: returns the decoded files by placeholder; throws RelayRejectError when malformed. */
  end(): Map<string, Buffer>
}

/**
 * Split relayed stdout: bytes pass through as they arrive, except whole lines starting with GATEWAY_OUT_PREFIX,
 * which are held back and decoded. A line is only buffered while it may still be a marker line.
 */
function createOutDemux(write: (b: Buffer) => void, outNames: ReadonlySet<string>): OutDemux {
  let head = Buffer.alloc(0) // bytes of the current line while it may still be (or is) a marker line
  let passing = false // the current line is known not to be a marker line
  const seen = new Map<string, Buffer | null>() // null = repeated name (fail closed, never written)
  let failure: string | null = null
  const fail = (msg: string) => (failure ??= msg)
  const takeLine = (line: string) => {
    const body = line.slice(GATEWAY_OUT_PREFIX.length)
    const sep = body.indexOf(OUT_B64_SEP)
    const name = sep < 0 ? '' : body.slice(0, sep)
    const b64 = body.slice(sep + OUT_B64_SEP.length)
    if (!outNames.has(name))
      return fail(`gateway returned unexpected out line ${JSON.stringify(name)}`)
    if (!B64_RE.test(b64)) return fail(`gateway out ${name}: malformed base64`)
    if (seen.has(name)) {
      seen.set(name, null)
      return fail(`gateway out ${name} returned more than once (refusing to write it)`)
    }
    seen.set(name, Buffer.from(b64, 'base64'))
  }
  const push = (chunk: Buffer) => {
    let rest = chunk
    while (rest.length) {
      const nl = rest.indexOf(0x0a)
      const piece = nl < 0 ? rest : rest.subarray(0, nl + 1)
      rest = nl < 0 ? Buffer.alloc(0) : rest.subarray(nl + 1)
      if (passing) {
        write(piece)
        passing = nl < 0
        continue
      }
      head = Buffer.concat([head, piece])
      const n = Math.min(head.length, OUT_PREFIX_BUF.length)
      if (!head.subarray(0, n).equals(OUT_PREFIX_BUF.subarray(0, n))) {
        write(head)
        head = Buffer.alloc(0)
        passing = nl < 0
        continue
      }
      if (head.length > OUT_LINE_MAX_BYTES) {
        fail(
          `gateway out line exceeds ${OUT_LINE_MAX_BYTES} bytes (RELAY_OUT_MAX_BYTES=${RELAY_OUT_MAX_BYTES})`,
        )
        head = Buffer.alloc(0)
        passing = nl < 0
        continue
      }
      if (nl < 0) continue
      const line = head.subarray(0, head.length - 1)
      head = Buffer.alloc(0)
      if (line.length < OUT_PREFIX_BUF.length) write(Buffer.concat([line, Buffer.from('\n')]))
      else takeLine(line.toString('utf8'))
    }
  }
  const end = () => {
    if (head.length >= OUT_PREFIX_BUF.length)
      fail('gateway out line truncated (no trailing newline)')
    else if (head.length) write(head)
    head = Buffer.alloc(0)
    if (failure) reject(failure)
    const files = new Map<string, Buffer>()
    for (const [name, buf] of seen) if (buf) files.set(name, buf)
    return files
  }
  return { push, end }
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

/** Write each returned `--out` file to the caller's original local path; false when any write failed. */
function writeOutFiles(
  files: ReadonlyMap<string, Buffer>,
  outPaths: ReadonlyMap<string, string>,
  stderr: NodeJS.WritableStream,
): boolean {
  let ok = true
  for (const [name, buf] of files) {
    const path = outPaths.get(name) as string // the demux only accepts names in outPaths
    try {
      writeFileSync(path, buf)
    } catch (err) {
      stderr.write(
        `[kovo-dispatch] relay error: cannot write --out ${path}: ${(err as Error).message}\n`,
      )
      ok = false
    }
  }
  return ok
}

/** Node-side CLI path: relay this dispatch to the coordinator gateway and return its exact exit code. */
export async function relayDispatchToHost(
  argv: readonly string[],
  o: RelayOptions,
): Promise<number> {
  let build: RelayBuild
  let sshArgs: string[]
  try {
    build = buildRelayRequest(argv, { cwd: o.cwd, env: o.env })
    sshArgs = relaySshArgs(String(o.env[DISPATCH_HOST_ENV]))
  } catch (err) {
    if (!(err instanceof RelayRejectError)) throw err
    o.stderr.write(`[kovo-dispatch] relay error: ${err.message}\n`)
    return RELAY_REJECT_EXIT_CODE
  }
  const demux = createOutDemux(b => process.stdout.write(b), new Set(build.outPaths.keys()))
  const exit = await new Promise<number>(settle => {
    const child = spawn('ssh', sshArgs, {
      stdio: ['pipe', 'pipe', 'inherit'],
      env: { ...o.env },
    })
    child.stdout.on('data', (b: Buffer) => demux.push(b))
    child.on('error', err => {
      o.stderr.write(`[kovo-dispatch] relay error: cannot run ssh: ${err.message}\n`)
      settle(1)
    })
    // EPIPE here means the gateway closed early; its exit status (or ssh's 255) is the surfaced failure.
    child.stdin.on('error', err =>
      o.stderr.write(`[kovo-dispatch] relay: request write failed: ${err.message}\n`),
    )
    child.on('close', (code, signal) => settle(childExitCode(code, signal)))
    child.stdin.end(JSON.stringify(build.request))
  })
  let files: Map<string, Buffer>
  try {
    files = demux.end()
  } catch (err) {
    if (!(err instanceof RelayRejectError)) throw err
    o.stderr.write(`[kovo-dispatch] relay error: ${err.message}\n`)
    return exit === 0 ? 1 : exit
  }
  const written = writeOutFiles(files, build.outPaths, o.stderr)
  return exit === 0 && !written ? 1 : exit
}

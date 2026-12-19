#!/usr/bin/env node
/**
 * Resident per-node `kovo-gate-daemon` server (c89 W0-S5, Move M2 / Edge E6).
 *
 * Parser-only gate checks (`ts.createSourceFile`, no typechecker) re-parse the same blobs on every gate run. This
 * daemon keeps parsed ASTs resident and serves `check` requests over a node-local Unix-domain socket (mode 0600 in a
 * 0700 per-user dir) speaking newline-delimited JSON. Soundness invariants:
 *
 *   - Content-addressed AST cache: every entry is keyed by the full tuple
 *     `(gitBlobOid, relPath, scriptKind, checkerTreeOid, lockfileSha, compilerVersion)`, so a hit can only ever serve
 *     the AST of the exact bytes, path and script kind requested, parsed by the exact checker build.
 *   - Fail-closed checker skew: the daemon fingerprints its own checker files, lockfile and compiler at boot. A request
 *     carrying any other identity is rejected (`checker_skew`); the daemon unlinks its socket and exits so the client
 *     re-forks a fresh daemon — stale checker logic is never served.
 *   - Per-tree isolation: one context per `treeSha` (its full `git ls-tree` listing, single-flight). Every response
 *     row is re-verified against its own tree's listing before it leaves the daemon; a mismatch counts
 *     `gate_daemon.cross_tree_bleed` and fails the request closed.
 *   - Bounded memory: AST entries and tree contexts share one byte-accounted LRU under `GATE_DAEMON_CACHE_BYTES`;
 *     evictions emit `gate_daemon.lru_evictions` / `gate_daemon.lru_evicted_bytes` truncation telemetry.
 *
 * The cold path (`scripts/lib/gate-daemon-client.mts`) runs the very same `handleGateRequest` on a fresh context, so
 * warm and cold outputs come from one implementation.
 *
 * Usage (normally auto-spawned by the client):
 *   node scripts/lib/gate-daemon-server.mts --socket <path> [--checker-file <abs>]... [--cache-bytes <n>]
 */
import { execFile, spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type Socket } from 'node:net'
import { dirname, extname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { GATE_GIT_MAX_BUFFER_BYTES } from './gate-git.mts'
import {
  bindSocket,
  observeSocket,
  releaseObservedSocket,
  sameSocket,
  type SocketIdentity,
} from './gate-daemon-socket.mts'
import { childVerdict, closeExit, type ChildExit } from './merge-infra-verdict.mts'

export const GATE_DAEMON_PROTOCOL_VERSION = 1
/** Resident cache ceiling (AST entries + tree contexts); the LRU evicts past it and emits eviction telemetry. */
export const GATE_DAEMON_CACHE_BYTES = 512 * 1024 * 1024
/** One wire line (request or response) past this is a protocol error, never buffered unbounded. */
export const GATE_DAEMON_WIRE_LINE_BYTES = 64 * 1024 * 1024
/** How often a running daemon re-checks that its socket path still names its own socket (else it retires). */
const SOCKET_WATCH_INTERVAL_MS = 2_000
/** Conservative heap estimate of a parsed SourceFile relative to its UTF-8 source size (accounting only). */
const AST_HEAP_BYTES_PER_SOURCE_BYTE = 12
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const SERVER_ENTRY = fileURLToPath(import.meta.url)
const HEX_OID_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/

/** The checker build a cached AST / check result was produced by; any field differing is a skew. */
export interface GateCheckerIdentity {
  protocolVersion: number
  checkerTreeOid: string
  lockfileSha: string
  compilerVersion: string
}

export type GateScriptKind = 'ts' | 'tsx' | 'mts' | 'cts' | 'js' | 'jsx' | 'mjs' | 'cjs'

export interface GateCheckRequest {
  /** Any checkout whose object store holds `treeSha` (read-only: `git ls-tree` / `git cat-file`). */
  repoRoot: string
  /** A git TREE oid (not a commit); every path is resolved inside it. */
  treeSha: string
  /** Repo-relative script paths to check; each must be a blob in the tree with a script extension. */
  paths: readonly string[]
}

export interface GateDiagnostic {
  code: number
  line: number
  column: number
  message: string
}

export interface GateFileResult {
  relPath: string
  blobOid: string
  scriptKind: GateScriptKind
  diagnostics: GateDiagnostic[]
  importSpecifiers: string[]
}

export interface GateCheckOutput {
  treeSha: string
  files: GateFileResult[]
}

export const GATE_DAEMON_COUNTER_NAMES = [
  'gate_daemon.blob_ast_hits',
  'gate_daemon.blob_ast_misses',
  'gate_daemon.tree_context_hits',
  'gate_daemon.tree_context_misses',
  'gate_daemon.daemon_staleness_reforks',
  'gate_daemon.cross_tree_bleed',
  'gate_daemon.lru_evictions',
  'gate_daemon.lru_evicted_bytes',
  'gate_daemon.uncacheable_entries',
] as const
export type GateDaemonCounterName = (typeof GATE_DAEMON_COUNTER_NAMES)[number]
export type GateDaemonCounters = Record<GateDaemonCounterName, number>

export type GateWireRequest =
  | { op: 'ping' }
  | { op: 'stats' }
  | { op: 'shutdown' }
  | { op: 'check'; identity: GateCheckerIdentity; heartbeatMs: number; request: GateCheckRequest }

export type GateRejectReason = 'checker_skew'
export type GateErrorCode =
  | 'bad_request'
  | 'git_read_failed'
  | 'path_not_in_tree'
  | 'unsupported_script_kind'
  | 'cross_tree_bleed'
  | 'internal'

export type GateWireResponse =
  | { kind: 'pong'; pid: number; identity: GateCheckerIdentity }
  | { kind: 'stats'; pid: number; counters: GateDaemonCounters; cachedBytes: number }
  | { kind: 'bye'; pid: number }
  | { kind: 'heartbeat' }
  | { kind: 'ok'; pid: number; output: GateCheckOutput; counters: GateDaemonCounters }
  | { kind: 'reject'; pid: number; reason: GateRejectReason; daemonIdentity: GateCheckerIdentity }
  | { kind: 'error'; pid: number; code: GateErrorCode; message: string }

/** A request-scoped failure surfaced verbatim to the client as `{ kind: 'error' }`. */
export class GateRequestError extends Error {
  readonly code: GateErrorCode
  constructor(code: GateErrorCode, message: string) {
    super(message)
    this.code = code
  }
}

type CacheValue =
  | { kind: 'ast'; sourceFile: ts.SourceFile }
  | { kind: 'tree'; treeSha: string; blobs: ReadonlyMap<string, string> }

interface CacheEntry {
  value: CacheValue
  bytes: number
}

/** Byte-accounted LRU (Map insertion order = recency). Entries larger than the whole budget are never cached. */
class ByteLru {
  readonly budgetBytes: number
  readonly counters: GateDaemonCounters
  readonly #entries = new Map<string, CacheEntry>()
  #bytes = 0
  constructor(budgetBytes: number, counters: GateDaemonCounters) {
    this.budgetBytes = budgetBytes
    this.counters = counters
  }
  get bytes(): number {
    return this.#bytes
  }
  get(key: string): CacheValue | undefined {
    const entry = this.#entries.get(key)
    if (entry === undefined) return undefined
    this.#entries.delete(key)
    this.#entries.set(key, entry)
    return entry.value
  }
  set(key: string, value: CacheValue, bytes: number): void {
    const prior = this.#entries.get(key)
    if (prior !== undefined) {
      this.#entries.delete(key)
      this.#bytes -= prior.bytes
    }
    if (bytes > this.budgetBytes) {
      this.counters['gate_daemon.uncacheable_entries'] += 1
      return
    }
    this.#entries.set(key, { value, bytes })
    this.#bytes += bytes
    for (const [oldKey, old] of this.#entries) {
      if (this.#bytes <= this.budgetBytes) break
      this.#entries.delete(oldKey)
      this.#bytes -= old.bytes
      this.counters['gate_daemon.lru_evictions'] += 1
      this.counters['gate_daemon.lru_evicted_bytes'] += old.bytes
    }
  }
}

/** Daemon (or cold one-shot) state: the boot identity, counters, the shared LRU and in-flight tree loads. */
export interface GateDaemonContext {
  readonly identity: GateCheckerIdentity
  readonly counters: GateDaemonCounters
  readonly cache: ByteLru
  readonly inflightTrees: Map<string, Promise<ReadonlyMap<string, string>>>
}

export function zeroGateDaemonCounters(): GateDaemonCounters {
  const counters = {} as GateDaemonCounters
  for (const name of GATE_DAEMON_COUNTER_NAMES) counters[name] = 0
  return counters
}

export function createGateDaemonContext(
  identity: GateCheckerIdentity,
  cacheBytes: number,
): GateDaemonContext {
  const counters = zeroGateDaemonCounters()
  return { identity, counters, cache: new ByteLru(cacheBytes, counters), inflightTrees: new Map() }
}

/** Default checker files: the daemon modules themselves (a client may add the gate scripts it drives). */
export function defaultGateCheckerFiles(): string[] {
  return [
    SERVER_ENTRY,
    join(dirname(SERVER_ENTRY), 'gate-daemon-client.mts'),
    join(dirname(SERVER_ENTRY), 'gate-git.mts'),
    join(dirname(SERVER_ENTRY), 'merge-infra-verdict.mts'),
  ]
}

const gitBlobOid = (bytes: Buffer): string =>
  createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex')

/**
 * Fingerprint the checker build from disk: a git-style digest over the blob oids of `checkerFiles` (sorted by path),
 * the repo lockfile sha256 and the loaded compiler version. A missing checker file throws (never a partial identity).
 */
export function computeGateCheckerIdentity(
  checkerFiles: readonly string[],
  repoRoot: string = REPO_ROOT,
): GateCheckerIdentity {
  const listing = [...new Set(checkerFiles.map(f => resolve(f)))]
    .sort()
    .map(file => `${gitBlobOid(readFileSync(file))} ${file}`)
    .join('\n')
  const lockfile = join(repoRoot, 'package-lock.json')
  return {
    protocolVersion: GATE_DAEMON_PROTOCOL_VERSION,
    checkerTreeOid: createHash('sha1').update(`checker-tree\0${listing}`).digest('hex'),
    lockfileSha: createHash('sha256').update(readFileSync(lockfile)).digest('hex'),
    compilerVersion: ts.version,
  }
}

export function sameGateCheckerIdentity(a: GateCheckerIdentity, b: GateCheckerIdentity): boolean {
  return (
    a.protocolVersion === b.protocolVersion &&
    a.checkerTreeOid === b.checkerTreeOid &&
    a.lockfileSha === b.lockfileSha &&
    a.compilerVersion === b.compilerVersion
  )
}

function scriptKindOf(relPath: string): GateScriptKind | null {
  const ext = extname(relPath)
  switch (ext) {
    case '.ts':
    case '.tsx':
    case '.mts':
    case '.cts':
    case '.js':
    case '.jsx':
    case '.mjs':
    case '.cjs':
      return ext.slice(1) as GateScriptKind
    default:
      return null
  }
}

function tsScriptKind(kind: GateScriptKind): ts.ScriptKind {
  switch (kind) {
    case 'ts':
    case 'mts':
    case 'cts':
      return ts.ScriptKind.TS
    case 'tsx':
      return ts.ScriptKind.TSX
    case 'js':
    case 'mjs':
    case 'cjs':
      return ts.ScriptKind.JS
    case 'jsx':
      return ts.ScriptKind.JSX
  }
}

function gitText(repoRoot: string, args: readonly string[]): Promise<string> {
  return new Promise((done, fail) => {
    execFile(
      'git',
      ['-C', repoRoot, ...args],
      { maxBuffer: GATE_GIT_MAX_BUFFER_BYTES, encoding: 'utf8' },
      (err, out, errOut) => {
        if (err)
          fail(
            new GateRequestError(
              'git_read_failed',
              `git ${args[0]} failed: ${err.message} ${String(errOut).trim()}`,
            ),
          )
        else done(out)
      },
    )
  })
}

/** Read blobs by oid through one `git cat-file --batch`; any missing/non-blob/truncated record fails closed. */
function gitReadBlobs(repoRoot: string, oids: readonly string[]): Promise<Map<string, Buffer>> {
  return new Promise((done, fail) => {
    const child = spawn('git', ['-C', repoRoot, 'cat-file', '--batch'], {
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    const chunks: Buffer[] = []
    let total = 0
    let stderr = ''
    let spawnError: Error | undefined
    let stdinError: Error | undefined
    child.stdout.on('data', (chunk: Buffer) => {
      total += chunk.length
      if (total > GATE_GIT_MAX_BUFFER_BYTES) child.kill('SIGKILL')
      else chunks.push(chunk)
    })
    child.stderr.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
    child.once('error', err => (spawnError = err))
    child.stdin.once('error', err => (stdinError = err))
    child.once('close', (code, signal) => {
      if (total > GATE_GIT_MAX_BUFFER_BYTES) {
        return fail(
          new GateRequestError(
            'git_read_failed',
            `git cat-file output exceeded ${GATE_GIT_MAX_BUFFER_BYTES} bytes`,
          ),
        )
      }
      const exit: ChildExit = spawnError
        ? { kind: 'spawn_error', message: spawnError.message }
        : closeExit(code, signal, '')
      try {
        const verdict = childVerdict(exit, 'git cat-file', exitCode => {
          if (exitCode !== 0) return null
          if (stdinError)
            throw new GateRequestError(
              'git_read_failed',
              `git cat-file stdin: ${stdinError.message}`,
            )
          return parseCatFileBatch(Buffer.concat(chunks), oids)
        })
        if (verdict.kind === 'inconclusive') {
          const diagnostic = stderr.trim()
          throw new GateRequestError(
            'git_read_failed',
            diagnostic ? `${verdict.detail}: ${diagnostic}` : verdict.detail,
          )
        }
        done(verdict.value)
      } catch (error) {
        fail(error)
      }
    })
    child.stdin.end(oids.map(oid => `${oid}\n`).join(''))
  })
}

function parseCatFileBatch(buf: Buffer, oids: readonly string[]): Map<string, Buffer> {
  const out = new Map<string, Buffer>()
  let at = 0
  for (const oid of oids) {
    const nl = buf.indexOf(0x0a, at)
    if (nl < 0)
      throw new GateRequestError('git_read_failed', `git cat-file truncated before ${oid}`)
    const [gotOid, type, sizeText] = buf.subarray(at, nl).toString('utf8').split(' ')
    const size = Number(sizeText)
    if (
      gotOid !== oid ||
      type !== 'blob' ||
      !Number.isInteger(size) ||
      nl + 1 + size + 1 > buf.length
    ) {
      throw new GateRequestError(
        'git_read_failed',
        `git cat-file record for ${oid} is not a complete blob`,
      )
    }
    out.set(oid, buf.subarray(nl + 1, nl + 1 + size))
    at = nl + 1 + size + 1
  }
  return out
}

async function loadTreeListing(
  repoRoot: string,
  treeSha: string,
): Promise<ReadonlyMap<string, string>> {
  const type = (await gitText(repoRoot, ['cat-file', '-t', treeSha])).trim()
  if (type !== 'tree')
    throw new GateRequestError('bad_request', `treeSha ${treeSha} names a ${type}, not a tree`)
  const blobs = new Map<string, string>()
  for (const record of (
    await gitText(repoRoot, ['ls-tree', '-r', '-z', '--full-tree', treeSha])
  ).split('\0')) {
    if (record === '') continue
    const tab = record.indexOf('\t')
    const [, objType, oid] = record.slice(0, tab).split(' ')
    if (objType === 'blob' && oid !== undefined) blobs.set(record.slice(tab + 1), oid)
  }
  return blobs
}

/** One context per tree: cached listing, else a single-flight `git ls-tree` shared by concurrent requests. */
async function treeContext(
  ctx: GateDaemonContext,
  req: GateCheckRequest,
): Promise<ReadonlyMap<string, string>> {
  const key = `tree\0${req.treeSha}`
  const cached = ctx.cache.get(key)
  if (cached?.kind === 'tree' && cached.treeSha === req.treeSha) {
    ctx.counters['gate_daemon.tree_context_hits'] += 1
    return cached.blobs
  }
  ctx.counters['gate_daemon.tree_context_misses'] += 1
  const inflight = ctx.inflightTrees.get(req.treeSha)
  if (inflight !== undefined) return inflight
  const load = loadTreeListing(req.repoRoot, req.treeSha).then(blobs => {
    let bytes = 0
    for (const [path, oid] of blobs) bytes += path.length + oid.length
    ctx.cache.set(key, { kind: 'tree', treeSha: req.treeSha, blobs }, bytes)
    return blobs
  })
  ctx.inflightTrees.set(req.treeSha, load)
  try {
    return await load
  } finally {
    ctx.inflightTrees.delete(req.treeSha)
  }
}

const astKey = (
  id: GateCheckerIdentity,
  blobOid: string,
  relPath: string,
  kind: GateScriptKind,
): string =>
  ['ast', blobOid, relPath, kind, id.checkerTreeOid, id.lockfileSha, id.compilerVersion].join('\0')

function parseDiagnosticsOf(sf: ts.SourceFile): readonly ts.Diagnostic[] {
  return (
    (sf as ts.SourceFile & { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics ?? []
  )
}

function fileResult(
  sf: ts.SourceFile,
  relPath: string,
  blobOid: string,
  scriptKind: GateScriptKind,
): GateFileResult {
  const diagnostics = parseDiagnosticsOf(sf).map(d => {
    const pos = sf.getLineAndCharacterOfPosition(d.start ?? 0)
    return {
      code: d.code,
      line: pos.line + 1,
      column: pos.character + 1,
      message: ts.flattenDiagnosticMessageText(d.messageText, '\n'),
    }
  })
  const importSpecifiers: string[] = []
  const visit = (node: ts.Node): void => {
    if (
      (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
      node.moduleSpecifier &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      importSpecifiers.push(node.moduleSpecifier.text)
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const [arg] = node.arguments
      if (arg !== undefined && ts.isStringLiteralLike(arg)) importSpecifiers.push(arg.text)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { relPath, blobOid, scriptKind, diagnostics, importSpecifiers }
}

function validateCheckRequest(req: GateCheckRequest): void {
  if (typeof req.repoRoot !== 'string' || req.repoRoot === '')
    throw new GateRequestError('bad_request', 'repoRoot is required')
  if (typeof req.treeSha !== 'string' || !HEX_OID_RE.test(req.treeSha)) {
    throw new GateRequestError(
      'bad_request',
      `treeSha must be a full hex oid, got ${JSON.stringify(req.treeSha)}`,
    )
  }
  if (
    !Array.isArray(req.paths) ||
    req.paths.length === 0 ||
    req.paths.some(p => typeof p !== 'string' || p === '')
  ) {
    throw new GateRequestError(
      'bad_request',
      'paths must be a non-empty array of repo-relative paths',
    )
  }
}

/** Run one parser-only check over `req.paths` in `req.treeSha`, reusing cached ASTs keyed by the full identity tuple. */
async function runCheck(ctx: GateDaemonContext, req: GateCheckRequest): Promise<GateCheckOutput> {
  validateCheckRequest(req)
  const blobs = await treeContext(ctx, req)
  const wanted = [...new Set(req.paths)].sort().map(relPath => {
    const blobOid = blobs.get(relPath)
    if (blobOid === undefined)
      throw new GateRequestError(
        'path_not_in_tree',
        `${relPath} is not a blob in tree ${req.treeSha}`,
      )
    const scriptKind = scriptKindOf(relPath)
    if (scriptKind === null)
      throw new GateRequestError('unsupported_script_kind', `${relPath} has no script extension`)
    return { relPath, blobOid, scriptKind, key: astKey(ctx.identity, blobOid, relPath, scriptKind) }
  })
  const parsed = new Map<string, ts.SourceFile>()
  for (const w of wanted) {
    const hit = ctx.cache.get(w.key)
    if (hit?.kind === 'ast') {
      ctx.counters['gate_daemon.blob_ast_hits'] += 1
      parsed.set(w.key, hit.sourceFile)
    }
  }
  const misses = wanted.filter(w => !parsed.has(w.key))
  if (misses.length > 0) {
    const bytes = await gitReadBlobs(req.repoRoot, [...new Set(misses.map(m => m.blobOid))])
    for (const m of misses) {
      ctx.counters['gate_daemon.blob_ast_misses'] += 1
      const raw = bytes.get(m.blobOid)
      if (raw === undefined)
        throw new GateRequestError(
          'git_read_failed',
          `blob ${m.blobOid} missing from cat-file batch`,
        )
      const sf = ts.createSourceFile(
        m.relPath,
        raw.toString('utf8'),
        ts.ScriptTarget.Latest,
        false,
        tsScriptKind(m.scriptKind),
      )
      parsed.set(m.key, sf)
      ctx.cache.set(
        m.key,
        { kind: 'ast', sourceFile: sf },
        raw.length * AST_HEAP_BYTES_PER_SOURCE_BYTE,
      )
    }
  }
  const files = wanted.map(w =>
    fileResult(parsed.get(w.key) as ts.SourceFile, w.relPath, w.blobOid, w.scriptKind),
  )
  // Isolation re-verification: every row must name the blob its own tree lists for that path.
  for (const row of files) {
    if (
      blobs.get(row.relPath) !== row.blobOid ||
      parsed.get(astKey(ctx.identity, row.blobOid, row.relPath, row.scriptKind))?.fileName !==
        row.relPath
    ) {
      ctx.counters['gate_daemon.cross_tree_bleed'] += 1
      throw new GateRequestError(
        'cross_tree_bleed',
        `${row.relPath} result does not match tree ${req.treeSha}`,
      )
    }
  }
  return { treeSha: req.treeSha, files }
}

/**
 * Handle one wire request against a context. `check` rejects (`checker_skew`) unless the request identity equals the
 * context's boot identity exactly; request failures surface as `{ kind: 'error' }` with the root cause.
 */
export async function handleGateRequest(
  ctx: GateDaemonContext,
  msg: GateWireRequest,
): Promise<GateWireResponse> {
  const pid = process.pid
  switch (msg.op) {
    case 'ping':
      return { kind: 'pong', pid, identity: ctx.identity }
    case 'stats':
      return { kind: 'stats', pid, counters: { ...ctx.counters }, cachedBytes: ctx.cache.bytes }
    case 'shutdown':
      return { kind: 'bye', pid }
    case 'check': {
      if (!sameGateCheckerIdentity(msg.identity, ctx.identity)) {
        ctx.counters['gate_daemon.daemon_staleness_reforks'] += 1
        return { kind: 'reject', pid, reason: 'checker_skew', daemonIdentity: ctx.identity }
      }
      try {
        return {
          kind: 'ok',
          pid,
          output: await runCheck(ctx, msg.request),
          counters: { ...ctx.counters },
        }
      } catch (error) {
        if (error instanceof GateRequestError)
          return { kind: 'error', pid, code: error.code, message: error.message }
        return {
          kind: 'error',
          pid,
          code: 'internal',
          message: error instanceof Error ? (error.stack ?? error.message) : String(error),
        }
      }
    }
    default:
      return {
        kind: 'error',
        pid,
        code: 'bad_request',
        message: `unknown op ${JSON.stringify((msg as { op: unknown }).op)}`,
      }
  }
}

/** Split a socket stream into JSON lines, bounded by `GATE_DAEMON_WIRE_LINE_BYTES` (overflow => `onOverflow`). */
export function onWireLines(
  socket: Socket,
  onLine: (line: string) => void,
  onOverflow: () => void,
): void {
  let pending = ''
  socket.setEncoding('utf8')
  socket.on('data', (chunk: string) => {
    pending += chunk
    let nl = pending.indexOf('\n')
    while (nl >= 0) {
      const line = pending.slice(0, nl)
      pending = pending.slice(nl + 1)
      if (line !== '') onLine(line)
      nl = pending.indexOf('\n')
    }
    if (pending.length > GATE_DAEMON_WIRE_LINE_BYTES) {
      pending = ''
      onOverflow()
    }
  })
}

interface DaemonArgs {
  socketPath: string
  checkerFiles: string[]
  cacheBytes: number
}

function parseDaemonArgs(argv: readonly string[]): DaemonArgs {
  let socketPath = ''
  const checkerFiles: string[] = []
  let cacheBytes = GATE_DAEMON_CACHE_BYTES
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]
    const value = argv[i + 1]
    if (value === undefined) throw new Error(`gate-daemon: ${flag} needs a value`)
    if (flag === '--socket') socketPath = resolve(value)
    else if (flag === '--checker-file') checkerFiles.push(resolve(value))
    else if (flag === '--cache-bytes') cacheBytes = Number(value)
    else throw new Error(`gate-daemon: unknown flag ${flag}`)
    i++
  }
  if (socketPath === '') throw new Error('gate-daemon: --socket <path> is required')
  if (!Number.isSafeInteger(cacheBytes) || cacheBytes <= 0)
    throw new Error('gate-daemon: --cache-bytes must be a positive integer')
  return {
    socketPath,
    checkerFiles: checkerFiles.length > 0 ? checkerFiles : defaultGateCheckerFiles(),
    cacheBytes,
  }
}

async function runDaemon(args: DaemonArgs): Promise<void> {
  const ctx = createGateDaemonContext(
    computeGateCheckerIdentity(args.checkerFiles),
    args.cacheBytes,
  )
  const sockets = new Set<Socket>()
  let watch: NodeJS.Timeout | undefined
  let ownSocket: SocketIdentity | null = null
  let retired = false
  const retire = (why: string, answering: Socket | null): void => {
    if (retired) return
    retired = true
    if (watch !== undefined) clearInterval(watch)
    server.close()
    // CAS on our own socket file (QA 36471066e): a re-forked successor that rebound the path keeps its socket.
    releaseObservedSocket(args.socketPath, ownSocket)
    for (const s of sockets) if (s !== answering) s.end()
    process.stderr.write(
      `${JSON.stringify({ event: 'gate_daemon.retire', pid: process.pid, why, counters: ctx.counters })}\n`,
    )
  }
  const server = createServer(socket => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
    socket.on('error', err =>
      process.stderr.write(`gate-daemon: client socket error: ${err.message}\n`),
    )
    const send = (res: GateWireResponse): void => {
      if (!socket.writableEnded) socket.write(`${JSON.stringify(res)}\n`)
    }
    onWireLines(
      socket,
      line => void serveLine(line),
      () => {
        send({
          kind: 'error',
          pid: process.pid,
          code: 'bad_request',
          message: `wire line exceeded ${GATE_DAEMON_WIRE_LINE_BYTES} bytes`,
        })
        socket.end()
      },
    )
    async function serveLine(line: string): Promise<void> {
      let msg: GateWireRequest
      try {
        msg = JSON.parse(line) as GateWireRequest
      } catch (error) {
        return send({
          kind: 'error',
          pid: process.pid,
          code: 'bad_request',
          message: `malformed JSON line: ${String(error)}`,
        })
      }
      const heartbeat =
        msg.op === 'check' && Number.isSafeInteger(msg.heartbeatMs) && msg.heartbeatMs > 0
          ? setInterval(() => send({ kind: 'heartbeat' }), msg.heartbeatMs)
          : undefined
      const res = await handleGateRequest(ctx, msg)
      if (heartbeat !== undefined) clearInterval(heartbeat)
      // Skew / shutdown: release the path BEFORE answering so the client's re-fork binds a fresh socket.
      if (res.kind === 'reject' || res.kind === 'bye') {
        retire(res.kind === 'reject' ? 'checker_skew' : 'shutdown', socket)
        send(res)
        socket.end()
        return
      }
      send(res)
    }
  })
  ownSocket = await bindSocket(server, args.socketPath)
  if (ownSocket === null) {
    process.stderr.write(`gate-daemon: a live daemon already owns ${args.socketPath}; exiting\n`)
    server.close()
    return
  }
  watch = setInterval(() => {
    if (!sameSocket(observeSocket(args.socketPath), ownSocket))
      retire('socket_path_reclaimed', null)
  }, SOCKET_WATCH_INTERVAL_MS)
  process.on('SIGTERM', () => retire('sigterm', null))
  process.stderr.write(
    `${JSON.stringify({ event: 'gate_daemon.ready', pid: process.pid, socket: args.socketPath, identity: ctx.identity })}\n`,
  )
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === SERVER_ENTRY) {
  runDaemon(parseDaemonArgs(process.argv.slice(2))).catch((error: unknown) => {
    process.stderr.write(
      `gate-daemon: fatal: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}\n`,
    )
    process.exit(1)
  })
}

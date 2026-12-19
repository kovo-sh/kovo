/**
 * Gate unit cache, Slice 1 (`GATE-CACHE-REDESIGN: a`, `GATE-CACHE-S1: a`): measure-only shadow of a traced-input
 * PASS cache for gate units (one fast-test file, one static lane, the gate typecheck).
 *
 * `KOVO_GATE_UNIT_CACHE=off|shadow|enforce` (default `off`). `shadow` runs EVERY unit exactly as before and, around
 * it: (1) looks the unit up in the local store (`$KOVO_CACHE_DIR/gate-unit-cache/`), (2) traces every input the
 * unit's processes read (`scripts/lib/test-import-trace.mts` unit tracer), (3) logs what an enforcing cache would
 * have done (`GATE_UNIT_SHADOW unit=… would=hit|miss|fresh|uncacheable reason=… cpu_ms=…`), and (4) records a PASS
 * whose trace is clean. A would-hit unit that then fails logs `GATE_UNIT_SHADOW_UNSOUND`. `enforce` (skipping
 * would-hit units) is Slice 2: selecting it fails closed here.
 *
 * Bedrock (never a hit): a read of a kernel-manifest member / `src/server/kernel/**` / `src/server/proof-kernel/**` /
 * `scripts/kernel-manifest.json` (`fresh bedrock:kernel_read:<path>`), a commit-range flag or env
 * (`fresh bedrock:commit_range:<flag|env>`), a declared always-fresh check (`fresh bedrock:declared_always_fresh:…`).
 * Fail closed: every taint the tracer raises, a missing / torn / unknown trace record, or an unanswered child
 * handshake makes the unit `uncacheable` and no entry is written.
 */
import { spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import fs, {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { constants, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { GATE_UNIT_SHADOW_HISTORY_TAIL_BYTES } from '../../src/server/core/budgets/run-safety-budgets-merge-gate.ts'
import { gateToolchain, type GateToolchain } from './gate-tree-cache.mts'
import {
  ENTRY_VERSION,
  gateUnitStoreRoot,
  lookupReplica,
  producerOf,
  shadowFaultLine,
  unitIndexDigest,
  type Producer,
} from './gate-unit-cache-store.mts'
import {
  envSetDigest,
  envValueDigest,
  pathState,
  UNIT_RECORD_PREFIX,
  UNIT_ENV_KEYS_ENV,
  UNIT_ROOT_ENV,
  UNIT_TEMP_ROOTS_ENV,
  UNIT_TOKEN_ENV,
  UNIT_TRACE_DIR_ENV,
  UNIT_TRACE_VERSION,
  UNIT_TRACER_HREF,
  type TracedRead,
  type UnitTraceRecord,
} from './test-import-trace.mts'

export const GATE_UNIT_CACHE_ENV = 'KOVO_GATE_UNIT_CACHE'

declare const unitIdBrand: unique symbol
/** `<lane>:<name>`, e.g. `test:tests/foo.test.ts`, `static:--shard 1/4`, `tsc:--gate`. */
export type UnitId = string & { readonly [unitIdBrand]: true }

/** One recorded input of a PASS, re-derived on lookup. */
export type Read =
  | { readonly kind: 'blob'; readonly path: string; readonly digest: string }
  | { readonly kind: 'untracked'; readonly path: string; readonly digest: string }
  | { readonly kind: 'absent'; readonly path: string }
  | { readonly kind: 'dir'; readonly path: string; readonly deep: boolean; readonly digest: string }
  | { readonly kind: 'env'; readonly name: string; readonly digest: string | null }
  | { readonly kind: 'spawn'; readonly bin: string; readonly version: string }

/** Why a unit's trace cannot key a cache entry (fail closed). */
export type Taint =
  | { readonly kind: 'worker_or_child_no_handshake' }
  | { readonly kind: 'untraced_child'; readonly bin: string }
  | { readonly kind: 'native_addon'; readonly name: string }
  | { readonly kind: 'network'; readonly addr: string }
  | { readonly kind: 'outside_tree'; readonly path: string }
  | { readonly kind: 'untraced_read'; readonly api: string }
  | { readonly kind: 'trace_write_failed'; readonly detail: string }

/** A unit's merged trace: every process answered and nothing tainted, or why not. */
export type Trace =
  | { readonly kind: 'clean'; readonly reads: readonly Read[]; readonly cpuMs: number }
  | { readonly kind: 'tainted'; readonly taints: readonly Taint[]; readonly cpuMs: number }

/** The gate host's toolchain (`gate-tree-cache.mts` `gateToolchain`, read-only reuse). */
export type Toolchain = GateToolchain

export interface IndexKey {
  readonly unit: UnitId
  /** The unit's argv with its own temp dirs normalized. */
  readonly argv: string
  readonly toolchain: Toolchain
  /** sha256 of extra key inputs the unit gets out of band (e.g. a static lane's spec list). */
  readonly inputs: string
  readonly digest: string
}

export interface UnitEntry {
  readonly v: typeof ENTRY_VERSION
  readonly verdict: 'PASS'
  readonly unit: UnitId
  readonly key: string
  /** The coordinator store index (`gate-unit-cache-store.mts` `unitIndexDigest`: the key minus the toolchain). */
  readonly index: string
  readonly toolchain: Toolchain
  /** The dispatched gate run that recorded it (only those are admitted into the coordinator store). */
  readonly producer: Producer
  readonly reads: readonly Read[]
  readonly cpuMs: number
  readonly recordedAt: string
}

export type Lookup =
  | { readonly would: 'hit'; readonly entry: string }
  | { readonly would: 'miss'; readonly reason: string }
  | { readonly would: 'fresh'; readonly reason: string }
  | { readonly would: 'uncacheable'; readonly reason: string }

export type GateUnitCacheMode = 'off' | 'shadow'

/** `KOVO_GATE_UNIT_CACHE`; `enforce` is Slice 2 and every other value is a config error (both throw). */
export function gateUnitCacheMode(env: NodeJS.ProcessEnv): GateUnitCacheMode {
  const raw = env[GATE_UNIT_CACHE_ENV]
  if (raw === undefined || raw === '' || raw === 'off') return 'off'
  if (raw === 'shadow') return 'shadow'
  if (raw === 'enforce')
    throw new Error(
      `${GATE_UNIT_CACHE_ENV}=enforce skips units: it lands in GATE-CACHE Slice 2 (use shadow)`,
    )
  throw new Error(`${GATE_UNIT_CACHE_ENV} must be off|shadow|enforce, got ${JSON.stringify(raw)}`)
}

const DECLARED_ALWAYS_FRESH = [
  'check-prod-deps',
  'check-provider-secrets',
  'check-contract-change',
  'check-verdict-flip',
]
const COMMIT_RANGE_ENV = ['KOVO_GATE_BASE_REF', 'KOVO_CONTRACT_BASE', 'KOVO_MERGE_STREAM_BASE']
const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'
const KERNEL_DIRS = ['src/server/kernel/', 'src/server/proof-kernel/']

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

export function taintReason(t: Taint): string {
  switch (t.kind) {
    case 'worker_or_child_no_handshake':
      return t.kind
    case 'untraced_child':
      return `${t.kind}:${t.bin}`
    case 'native_addon':
      return `${t.kind}:${t.name}`
    case 'network':
      return `${t.kind}:${t.addr}`
    case 'outside_tree':
      return `${t.kind}:${t.path}`
    case 'untraced_read':
      return `${t.kind}:${t.api}`
    case 'trace_write_failed':
      return `${t.kind}:${t.detail}`
    default:
      return assertNever(t)
  }
}

function assertNever(x: never): never {
  throw new Error(`gate-unit-cache: unhandled ${JSON.stringify(x)}`)
}

const TRACED_READ_KINDS = new Set<TracedRead['kind']>(['file', 'absent', 'dir', 'env', 'spawn'])
const TAINT_KINDS = new Set<Taint['kind']>([
  'worker_or_child_no_handshake',
  'untraced_child',
  'native_addon',
  'network',
  'outside_tree',
  'untraced_read',
  'trace_write_failed',
])

function isRecord(x: unknown): x is UnitTraceRecord {
  if (typeof x !== 'object' || x === null) return false
  const r = x as Record<string, unknown>
  const arr = (k: string) => Array.isArray(r[k])
  if (r.v !== UNIT_TRACE_VERSION || typeof r.pid !== 'number' || typeof r.cpuMs !== 'number')
    return false
  if (!(r.token === null || typeof r.token === 'string')) return false
  if (!['reads', 'taints', 'spawned', 'listens', 'connects'].every(arr)) return false
  const kinds = (k: string, known: Set<string>) =>
    (r[k] as unknown[]).every(
      e => typeof e === 'object' && e !== null && known.has((e as { kind: string }).kind),
    )
  return kinds('reads', TRACED_READ_KINDS) && kinds('taints', TAINT_KINDS)
}

/** Per-session host facts: git-tracked paths, kernel members, `<bin> --version` identities. */
interface HostFacts {
  readonly root: string
  readonly kernel: ReadonlySet<string>
  tracked: ReadonlySet<string> | null
  readonly versions: Map<string, string | null>
}

function binVersion(h: HostFacts, bin: string): string | null {
  if (!h.versions.has(bin)) {
    const r = spawnSync(bin, ['--version'], { encoding: 'utf8' })
    h.versions.set(bin, r.status === 0 ? r.stdout.trim() : null)
  }
  return h.versions.get(bin) ?? null
}

function trackedPaths(h: HostFacts): ReadonlySet<string> {
  if (h.tracked === null) {
    const r = spawnSync('git', ['-C', h.root, 'ls-files', '-z'], {
      encoding: 'utf8',
      maxBuffer: 256 * 1024 * 1024,
    })
    // Not a git checkout: every file is `untracked` (the label only; both kinds re-hash on lookup).
    h.tracked = new Set(r.status === 0 ? r.stdout.split('\0').filter(Boolean) : [])
  }
  return h.tracked
}

/** Merge every process record of one unit run (`rootToken`: the root process's handshake). */
function mergeTrace(h: HostFacts, dir: string, rootToken: string): Trace {
  const taints = new Map<string, Taint>()
  const add = (t: Taint) => taints.set(JSON.stringify(t), t)
  const records: UnitTraceRecord[] = []
  for (const f of readdirSync(dir)) {
    if (!f.startsWith(UNIT_RECORD_PREFIX) || !f.endsWith('.json')) {
      add({ kind: 'trace_write_failed', detail: `torn:${f}` })
      continue
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(readFileSync(join(dir, f), 'utf8'))
    } catch (err) {
      add({ kind: 'trace_write_failed', detail: `torn:${f}:${(err as Error).name}` })
      continue
    }
    if (isRecord(parsed)) records.push(parsed)
    else add({ kind: 'trace_write_failed', detail: `unknown_record:${f}` })
  }
  const answered = new Set(records.map(r => r.token))
  if (!answered.has(rootToken)) add({ kind: 'trace_write_failed', detail: 'no_root_record' })
  if (records.some(r => r.spawned.some(t => !answered.has(t))))
    add({ kind: 'worker_or_child_no_handshake' })
  const listens = new Set(records.flatMap(r => r.listens))
  for (const port of new Set(records.flatMap(r => r.connects)))
    if (!listens.has(port)) add({ kind: 'network', addr: `loopback-unbound:${port}` })
  for (const r of records) r.taints.forEach(add)
  const cpuMs = records.reduce((s, r) => s + r.cpuMs, 0)
  const reads = new Map<string, Read>()
  for (const tr of records.flatMap(r => r.reads)) {
    const read = toRead(h, tr)
    if (read === null)
      add({
        kind: 'trace_write_failed',
        detail: `spawn_identity:${tr.kind === 'spawn' ? tr.bin : ''}`,
      })
    else reads.set(JSON.stringify(read), read)
  }
  if (taints.size > 0) return { kind: 'tainted', taints: [...taints.values()], cpuMs }
  return { kind: 'clean', reads: [...reads.values()], cpuMs }
}

function toRead(h: HostFacts, r: TracedRead): Read | null {
  switch (r.kind) {
    case 'file':
      return {
        kind: trackedPaths(h).has(r.path) ? 'blob' : 'untracked',
        path: r.path,
        digest: r.digest,
      }
    case 'spawn': {
      const version = binVersion(h, r.bin)
      return version === null ? null : { kind: 'spawn', bin: r.bin, version }
    }
    case 'absent':
    case 'dir':
    case 'env':
      return r
    default:
      return assertNever(r)
  }
}

function kernelRead(h: HostFacts, reads: readonly Read[]): string | null {
  for (const r of reads) {
    if (r.kind === 'env' || r.kind === 'spawn') continue
    const p = r.path
    if (p === KERNEL_MANIFEST || h.kernel.has(p) || KERNEL_DIRS.some(d => p.startsWith(d))) return p
    if (r.kind === 'dir' && r.deep && KERNEL_DIRS.some(d => d.startsWith(`${p}/`) || p === ''))
      return p
  }
  return null
}

interface UnitCtx {
  readonly env: NodeJS.ProcessEnv
  readonly tempRoots: readonly string[]
}

function readChanged(h: HostFacts, r: Read, ctx: UnitCtx): string | null {
  switch (r.kind) {
    case 'blob':
    case 'untracked': {
      const cur = pathState(fs, h.root, r.path, false)
      return cur.kind === 'file' && cur.digest === r.digest ? null : `read_changed:${r.path}`
    }
    case 'absent':
      return pathState(fs, h.root, r.path, false).kind === 'absent'
        ? null
        : `read_changed:${r.path}`
    case 'dir': {
      const cur = pathState(fs, h.root, r.path, r.deep)
      return cur.kind === 'dir' && cur.digest === r.digest ? null : `read_changed:dir:${r.path}`
    }
    case 'env': {
      const cur =
        r.name === '*'
          ? envSetDigest(ctx.env, ctx.tempRoots)
          : envValueDigest(ctx.env[r.name], ctx.tempRoots)
      return cur === r.digest ? null : `read_changed:env:${r.name}`
    }
    case 'spawn':
      return binVersion(h, r.bin) === r.version ? null : `read_changed:spawn:${r.bin}`
    default:
      return assertNever(r)
  }
}

function isEntry(x: unknown, key: string): x is UnitEntry {
  const e = x as Partial<UnitEntry> | null
  return e?.v === ENTRY_VERSION && e.verdict === 'PASS' && e.key === key && Array.isArray(e.reads)
}

export interface GateUnitSpec {
  /** Unit name within the session lane (the `UnitId` is `<lane>:<name>`). */
  readonly name: string
  readonly argv: readonly string[]
  /** The env the unit's root process starts with (before the tracer plumbing). */
  readonly env: NodeJS.ProcessEnv
  /** Dirs the runner created for this unit alone (sandbox, suite state): not inputs, normalized in keys. */
  readonly tempRoots: readonly string[]
  /** Out-of-band key inputs (file contents the unit gets from outside the checkout). */
  readonly inputs: readonly string[]
}

export interface ShadowUnit {
  /** Tracer plumbing to add to the unit root process's env. */
  readonly env: Readonly<Record<string, string>>
  /** Classify the finished run (`pass`: its gate verdict), log it, and record a clean PASS. */
  finish(o: { readonly pass: boolean; readonly wallMs: number }): Lookup
}

export interface GateUnitSession {
  begin(spec: GateUnitSpec): ShadowUnit
  /** A unit that ran untraced (e.g. a shared warm-pool process): logged `uncacheable <reason>`. */
  untraced(name: string, reason: string, wallMs: number): void
  /** The `GATE_UNIT_SHADOW_SUMMARY` line (appends this run to the local p50 history). */
  summary(): string
}

interface Sample {
  readonly would: Lookup['would']
  readonly wallMs: number
}

/** Simulated gate wall delta of one run had every would-hit unit been skipped: + host overhead, − hit walls / jobs. */
function simulatedDeltaS(samples: readonly Sample[], overheadMs: number, jobs: number): number {
  const hitMs = samples.filter(s => s.would === 'hit').reduce((a, s) => a + s.wallMs, 0)
  return Math.round((overheadMs - hitMs) / Math.max(1, jobs)) / 1000
}

function median(xs: readonly number[]): number {
  const s = [...xs].sort((a, b) => a - b)
  const m = Math.floor(s.length / 2)
  return (
    Math.round((s.length === 0 ? 0 : s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2) * 1000) / 1000
  )
}

/** A shadow session for one gate lane, or `null` when `KOVO_GATE_UNIT_CACHE` is off. */
export function openGateUnitSession(o: {
  readonly lane: string
  readonly root: string
  readonly jobs: number
  readonly env?: NodeJS.ProcessEnv
  readonly log?: (line: string) => void
}): GateUnitSession | null {
  const env = o.env ?? process.env
  if (gateUnitCacheMode(env) === 'off') return null
  const log = o.log ?? ((line: string) => process.stderr.write(`${line}\n`))
  const root = resolve(o.root)
  const store = gateUnitStoreRoot(env)
  const producer = producerOf(env)
  mkdirSync(store, { recursive: true })
  const manifestPath = join(root, KERNEL_MANIFEST)
  const kernel = existsSync(manifestPath)
    ? new Set((JSON.parse(readFileSync(manifestPath, 'utf8')) as { files: string[] }).files)
    : new Set<string>()
  const h: HostFacts = { root, kernel, tracked: null, versions: new Map() }
  const toolchain = gateToolchain(root)
  const samples: Sample[] = []
  let overheadMs = 0
  let unsound = 0
  const timed = <T,>(f: () => T): T => {
    const t0 = performance.now()
    try {
      return f()
    } finally {
      overheadMs += performance.now() - t0
    }
  }
  const emit = (id: string, l: Lookup, cpuMs: number, wallMs: number) => {
    samples.push({ would: l.would, wallMs })
    const reason = l.would === 'hit' ? `entry:${l.entry.slice(0, 12)}` : l.reason
    log(`GATE_UNIT_SHADOW unit=${id} would=${l.would} reason=${reason} cpu_ms=${cpuMs}`)
  }
  return {
    begin(spec) {
      return timed(() => {
        const norm = (s: string) =>
          [...spec.tempRoots]
            .sort((a, b) => b.length - a.length)
            .reduce((a, r) => a.split(r).join('<unit-tmp>'), s)
        const id = `${o.lane}:${norm(spec.name)}` as UnitId
        const argv = spec.argv.map(norm).join('\0')
        const inputs = sha256(spec.inputs.join('\0'))
        const digest = sha256(JSON.stringify([ENTRY_VERSION, id, argv, toolchain, inputs]))
        const key: IndexKey = { unit: id, argv, toolchain, inputs, digest }
        const index = unitIndexDigest(id, argv, inputs)
        const ctx: UnitCtx = { env: spec.env, tempRoots: spec.tempRoots }
        const pre = bedrockFresh(spec) ?? lookupEntry(h, store, key, index, ctx, log)
        const traceDir = mkdtempSync(join(env.KOVO_TMPDIR || tmpdir(), 'kovo-unit-'))
        const rootToken = randomUUID()
        let finished = false
        return {
          env: {
            [UNIT_TRACE_DIR_ENV]: traceDir,
            [UNIT_ROOT_ENV]: root,
            [UNIT_TEMP_ROOTS_ENV]: JSON.stringify(spec.tempRoots),
            [UNIT_TOKEN_ENV]: rootToken,
            [UNIT_ENV_KEYS_ENV]: JSON.stringify(
              Object.keys(spec.env).filter(k => spec.env[k] !== undefined),
            ),
          },
          finish({ pass, wallMs }) {
            if (finished) throw new Error(`gate-unit-cache: ${id} finished twice`)
            finished = true
            const t0 = performance.now()
            const trace = mergeTrace(h, traceDir, rootToken)
            rmSync(traceDir, { recursive: true, force: true })
            const l = classify(h, pre, trace)
            if (l.would === 'hit' && !pass) {
              unsound += 1
              log(`GATE_UNIT_SHADOW_UNSOUND unit=${id} entry=${l.entry}`)
            }
            if (pass && trace.kind === 'clean' && l.would !== 'fresh') {
              const entry: UnitEntry = {
                v: ENTRY_VERSION,
                verdict: 'PASS',
                unit: id,
                key: key.digest,
                index,
                toolchain,
                producer,
                reads: trace.reads,
                cpuMs: trace.cpuMs,
                recordedAt: new Date().toISOString(),
              }
              const tmp = join(store, `.${key.digest}.${process.pid}.tmp`)
              writeFileSync(tmp, JSON.stringify(entry))
              renameSync(tmp, join(store, `${key.digest}.json`))
            }
            overheadMs += performance.now() - t0
            emit(id, l, trace.cpuMs, wallMs)
            return l
          },
        }
      })
    },
    untraced(name, reason, wallMs) {
      emit(`${o.lane}:${name}`, { would: 'uncacheable', reason }, 0, wallMs)
    },
    summary() {
      const count = (w: Lookup['would']) => samples.filter(s => s.would === w).length
      const deltaS = simulatedDeltaS(samples, overheadMs, o.jobs)
      const { runs, truncatedBytes } = laneHistory(
        join(store, 'shadow-runs.jsonl'),
        o.lane,
        deltaS,
        log,
      )
      const cut = truncatedBytes > 0 ? ` history_truncated_bytes=${truncatedBytes}` : ''
      const hitMs = samples.filter(s => s.would === 'hit').reduce((a, s) => a + s.wallMs, 0)
      return (
        `GATE_UNIT_SHADOW_SUMMARY lane=${o.lane} units=${samples.length} hit=${count('hit')} miss=${count('miss')} ` +
        `fresh=${count('fresh')} uncacheable=${count('uncacheable')} unsound=${unsound} hit_wall_ms=${Math.round(hitMs)} ` +
        `overhead_ms=${Math.round(overheadMs)} delta_s=${deltaS} p50_delta_s=${median(runs.map(r => r.deltaS))} ` +
        `runs=${runs.length}${cut}`
      )
    },
  }
}

interface ShadowRun {
  readonly lane: string
  readonly deltaS: number
}
const isShadowRun = (v: unknown): v is ShadowRun =>
  typeof v === 'object' &&
  v !== null &&
  typeof (v as ShadowRun).lane === 'string' &&
  typeof (v as ShadowRun).deltaS === 'number'

/**
 * Append this run to the local p50 history and read back `lane`'s runs from its last
 * `GATE_UNIT_SHADOW_HISTORY_TAIL_BYTES` (the partial first line dropped). Shadow telemetry never fails a gate: a torn
 * / foreign line is skipped (one counted `GATE_UNIT_SHADOW_HISTORY_SKIPPED` line) and an I/O fault is one
 * `GATE_UNIT_SHADOW_FAULT` line with no history.
 */
function laneHistory(
  path: string,
  lane: string,
  deltaS: number,
  log: (line: string) => void,
): { readonly runs: readonly ShadowRun[]; readonly truncatedBytes: number } {
  let text: string
  let truncatedBytes: number
  try {
    appendFileSync(path, `${JSON.stringify({ lane, deltaS, at: new Date().toISOString() })}\n`)
    const fd = fs.openSync(path, 'r')
    try {
      const size = fs.fstatSync(fd).size
      truncatedBytes = Math.max(0, size - GATE_UNIT_SHADOW_HISTORY_TAIL_BYTES)
      const buf = Buffer.alloc(size - truncatedBytes)
      const got = fs.readSync(fd, buf, 0, buf.length, truncatedBytes)
      text = buf.subarray(0, got).toString('utf8')
    } finally {
      fs.closeSync(fd)
    }
  } catch (err) {
    log(shadowFaultLine('summary_history', err))
    return { runs: [], truncatedBytes: 0 }
  }
  const lines = text.split('\n')
  if (truncatedBytes > 0) lines.shift()
  const runs: ShadowRun[] = []
  let skipped = 0
  for (const line of lines) {
    if (line === '') continue
    let row: unknown
    try {
      row = JSON.parse(line)
    } catch {
      skipped += 1
      continue
    }
    if (!isShadowRun(row)) skipped += 1
    else if (row.lane === lane) runs.push(row)
  }
  if (skipped > 0) log(`GATE_UNIT_SHADOW_HISTORY_SKIPPED lines=${skipped} file=${path}`)
  return { runs, truncatedBytes }
}

function bedrockFresh(spec: GateUnitSpec): Lookup | null {
  const text = [spec.name, ...spec.argv, ...spec.inputs].join('\n')
  const declared = DECLARED_ALWAYS_FRESH.find(d => text.includes(d))
  if (declared) return { would: 'fresh', reason: `bedrock:declared_always_fresh:${declared}` }
  const flag = spec.argv.find(a => a === '--base' || a.startsWith('--base='))
  if (flag) return { would: 'fresh', reason: 'bedrock:commit_range:--base' }
  const rangeEnv = COMMIT_RANGE_ENV.find(n => spec.env[n])
  if (rangeEnv) return { would: 'fresh', reason: `bedrock:commit_range:${rangeEnv}` }
  return null
}

/**
 * This host's own PASS (`<store>/<key>.json`) and the coordinator-seeded replica (`<store>/<index>/`, Slice 2): a hit
 * when any entry's reads all re-derive; else the first entry's changed read, the replica's toolchain skew, or no entry.
 */
function lookupEntry(
  h: HostFacts,
  store: string,
  key: IndexKey,
  index: string,
  ctx: UnitCtx,
  log: (line: string) => void,
): Lookup {
  const candidates: UnitEntry[] = []
  let reason = 'no_entry'
  const own = join(store, `${key.digest}.json`)
  if (existsSync(own)) {
    const parsed: unknown = JSON.parse(readFileSync(own, 'utf8'))
    if (isEntry(parsed, key.digest)) candidates.push(parsed)
    else reason = 'entry_unrecognized'
  }
  const want = { unit: key.unit, key: key.digest, toolchain: key.toolchain }
  const replica = lookupReplica(join(store, index), want, log)
  if (replica.kind === 'entries') candidates.push(...replica.entries)
  else if (replica.kind === 'skew' && reason === 'no_entry') reason = replica.reason
  let changedReason: string | null = null
  for (const c of candidates) {
    let changed: string | null = null
    for (const r of c.reads) if ((changed = readChanged(h, r, ctx)) !== null) break
    if (changed === null) return { would: 'hit', entry: key.digest }
    changedReason ??= changed
  }
  return { would: 'miss', reason: changedReason ?? reason }
}

/** Pre-run bedrock > would-hit > the run's own trace (taint / kernel read) > the lookup's miss. */
function classify(h: HostFacts, pre: Lookup, trace: Trace): Lookup {
  if (pre.would === 'fresh' || pre.would === 'hit') return pre
  if (trace.kind === 'tainted')
    return { would: 'uncacheable', reason: taintReason(trace.taints[0]!) }
  const kernel = kernelRead(h, trace.reads)
  if (kernel !== null) return { would: 'fresh', reason: `bedrock:kernel_read:${kernel}` }
  return pre
}

/** One unit root process: `node --import=<tracer> [execArgv] <script> [args]` (stdio inherited). */
export interface TracedCommand {
  readonly tracer: string
  readonly execArgv: readonly string[]
  readonly script: string
  readonly args: readonly string[]
  readonly cwd: string
  readonly env: NodeJS.ProcessEnv
}

/** Run `cmd` as the traced root of `unit`, then classify / log / record it; its exit status is the unit verdict. */
export function runTracedUnit(
  unit: ShadowUnit,
  cmd: TracedCommand,
): { readonly status: number; readonly lookup: Lookup } {
  const t0 = performance.now()
  const r = spawnSync(
    process.execPath,
    [`--import=${cmd.tracer}`, ...cmd.execArgv, cmd.script, ...cmd.args],
    {
      cwd: cmd.cwd,
      stdio: 'inherit',
      env: { ...cmd.env, ...unit.env },
    },
  )
  if (r.error) process.stderr.write(`gate-unit-cache: unit spawn failed: ${r.error.message}\n`)
  const status = r.error ? 1 : r.signal ? 128 + constants.signals[r.signal] : (r.status ?? 1)
  return { status, lookup: unit.finish({ pass: status === 0, wallMs: performance.now() - t0 }) }
}

/**
 * In-process gate lanes (`run-static-checks.ts`, `incremental-tsc.mts --gate`): under `shadow`, re-run `script args`
 * (this very command) as one traced unit and return its exit status; `null` when the cache is off or `env` already
 * belongs to a traced unit (the caller then runs normally).
 */
export function runGateUnitShadowed(o: {
  readonly lane: string
  readonly script: string
  readonly args: readonly string[]
  readonly env: NodeJS.ProcessEnv
  readonly inputs: readonly string[]
  readonly tempRoots: readonly string[]
  readonly log: (line: string) => void
}): number | null {
  if (o.env[UNIT_TRACE_DIR_ENV]) return null
  const session = openGateUnitSession({
    lane: o.lane,
    root: process.cwd(),
    jobs: 1,
    env: o.env,
    log: o.log,
  })
  if (session === null) return null
  const tempRoots = o.tempRoots.map(r => resolve(r))
  const unit = session.begin({
    name: o.args.join(' ') || '-',
    argv: o.args,
    env: o.env,
    tempRoots,
    inputs: o.inputs,
  })
  const { status } = runTracedUnit(unit, {
    tracer: UNIT_TRACER_HREF,
    execArgv: process.execArgv,
    script: o.script,
    args: o.args,
    cwd: process.cwd(),
    env: o.env,
  })
  o.log(session.summary())
  return status
}

/** `runGateUnitShadowed` for this process's own CLI invocation (stderr log). */
export const shadowThisLane = (
  lane: string,
  inputs: readonly string[],
  tempRoots: readonly string[],
): number | null =>
  runGateUnitShadowed({
    lane,
    script: process.argv[1]!,
    args: process.argv.slice(2),
    env: process.env,
    inputs,
    tempRoots,
    log: line => process.stderr.write(`${line}\n`),
  })

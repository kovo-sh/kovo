/**
 * Gate unit cache, Slice 1 (`GATE-CACHE-REDESIGN: a`, `GATE-CACHE-S1: a`): measure-only shadow of a traced-input
 * PASS cache for gate units (one fast-test file, one static lane). The gate typecheck is out of scope (S2b-1): the
 * native compiler it runs is untraceable, so it would only ever log `uncacheable` and skew the shadow lift.
 *
 * `KOVO_GATE_UNIT_CACHE=off|shadow|enforce` (unset: `off` in a bare runner; every role-dispatched gate gets `enforce`
 * unless the coordinator runs with `shadow` / `off`, remote-gate-memo.mts `dispatchedGateUnitMode`). `shadow` runs EVERY unit exactly as before
 * and, around it: (1) looks the unit up in the local store (`$KOVO_CACHE_DIR/gate-unit-cache/`), (2) traces every input the
 * unit's processes read (`scripts/lib/test-import-trace.mts` unit tracer), (3) logs what an enforcing cache would
 * have done (`GATE_UNIT_SHADOW unit=… would=hit|miss|fresh|uncacheable reason=… cpu_ms=…`), and (4) records a
 * first-attempt PASS whose trace is clean (a retry / fallback re-run is logged, never recorded). A would-hit unit that
 * then fails logs `GATE_UNIT_SHADOW_UNSOUND`; one whose fresh run reads anything its stored trace lacks logs
 * `GATE_UNIT_SHADOW_TRACE_DIVERGENCE` (the trace-diff falsifier).
 *
 * `enforce` (Slice 3) skips isolated TEST units only (`startTestUnit`; a warm-pool unit always runs, `beginWarm`):
 * a first attempt whose lookup hits a coordinator-seeded replica entry (never this host's own unsigned PASS) is not run and logs `GATE_UNIT test:<file> outcome=hit …`
 * (post-merge-full-sweep-mark.mts `enforcedHitLine`); the merge gate then marks its tip SCOPED_GATE and records the
 * skipped files, and a post-merge full sweep that fails one of them latches every consult off. Static lanes keep
 * calling `begin`, which never skips: they stay shadow under `enforce`.
 *
 * Kernel reads (`GATE-CACHE-KERNEL-READS: a`): a unit reading a kernel-manifest member / `src/server/kernel/**` /
 * `src/server/proof-kernel/**` / `scripts/kernel-manifest.json` is a shadow would-hit only when every kernel read of
 * the entry re-derives byte-for-byte (clean tracked blob digest, absent probe, dir digest; kernel reads are checked
 * first, so any changed / added / missing kernel blob is `miss kernel_blob_changed:<path>`), with every other read and
 * key matching as for any unit. Its hit line carries ` kernel_blob_eq=<n>`.
 *
 * Bedrock (never a hit): an `untracked` (uncommitted or dirty) kernel read (`fresh bedrock:kernel_read:<path>`;
 * checked again at lookup against this checkout's manifest for every candidate entry), a kernel / critical test unit
 * (`fresh bedrock:kernel_test:<file>`), a commit-range flag or env
 * (`fresh bedrock:commit_range:<flag|env>`), a declared always-fresh check (`fresh bedrock:declared_always_fresh:…`).
 * Fail closed: every taint the tracer raises, a missing / torn / unknown trace record, or an unanswered child
 * handshake makes the unit `uncacheable` and no entry is written.
 *
 * Keys (S2b-2): every entry carries its producer's checkout tree, the harness key (`gate-unit-cache-tree.mts`: the
 * lane's untraced runner files + `KOVO_LEAK_DETECT`) and the node runtime the traced root reported in its own handshake; a
 * coordinator latch (`gate-unit-cache-latch.mts`) turns every consult into `miss reason=consult_latched:<why>`.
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
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { constants, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { GATE_UNIT_SHADOW_HISTORY_TAIL_BYTES } from '../../src/server/core/budgets/run-safety-budgets-merge-gate.ts'
import { gateToolchain, type GateToolchain } from './gate-toolchain.mts'
import {
  ENTRY_VERSION,
  gateUnitStoreRoot,
  HOST_SYSTEM,
  lookupReplica,
  producerOf,
  shadowFaultLine,
  unitIndexDigest,
  type Producer,
} from './gate-unit-cache-store.mts'
import { readConsultLatch } from './gate-unit-cache-latch.mts'
import { enforcedHitLine } from './post-merge-full-sweep-mark.mts'
import {
  harnessKey,
  KERNEL_DIRS,
  KERNEL_MANIFEST,
  kernelMembers,
  kernelReads,
  kernelTestUnit,
  treeOf,
  worktreeReader,
  type BlobReader,
  type HarnessKey,
} from './gate-unit-cache-tree.mts'
import { binVersion, mergeTrace, readIdentity, type HostFacts } from './gate-unit-cache-merge.mts'
import { hostFactDigest, type HostFact } from './gate-unit-cache-host-paths.mts'
import {
  envSetDigest,
  envValueDigest,
  pathState,
  withRealAliases,
} from './gate-unit-cache-tracer-hooks.mts'
import {
  UNIT_ENV_KEYS_ENV,
  UNIT_ROOT_ENV,
  UNIT_TEMP_ROOTS_ENV,
  UNIT_TOKEN_ENV,
  UNIT_TRACE_DIR_ENV,
  UNIT_TRACER_HREF,
} from './test-import-trace.mts'
import { warmReportLine, type WarmSample } from './gate-unit-cache-warm-report.mts'

export const GATE_UNIT_CACHE_ENV = 'KOVO_GATE_UNIT_CACHE'

declare const unitIdBrand: unique symbol
/** `<lane>:<name>`, e.g. `test:tests/foo.test.ts`, `static:--shard 1/4 [isolated]`. */
export type UnitId = string & { readonly [unitIdBrand]: true }

/**
 * A static check that could never be a hit, run as its own unit: a commit-range `--base` argument, a declared
 * always-fresh check, or a script / argument naming the confirmation kernel or its manifest (a kernel read is fresh
 * bedrock, so it would pin every check sharing its unit fresh).
 */
export function staticCheckBedrock(
  script: string,
  args: readonly string[],
  source: string,
): boolean {
  if (args.some(isBaseFlag) || DECLARED_ALWAYS_FRESH.some(d => script.includes(d))) return true
  const text = [source, ...args].join('\n')
  return [KERNEL_MANIFEST, ...KERNEL_DIRS.map(d => d.slice(0, -1))].some(k => text.includes(k))
}

/** One recorded input of a PASS, re-derived on lookup. */
export type Read =
  | { readonly kind: 'blob'; readonly path: string; readonly digest: string }
  | { readonly kind: 'untracked'; readonly path: string; readonly digest: string }
  | { readonly kind: 'absent'; readonly path: string }
  | { readonly kind: 'dir'; readonly path: string; readonly deep: boolean; readonly digest: string }
  | { readonly kind: 'env'; readonly name: string; readonly digest: string | null }
  | { readonly kind: 'spawn'; readonly bin: string; readonly version: string }
  | { readonly kind: 'host'; readonly fact: HostFact; readonly digest: string }

/** Why a unit's trace cannot key a cache entry (fail closed). */
export type Taint =
  /** A node child / Worker never started the tracer (`start`), or some process never exited cleanly (`exit`). */
  | { readonly kind: 'worker_or_child_no_handshake'; readonly phase: 'start' | 'exit' }
  | { readonly kind: 'untraced_child'; readonly bin: string }
  | { readonly kind: 'native_addon'; readonly name: string }
  | { readonly kind: 'network'; readonly addr: string }
  | { readonly kind: 'outside_tree'; readonly path: string }
  | { readonly kind: 'untraced_read'; readonly api: string }
  | { readonly kind: 'trace_write_failed'; readonly detail: string }

/** The node runtime a traced root reported in its own handshake (`binary`: sha256 of its `process.execPath`). */
export interface Runtime {
  readonly node: string
  readonly binary: string
}

/** A unit's merged trace: every process answered and nothing tainted, or why not. */
export type Trace =
  | {
      readonly kind: 'clean'
      readonly reads: readonly Read[]
      readonly cpuMs: number
      readonly runtime: Runtime
    }
  | { readonly kind: 'tainted'; readonly taints: readonly Taint[]; readonly cpuMs: number }

/** The gate host's toolchain (`gate-toolchain.mts` `gateToolchain`). */
export type Toolchain = GateToolchain

export interface IndexKey {
  readonly unit: UnitId
  /** The unit's argv with its own temp dirs normalized. */
  readonly argv: string
  readonly toolchain: Toolchain
  /** sha256 of extra key inputs the unit gets out of band (e.g. a static lane's spec list). */
  readonly inputs: string
  /** The untraced runner side of the verdict (`gate-unit-cache-tree.mts` `harnessKey`). */
  readonly harness: HarnessKey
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
  /** The gate run (and checkout tree) that recorded it (only dispatched runs are admitted into the coordinator store). */
  readonly producer: Producer
  readonly harness: HarnessKey
  readonly runtime: Runtime
  readonly reads: readonly Read[]
  readonly cpuMs: number
  readonly recordedAt: string
}

export type Lookup =
  | { readonly would: 'hit'; readonly entry: string }
  | { readonly would: 'miss'; readonly reason: string }
  | { readonly would: 'fresh'; readonly reason: string }
  | { readonly would: 'uncacheable'; readonly reason: string }

export type GateUnitCacheMode = 'off' | 'shadow' | 'enforce'

/** `KOVO_GATE_UNIT_CACHE` of this runner (unset / empty: `off`); any other value is a config error (throws). */
export function gateUnitCacheMode(env: NodeJS.ProcessEnv): GateUnitCacheMode {
  const raw = env[GATE_UNIT_CACHE_ENV]
  if (raw === undefined || raw === '' || raw === 'off') return 'off'
  if (raw === 'shadow' || raw === 'enforce') return raw
  throw new Error(`${GATE_UNIT_CACHE_ENV} must be off|shadow|enforce, got ${JSON.stringify(raw)}`)
}

const DECLARED_ALWAYS_FRESH = [
  'check-prod-deps',
  'check-provider-secrets',
  'check-contract-change',
  'check-verdict-flip',
]
const COMMIT_RANGE_ENV = ['KOVO_GATE_BASE_REF', 'KOVO_CONTRACT_BASE', 'KOVO_MERGE_STREAM_BASE']
const KERNEL_READ_REASON = 'bedrock:kernel_read:'

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

export function taintReason(t: Taint): string {
  switch (t.kind) {
    case 'worker_or_child_no_handshake':
      return `${t.kind}:${t.phase}`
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
      const cur = r.name.endsWith('*')
        ? envSetDigest(ctx.env, ctx.tempRoots, r.name.slice(0, -1))
        : envValueDigest(ctx.env[r.name], ctx.tempRoots)
      return cur === r.digest ? null : `read_changed:env:${r.name}`
    }
    case 'spawn':
      return binVersion(h, r.bin) === r.version ? null : `read_changed:spawn:${r.bin}`
    case 'host':
      return hostFactDigest(r.fact) === r.digest ? null : `read_changed:host:${r.fact}`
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
  /**
   * What the unit itself runs beyond its argv (a static unit's own spec lines): scanned with name + argv for declared
   * always-fresh checks and commit-range `--base` flags. Never the whole registry a shard was cut from.
   */
  readonly runs: readonly string[]
}

/**
 * Which run of a unit this is: only a `first` attempt's PASS is ever recorded. A re-run after a failure (overlap-flake
 * retry, contended-timeout retry), after a warm-pool run it could not settle, or a quarantine re-verification is logged
 * `uncacheable retry_attempt:<attempt>`: its PASS is conditioned on the earlier failure, not on its inputs alone.
 */
export type UnitAttempt =
  | 'first'
  | 'overlap_flake_retry'
  | 'contended_timeout_retry'
  | 'warm_fallback_rerun'
  | 'quarantine_verify_rerun'

export interface ShadowUnit {
  /** Tracer plumbing to add to the unit root process's env. */
  readonly env: Readonly<Record<string, string>>
  /** Classify the finished run (`pass`: its gate verdict), log it, and record a clean first-attempt PASS. */
  finish(o: {
    readonly pass: boolean
    readonly wallMs: number
    readonly attempt: UnitAttempt
  }): Lookup
}

/** A test unit's start under the session's mode: run it (traced), or skip it on an enforced hit (Slice 3). */
export type GateUnitStart =
  | { readonly kind: 'run'; readonly unit: ShadowUnit }
  | { readonly kind: 'skip'; readonly entry: string }

export interface GateUnitSession {
  /** A unit that always runs (static lanes, and any lane under `shadow`). */
  begin(spec: GateUnitSpec): ShadowUnit
  /**
   * A warm-pool test unit whose process already ran `prior` files. It always runs (the order-free warm key is measured in
   * shadow only, `enforce` included), and its PASS is recorded only at `prior === 0`: a fresh process, so the verdict
   * depends on nothing an earlier file left in memory (`fast-test-warm-units.mts`).
   */
  beginWarm(spec: GateUnitSpec, prior: number): ShadowUnit
  /**
   * A test unit: under `enforce`, a `first` attempt whose lookup hits a coordinator-seeded replica entry is skipped
   * (one `GATE_UNIT … outcome=hit` line); every other start runs exactly like `begin`.
   */
  startTestUnit(spec: GateUnitSpec, attempt: UnitAttempt): GateUnitStart
  /**
   * The `GATE_UNIT_SHADOW_SUMMARY` line (appends this run to the local p50 history), then the `GATE_UNIT_SHADOW_WARM`
   * line when warm units ran.
   */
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
  const mode = gateUnitCacheMode(env)
  if (mode === 'off') return null
  const log = o.log ?? ((line: string) => process.stderr.write(`${line}\n`))
  const root = resolve(o.root)
  const store = gateUnitStoreRoot(env)
  const producerRun = producerOf(env)
  const manifestPath = join(root, KERNEL_MANIFEST)
  let kernel: ReadonlySet<string>
  let harness: HarnessKey
  try {
    mkdirSync(store, { recursive: true })
    kernel = kernelMembers(existsSync(manifestPath) ? readFileSync(manifestPath, 'utf8') : null)
    harness = harnessKey(worktreeReader(root), o.lane, env)
  } catch (err) {
    // Shadow telemetry never fails a gate: an unwritable store, a torn kernel manifest or an unkeyable harness runs
    // the lane without the session (nothing is consulted or recorded).
    log(shadowFaultLine('session_open', err))
    return null
  }
  const h: HostFacts = {
    root,
    kernel,
    trackedClean: null,
    versions: new Map(),
    binaries: new Map(),
  }
  // The UTC day bucket stays in the toolchain for test units (quarantine expiry) through Slice 3.
  const toolchain = gateToolchain(root)
  const producer: Producer = { ...producerRun, tree: treeOf(root, 'HEAD') }
  const latch = readConsultLatch(env)
  const role = producer.kind === 'dispatched' ? producer.role : 'local'
  const samples: Sample[] = []
  const warmSamples: WarmSample[] = []
  let overheadMs = 0
  let unsound = 0
  let divergent = 0
  let skipped = 0
  const kernelStats = { fresh: 0, blobEqHit: 0 }
  const timed = <T,>(f: () => T): T => {
    const t0 = performance.now()
    try {
      return f()
    } finally {
      overheadMs += performance.now() - t0
    }
  }
  const emit = (id: string, l: Lookup, cpuMs: number, wallMs: number, extra = '') => {
    samples.push({ would: l.would, wallMs })
    log(shadowLine(id, l, cpuMs, extra))
  }
  /** tmp + rename; a write fault (ENOSPC, EACCES) is one shadow fault line, never a red unit. */
  const writeEntry = (entry: UnitEntry) => {
    const tmp = join(store, `.${entry.key}.${process.pid}.tmp`)
    try {
      mkdirSync(store, { recursive: true })
      writeFileSync(tmp, JSON.stringify(entry))
      renameSync(tmp, join(store, `${entry.key}.json`))
    } catch (err) {
      rmSync(tmp, { force: true })
      log(shadowFaultLine('record', err))
    }
  }
  /** Key + pre-run lookup of one unit (Bedrock, the latch, or this host's store and seeded replica). */
  const prepare = (spec: GateUnitSpec) => {
    // Each runner-owned temp root under its realpath too (a `/tmp/kt-*` link to a `/dev/shm` run dir).
    const tempRoots = withRealAliases(realpathSync, spec.tempRoots)
    const norm = (s: string) =>
      [...tempRoots]
        .sort((a, b) => b.length - a.length)
        .reduce((a, r) => a.split(r).join('<unit-tmp>'), s)
    const id = `${o.lane}:${norm(spec.name)}` as UnitId
    const argv = spec.argv.map(norm).join('\0')
    const inputs = sha256(spec.inputs.join('\0'))
    const digest = sha256(
      JSON.stringify([ENTRY_VERSION, HOST_SYSTEM, id, argv, toolchain, inputs, harness.digest]),
    )
    const key: IndexKey = { unit: id, argv, toolchain, inputs, harness, digest }
    const index = unitIndexDigest(id, argv, inputs)
    const ctx: UnitCtx = { env: spec.env, tempRoots }
    const bedrock = bedrockFresh(spec, id, worktreeReader(root))
    const looked =
      bedrock !== null
        ? null
        : latch.kind === 'latched'
          ? latchedMiss(latch.reason)
          : lookupEntry(h, store, key, index, ctx, log)
    const pre = bedrock ?? looked!.lookup
    return { spec, tempRoots, id, key, index, ctx, looked, pre }
  }
  type Prepared = ReturnType<typeof prepare>
  /** `prior`: the files a warm unit's process ran before it (null: the unit is its process's only one). */
  const run = (p: Prepared, prior: number | null): ShadowUnit => {
    const { spec, tempRoots, id, key, index, looked, pre } = p
    const traceDir = mkdtempSync(join(env.KOVO_TMPDIR || tmpdir(), 'kovo-unit-'))
    const rootToken = randomUUID()
    let finished = false
    return {
      env: {
        [UNIT_TRACE_DIR_ENV]: traceDir,
        [UNIT_ROOT_ENV]: root,
        [UNIT_TEMP_ROOTS_ENV]: JSON.stringify(tempRoots),
        [UNIT_TOKEN_ENV]: rootToken,
        [UNIT_ENV_KEYS_ENV]: JSON.stringify(
          Object.keys(spec.env).filter(k => spec.env[k] !== undefined),
        ),
      },
      finish({ pass, wallMs, attempt }) {
        if (finished) throw new Error(`gate-unit-cache: ${id} finished twice`)
        finished = true
        const t0 = performance.now()
        const trace = mergeTrace(h, traceDir, rootToken)
        rmSync(traceDir, { recursive: true, force: true })
        const traced = classify(h, pre, trace)
        const disagreements: string[] = []
        if (traced.would === 'hit' && !pass) {
          unsound += 1
          disagreements.push('failed')
          log(`GATE_UNIT_SHADOW_UNSOUND unit=${id} entry=${traced.entry}`)
        }
        if (traced.would === 'hit' && looked?.matched)
          for (const read of traceDivergence(looked.matched.reads, trace)) {
            divergent += 1
            disagreements.push(`read:${read}`)
            log(`GATE_UNIT_SHADOW_TRACE_DIVERGENCE unit=${id} entry=${traced.entry} read=${read}`)
          }
        const l: Lookup =
          attempt === 'first'
            ? traced
            : { would: 'uncacheable', reason: `retry_attempt:${attempt}` }
        // A fresh unit (Bedrock: kernel test, uncommitted kernel read, ...) is never cached.
        const recordable =
          pass && trace.kind === 'clean' && l.would !== 'uncacheable' && l.would !== 'fresh'
        const inherited = prior !== null && prior > 0
        if (recordable && !inherited)
          writeEntry({
            v: ENTRY_VERSION,
            verdict: 'PASS',
            unit: id,
            key: key.digest,
            index,
            toolchain,
            producer,
            harness,
            runtime: trace.runtime,
            reads: trace.reads,
            cpuMs: trace.cpuMs,
            recordedAt: new Date().toISOString(),
          })
        overheadMs += performance.now() - t0
        let extra = ''
        if (prior !== null) {
          extra = ` warm_prior=${prior}`
          const recordRefused = recordable && inherited && l.would !== 'hit'
          warmSamples.push({
            unit: id,
            lookup: l,
            cpuMs: trace.cpuMs,
            recordRefused,
            disagreements,
          })
        }
        if (l.would === 'fresh' && l.reason.startsWith(KERNEL_READ_REASON)) kernelStats.fresh += 1
        const kernelHit =
          l.would === 'hit' && looked?.matched ? kernelReads(h.kernel, looked.matched.reads) : null
        if (kernelHit?.kind === 'blob_eq') {
          kernelStats.blobEqHit += 1
          extra += ` kernel_blob_eq=${kernelHit.reads.length}`
        }
        emit(id, l, trace.cpuMs, wallMs, extra)
        return l
      },
    }
  }
  return {
    begin: spec => timed(() => run(prepare(spec), null)),
    beginWarm: (spec, prior) => timed(() => run(prepare(spec), prior)),
    startTestUnit(spec, attempt) {
      return timed((): GateUnitStart => {
        const p = prepare(spec)
        const m = p.looked?.matched
        const producer = m?.producer
        // Only a coordinator-seeded replica entry of a dispatched gate may skip a unit: this host's own PASS is
        // unsigned (any local run could have written it), so it stays a shadow would-hit that still runs.
        const enforced = mode === 'enforce' && attempt === 'first' && p.looked?.seeded === true
        if (!enforced || p.pre.would !== 'hit' || !m || producer?.kind !== 'dispatched')
          return { kind: 'run', unit: run(p, null) }
        skipped += 1
        samples.push({ would: 'hit', wallMs: 0 })
        const by = `${producer.role}/${producer.runId}`
        log(enforcedHitLine(p.id, { entry: p.pre.entry, producer: by, cpuMsSaved: m.cpuMs }))
        return { kind: 'skip', entry: p.pre.entry }
      })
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
      const warm = warmReportLine(warmSamples)
      return (
        `GATE_UNIT_SHADOW_SUMMARY lane=${o.lane} role=${role} units=${samples.length} hit=${count('hit')} ` +
        `skipped=${skipped} mode=${mode} ` +
        `miss=${count('miss')} fresh=${count('fresh')} uncacheable=${count('uncacheable')} unsound=${unsound} ` +
        `divergent=${divergent} kernel_fresh=${kernelStats.fresh} ` +
        `kernel_blob_eq_hit=${kernelStats.blobEqHit} hit_wall_ms=${Math.round(hitMs)} ` +
        `overhead_ms=${Math.round(overheadMs)} delta_s=${deltaS} p50_delta_s=${median(runs.map(r => r.deltaS))} ` +
        `runs=${runs.length}${cut}${warm === null ? '' : `\n${warm}`}`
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

const isBaseFlag = (a: string): boolean => a === '--base' || a.startsWith('--base=')

const SHADOW_PREFIX = 'GATE_UNIT_SHADOW unit='
const HIT_MARK = ' would=hit reason=entry:'

/** One `GATE_UNIT_SHADOW` line. */
export function shadowLine(id: string, l: Lookup, cpuMs: number, extra = ''): string {
  const reason = l.would === 'hit' ? `entry:${l.entry.slice(0, 12)}` : l.reason
  return `${SHADOW_PREFIX}${id} would=${l.would} reason=${reason} cpu_ms=${cpuMs}${extra}`
}

function latchedMiss(reason: string): Scored {
  return {
    lookup: { would: 'miss', reason: `consult_latched:${reason}` },
    matched: null,
    seeded: false,
  }
}

function bedrockFresh(spec: GateUnitSpec, id: string, read: BlobReader): Lookup | null {
  const kernelTest = kernelTestUnit(id, read)
  if (kernelTest) return { would: 'fresh', reason: `bedrock:kernel_test:${kernelTest}` }
  const text = [spec.name, ...spec.argv, ...spec.runs].join('\n')
  const declared = DECLARED_ALWAYS_FRESH.find(d => text.includes(d))
  if (declared) return { would: 'fresh', reason: `bedrock:declared_always_fresh:${declared}` }
  const words = [...spec.argv, ...spec.runs.flatMap(l => l.split(/\s/))]
  if (words.some(isBaseFlag)) return { would: 'fresh', reason: 'bedrock:commit_range:--base' }
  const rangeEnv = COMMIT_RANGE_ENV.find(n => spec.env[n])
  if (rangeEnv) return { would: 'fresh', reason: `bedrock:commit_range:${rangeEnv}` }
  return null
}

/** This host's own entry for `key`; a torn / unreadable file is `unrecognized` (a miss), never a throw. */
function ownEntries(dir: string, key: string): UnitEntry[] | 'unrecognized' {
  const own = join(dir, `${key}.json`)
  if (!existsSync(own)) return []
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(own, 'utf8'))
  } catch {
    return 'unrecognized' // the entry is a miss: its unit re-runs and re-records it
  }
  return isEntry(parsed, key) ? [parsed] : 'unrecognized'
}

interface Scored {
  readonly lookup: Lookup
  /** The entry whose reads all re-derived (the trace-diff falsifier compares the fresh run against it). */
  readonly matched: UnitEntry | null
  /** `matched` is a coordinator-seeded replica record (signed there, shipped in-band), not this host's own PASS. */
  readonly seeded: boolean
}

/**
 * A hit when any candidate's reads all re-derive (its kernel reads first: a changed one is `kernel_blob_changed`);
 * else the first candidate's changed read, or `none`.
 */
function scoreEntries(
  h: HostFacts,
  candidates: readonly UnitEntry[] | 'unrecognized',
  seeded: ReadonlySet<UnitEntry>,
  ctx: UnitCtx,
  none: string,
): Scored {
  if (candidates === 'unrecognized')
    return { lookup: { would: 'miss', reason: 'entry_unrecognized' }, matched: null, seeded: false }
  let changedReason: string | null = null
  for (const c of candidates) {
    let changed: string | null = null
    const k = kernelReads(h.kernel, c.reads)
    if (k.kind === 'blob_eq')
      for (const r of k.reads)
        if (readChanged(h, r, ctx) !== null) {
          changed = `kernel_blob_changed:${r.path}`
          break
        }
    if (changed === null)
      for (const r of c.reads) if ((changed = readChanged(h, r, ctx)) !== null) break
    if (changed === null)
      return { lookup: { would: 'hit', entry: c.key }, matched: c, seeded: seeded.has(c) }
    changedReason ??= changed
  }
  return { lookup: { would: 'miss', reason: changedReason ?? none }, matched: null, seeded: false }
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
): Scored {
  const own = ownEntries(store, key.digest)
  const candidates = own === 'unrecognized' ? [] : [...own]
  let reason = own === 'unrecognized' ? 'entry_unrecognized' : 'no_entry'
  const want = {
    unit: key.unit,
    key: key.digest,
    toolchain: key.toolchain,
    harness: key.harness.digest,
  }
  const replica = lookupReplica(join(store, index), want, log)
  if (replica.kind === 'entries') candidates.push(...replica.entries)
  else if (replica.kind === 'skew' && reason === 'no_entry') reason = replica.reason
  // Lookup-time Bedrock: a candidate with an uncommitted read of this checkout's kernel (its manifest as of now) is
  // never a hit; its committed kernel reads are blob-equality checked in `scoreEntries`.
  for (const c of candidates) {
    const kernel = kernelReads(h.kernel, c.reads)
    if (kernel.kind === 'bedrock')
      return {
        lookup: { would: 'fresh', reason: `${KERNEL_READ_REASON}${kernel.path}` },
        matched: null,
        seeded: false,
      }
  }
  const seeded = new Set(replica.kind === 'entries' ? replica.entries : [])
  return scoreEntries(h, candidates, seeded, ctx, reason)
}

/** Trace-diff falsifier: every read (or taint) of the fresh run that the would-hit entry's stored trace lacks. */
function traceDivergence(stored: readonly Read[], fresh: Trace): string[] {
  if (fresh.kind === 'tainted') return fresh.taints.map(t => `taint:${taintReason(t)}`)
  const known = new Set(stored.map(readIdentity))
  return [...new Set(fresh.reads.map(readIdentity))].filter(r => !known.has(r))
}

/**
 * A finished unit whose run left its process tainted or holding a kernel read: a long-lived (warm) process that ran it
 * hands the taint / kernel read on to every later unit, so it is recycled first.
 */
export function carriesResidue(l: Lookup): boolean {
  return (
    l.would === 'uncacheable' ||
    (l.would === 'fresh' &&
      (l.reason.startsWith(KERNEL_READ_REASON) || l.reason.startsWith('bedrock:kernel_test:')))
  )
}

/** Pre-run bedrock > would-hit > the run's own trace (taint / uncommitted kernel read) > the lookup's miss. */
function classify(h: HostFacts, pre: Lookup, trace: Trace): Lookup {
  if (pre.would === 'fresh' || pre.would === 'hit') return pre
  if (trace.kind === 'tainted')
    return { would: 'uncacheable', reason: taintReason(trace.taints[0]!) }
  const kernel = kernelReads(h.kernel, trace.reads)
  if (kernel.kind === 'bedrock')
    return { would: 'fresh', reason: `${KERNEL_READ_REASON}${kernel.path}` }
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
  const wallMs = performance.now() - t0
  return { status, lookup: unit.finish({ pass: status === 0, wallMs, attempt: 'first' }) }
}

/**
 * In-process gate lanes (`run-static-checks.ts`): under `shadow`, re-run `script` once per unit (each `args` a full
 * argv of this very command) as traced units of one session and return the combined exit status (a real failure
 * outranks an infra / config status); `null` when the cache is off or `env` already belongs to a traced unit of this
 * checkout (one of these very units, whose root is this cwd; the caller then runs normally). A runner of another
 * checkout under an outer unit (a test driving a fixture's static lane) opens its own nested session.
 */
export function runGateUnitShadowed(o: {
  readonly lane: string
  readonly script: string
  readonly units: readonly { readonly args: readonly string[]; readonly runs: readonly string[] }[]
  readonly env: NodeJS.ProcessEnv
  readonly inputs: readonly string[]
  readonly tempRoots: readonly string[]
  readonly log: (line: string) => void
}): number | null {
  // The tracer keys an unrooted unit by its cwd (`test-import-trace.mts` installUnitTrace).
  if (
    o.env[UNIT_TRACE_DIR_ENV] &&
    resolve(o.env[UNIT_ROOT_ENV] ?? process.cwd()) === resolve(process.cwd())
  )
    return null
  const session = openGateUnitSession({
    lane: o.lane,
    root: process.cwd(),
    jobs: 1,
    env: o.env,
    log: o.log,
  })
  if (session === null) return null
  const tempRoots = o.tempRoots.map(r => resolve(r))
  const statuses = o.units.map(u => {
    const unit = session.begin({
      name: u.args.join(' ') || '-',
      argv: u.args,
      env: o.env,
      tempRoots,
      inputs: o.inputs,
      runs: u.runs,
    })
    return runTracedUnit(unit, {
      tracer: UNIT_TRACER_HREF,
      execArgv: process.execArgv,
      script: o.script,
      args: u.args,
      cwd: process.cwd(),
      env: o.env,
    }).status
  })
  o.log(session.summary())
  return statuses.includes(1) ? 1 : (statuses.find(s => s !== 0) ?? 0)
}

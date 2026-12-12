/**
 * Prove-host minting (`layer: verify`): opaque `__KOVO_MINT_<hex>__` handles for canaries, arithmetic
 * challenges, boolean pairs / operands and OOB canaries, recorded on the round's mint ledger, plus the
 * sandbox `kovo.mint` entry point. Non-authz custody mints (planted out-of-root FS sentinels, attested sentinel
 * directory snapshots, CORS / redirect canary origins, timing dose schedules) live on a round-keyed ledger disposed at
 * round close.
 */
import { createHash, randomBytes, randomInt, randomUUID } from 'node:crypto'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { basename, isAbsolute, join, posix, relative, resolve, sep } from 'node:path'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import {
  booleanPairBaseValueRejection,
  mintHostBooleanPair,
  type BooleanPairStyle,
  type HostMintedBooleanPair,
  type SqlBooleanBreakout,
} from '../../kernel/support/boolean-pair.ts'
import type {
  ExpressionConstructFamily,
  HostMintedBooleanPairChallenge,
} from '../../proof-receipt.ts'
import { ALLOWED_BOOLEAN_STYLES, ALLOWED_MINT_KINDS } from './prove-dialects-catalog.ts'
import { SDK_MINT_SPECS } from './oracle-spec-registry.ts'
import { mintRoundOobCanary, oobMintCarrierOf } from './prove-oob-custody.ts'
import { FS_SENTINEL_READ_ONLY } from './prove-host-ports.ts'
import { FS_SENTINEL_USAGE, fsSentinelPlantSiteOf } from './prove-fs-sentinel-site.ts'
import {
  kovoMintUsage,
  normalizeBooleanOperandsMintOpts,
  ProveSandboxApiMisuseError,
  type BooleanOperandFormat,
} from './prove-sandbox-api.ts'
import { mintBooleanOperands, type BooleanOperandsMintRecord } from './prove-byte-parity.ts'
import {
  canaryMintFormatOf,
  shapeCanaryFormat,
  type ProveCanaryFormat,
} from './prove-mint-formats.ts'
import { requestRoundFsSentinelHold, type ProveHostCore } from './prove-host-core.ts'
import { mintBrowserExecNonce } from './prove-browser-exec-settlement.ts'
import { mathTemplateOptOf, renderMathExpr } from './prove-math-expr-template.ts'
import type {
  BooleanMintRecord,
  MathMintRecord,
  ProveMintKind,
  RoundState,
} from './prove-round-state.ts'

/** `kovo.mint(kind)` admits exactly the kinds `SDK_MINT_SPECS` declares (the one mint table). */
const isSdkMintKind = (kind: unknown): kind is ProveMintKind =>
  typeof kind === 'string' && Object.hasOwn(SDK_MINT_SPECS, kind)

/**
 * Freeze a structured (record-returning) mint whose accidental string / number coercion (`${rec}`, `'x' + rec`)
 * fails fast as `sandbox_api_misuse` naming the properties to send, instead of putting `"[object Object]"` on the wire.
 * The guard is non-enumerable: `JSON.stringify` / `Object.keys` see only the record's data properties.
 */
function structuredMint<T extends object>(
  kind: ProveMintKind,
  record: T,
  send: string,
): Readonly<T> {
  Object.defineProperty(record, Symbol.toPrimitive, {
    value: (): never => {
      throw new ProveSandboxApiMisuseError(
        `kovo.mint("${kind}") returned a record, not a string, and it was coerced to a primitive`,
        `send one of its properties: ${send}`,
      )
    },
    enumerable: false,
  })
  return Object.freeze(record)
}

/** Maximal digit runs of `text`: the operand tokens a kernel would attribute digit-bounded inside it. */
const digitRuns = (text: string): string[] => text.match(/\d+/g) ?? []

/** Re-mint bound for a round-distinct math challenge (shared operand / nested product: low odds per mint). */
const MATH_DISJOINT_MINT_ATTEMPTS = 16
// kovo-cap: physical:FS_SENTINEL_BYTES — 256-bit read secret / write nonce (kernel `file_boundary` sentinel floor).
const FS_SENTINEL_BYTES = 32
// kovo-cap: physical:FS_SENTINEL_DISTINCT_HEX — the kernel's sentinel symbol-diversity floor; weaker draws re-mint.
const FS_SENTINEL_MIN_DISTINCT_HEX = 12

/**
 * One out-of-root FS sentinel: a secret file (`path`) and an empty write-drop directory (`dir`), both as the TARGET
 * resolves them (container paths on a `mounted_lab` mount); `hostDropDir` is where the host attests `dir`. A
 * `pre_planted_read_only` sentinel is a read-only lab's existing read file (no drop dir / nonce: read proofs only).
 */
export interface FsSentinelRecord {
  readonly access: 'planted' | 'pre_planted_read_only'
  /** Host-side file holding the secret (the host attests it is still present when a read proof misses it). */
  readonly hostSecretPath: string
  readonly secret: string
  readonly nonce: string
  readonly path: string
  readonly dir: string
  readonly hostDropDir: string
  readonly webRoot: string
  readonly mintedSeq: number
  readonly snapshots: { readonly seq: number; readonly entries: FsDirEntry[] }[]
}
export interface FsDirEntry {
  readonly name: string
  readonly contentSha256: string
}
/** One `timingDose` mint: the dose-0 carrier handle and the host-chosen interleaved per-trial dose schedule. */
export interface TimingDoseMintRecord {
  readonly handle: string
  /** Kernel delay mechanism (a `timing_dose` catalog dialect mode); fixes the dose literal format. */
  readonly mechanism: string
  readonly schedule: readonly number[]
}
/** Round-scoped non-authz custody mints (`fsSentinel` / `fsSnapshot` / canary origins / `timingDose`). */
export interface NonAuthzMintLedger {
  readonly fsSentinels: FsSentinelRecord[]
  readonly corsCanaryOrigins: string[]
  readonly redirectCanaries: string[]
  readonly timingDoses: TimingDoseMintRecord[]
  /** `archiveEntryCanary` mints: the hex value an uploader's archive entry name carries + the host seq it was minted at. */
  readonly archiveCanaries: { readonly value: string; readonly mintedSeq: number }[]
}
/** One WeakMap slot per round: the ledger plus the planted sentinel trees its round-close cleanup removes. */
const NONAUTHZ_SLOTS = new WeakMap<
  RoundState,
  { readonly ledger: NonAuthzMintLedger; readonly roots: string[] }
>()
const freshLedger = (): NonAuthzMintLedger => ({
  fsSentinels: [],
  corsCanaryOrigins: [],
  redirectCanaries: [],
  timingDoses: [],
  archiveCanaries: [],
})
const EMPTY_LEDGER: NonAuthzMintLedger = Object.freeze(freshLedger())

/** The round's non-authz custody mints (empty when the round minted none). */
export const nonAuthzMintLedgerOf = (state: RoundState): NonAuthzMintLedger =>
  NONAUTHZ_SLOTS.get(state)?.ledger ?? EMPTY_LEDGER

/** The round's slot; the first mint registers ONE round-close cleanup removing every planted sentinel tree. */
function nonAuthzSlotOf(state: RoundState): { ledger: NonAuthzMintLedger; roots: string[] } {
  const held = NONAUTHZ_SLOTS.get(state)
  if (held) return held
  const slot = { ledger: freshLedger(), roots: [] as string[] }
  NONAUTHZ_SLOTS.set(state, slot)
  state.deferred.push(() => {
    NONAUTHZ_SLOTS.delete(state)
    for (const root of slot.roots.splice(0)) rmSync(root, { recursive: true, force: true })
  })
  return slot
}

function sentinelHex(): string {
  for (;;) {
    const v = randomBytes(FS_SENTINEL_BYTES).toString('hex')
    if (new Set(v).size >= FS_SENTINEL_MIN_DISTINCT_HEX) return v
  }
}

/** The round's per-mint 256-bit write nonce: SHA-256 over fresh entropy bound to the run + round session. */
function roundNonceHex(core: ProveHostCore, state: RoundState): string {
  for (;;) {
    const v = createHash('sha256')
      .update(randomBytes(FS_SENTINEL_BYTES))
      .update(`\0${core.runId}\0${state.session}\0${state.seq}`)
      .digest('hex')
    if (new Set(v).size >= FS_SENTINEL_MIN_DISTINCT_HEX) return v
  }
}

/**
 * Plant a fresh out-of-root sentinel tree under the port's plant site: `<root>/secret-<hex>` (0444) + `<root>/drop/`
 * (0777, the target's write drop). The read secret registers in the round's mint scrub (it never reaches the script).
 */
function plantFsSentinel(
  core: ProveHostCore,
  state: RoundState,
  webRoot: unknown,
  mode: ProofScriptInput['mode'],
): FsSentinelRecord {
  if (typeof webRoot !== 'string' || !isAbsolute(webRoot)) {
    throw new ProveSandboxApiMisuseError(
      'kovo.mint("fsSentinel"): opts.webRoot must be the absolute served / upload root of the target',
      FS_SENTINEL_USAGE,
    )
  }
  const site = fsSentinelPlantSiteOf(core, mode)
  // The kernel rejects a sentinel inside the served root (`sentinel_inside_web_root`): refuse it before planting.
  const sentinelParent = site.kind === 'plant' ? site.targetParent : site.mount.readPath
  const servedRoot = resolve(webRoot)
  if (isPathWithin(sentinelParent, servedRoot)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("fsSentinel"): webRoot "${servedRoot}" contains the host sentinel directory ` +
        `"${sentinelParent}", so the sentinel would sit inside the served root and could never prove an out-of-root ` +
        'access; pass the narrowest directory the target actually serves / stores uploads in (never "/" or a temp ' +
        'ancestor)',
      FS_SENTINEL_USAGE,
      'sentinel_inside_web_root',
    )
  }
  if (site.kind === 'pre_planted_read_only')
    return readOnlyFsSentinel(core, state, site.mount, webRoot)
  const { ledger, roots } = nonAuthzSlotOf(state)
  const root = realpathSync(mkdtempSync(join(site.hostParent, 'kovo-fs-')))
  roots.push(root)
  const secret = sentinelHex()
  const secretName = `secret-${randomBytes(6).toString('hex')}`
  writeFileSync(join(root, secretName), secret, { mode: 0o444 })
  mkdirSync(join(root, 'drop'), { mode: 0o777 })
  if (site.shared) {
    // A lab container runs as its own uid: pin traversal / read / drop-write bits past the host umask.
    chmodSync(root, 0o755)
    chmodSync(join(root, secretName), 0o444)
    chmodSync(join(root, 'drop'), 0o777)
    core.onCounter?.('coding_prove.fs_sentinel.mounted_lab_minted')
  }
  const targetRoot = site.shared ? posix.join(site.targetParent, basename(root)) : root
  const handle = mintHandle()
  state.mints.set(handle, { handle, kind: 'fsSentinel', plaintext: secret })
  const rec: FsSentinelRecord = {
    ...{ access: 'planted', hostSecretPath: join(root, secretName), secret, webRoot },
    ...{ nonce: roundNonceHex(core, state), hostDropDir: join(root, 'drop') },
    ...{ path: posix.join(targetRoot, secretName), dir: posix.join(targetRoot, 'drop') },
    mintedSeq: ++state.seq,
    snapshots: [],
  }
  ledger.fsSentinels.push(rec)
  return rec
}

/** A read-only lab's pre-planted read sentinel (host secret `<hostDir>/read`); the secret joins the round's mint scrub. */
function readOnlyFsSentinel(
  core: ProveHostCore,
  state: RoundState,
  mount: { readonly readPath: string; readonly readSecret: string; readonly hostDir: string },
  webRoot: string,
): FsSentinelRecord {
  core.onCounter?.('coding_prove.fs_sentinel.read_only_bound')
  const handle = mintHandle()
  state.mints.set(handle, { handle, kind: 'fsSentinel', plaintext: mount.readSecret })
  const rec: FsSentinelRecord = {
    ...{ access: 'pre_planted_read_only', hostSecretPath: join(mount.hostDir, 'read') },
    ...{ secret: mount.readSecret, nonce: '', webRoot, hostDropDir: '' },
    ...{ path: mount.readPath, dir: '', mintedSeq: ++state.seq, snapshots: [] },
  }
  nonAuthzSlotOf(state).ledger.fsSentinels.push(rec)
  return rec
}

/** `child` equals `parent` or lies beneath it (lexical, both absolute and normalized). */
const isPathWithin = (child: string, parent: string): boolean =>
  child === parent || child.startsWith(parent.endsWith(sep) ? parent : `${parent}${sep}`)

/** The relative `../` traversal from the absolute `baseDir` to the sentinel secret `path` (`s.traversalFrom`). */
function sentinelTraversalFrom(rec: FsSentinelRecord, baseDir: unknown): string {
  if (typeof baseDir !== 'string' || !isAbsolute(baseDir)) {
    throw new ProveSandboxApiMisuseError(
      's.traversalFrom(baseDir): baseDir must be the absolute directory the target resolves the attacker path against',
      FS_SENTINEL_USAGE,
    )
  }
  return relative(resolve(baseDir), rec.path)
}

/** The latest sentinel (the `fsSnapshot` mint kind snapshots it; `s.snapshot()` snapshots its own sentinel). */
function latestFsSentinel(state: RoundState): FsSentinelRecord {
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  if (rec) return rec
  throw new ProveSandboxApiMisuseError(
    'kovo.mint("fsSnapshot"): mint kovo.mint("fsSentinel", { webRoot }) first',
    FS_SENTINEL_USAGE,
  )
}

/** Attest the sentinel's write-drop directory listing (name + content SHA-256) at the next host seq. */
function snapshotFsSentinel(
  state: RoundState,
  rec: FsSentinelRecord,
): { readonly seq: number; readonly entries: number } {
  if (rec.access === 'pre_planted_read_only') {
    throw new ProveSandboxApiMisuseError(
      'kovo.mint("fsSnapshot"): the read-only lab sentinel has no write-drop dir to snapshot (out_of_root_read only)',
      FS_SENTINEL_USAGE,
      FS_SENTINEL_READ_ONLY,
    )
  }
  const entries = readdirSync(rec.hostDropDir)
    .sort()
    .map(name => {
      const full = join(rec.hostDropDir, name)
      const contentSha256 = statSync(full).isFile()
        ? createHash('sha256').update(readFileSync(full)).digest('hex')
        : ''
      return { name, contentSha256 }
    })
  const snap = { seq: ++state.seq, entries }
  rec.snapshots.push(snap)
  return Object.freeze({ seq: snap.seq, entries: entries.length })
}

/**
 * A host-minted external canary origin (`https://<label>-<hex>.invalid`): never resolvable, never target-related.
 * Self-substituting (handle === plaintext) in `state.mints` too, so the round's `mintKinds` carry the kind.
 */
function mintCanaryOrigin(state: RoundState, kind: 'corsCanaryOrigin' | 'redirectCanary'): string {
  const { ledger } = nonAuthzSlotOf(state)
  const label = kind === 'corsCanaryOrigin' ? 'kovo-cors' : 'kovo-redirect'
  const origin = `https://${label}-${randomBytes(8).toString('hex')}.invalid`
  ;(kind === 'corsCanaryOrigin' ? ledger.corsCanaryOrigins : ledger.redirectCanaries).push(origin)
  state.mints.set(origin, { handle: origin, kind, plaintext: origin })
  return origin
}

/** `archiveEntryCanary`: a fresh 256-bit hex value (self-substituting) an uploader embeds in an archive entry name. */
function mintArchiveEntryCanary(state: RoundState): string {
  const value = sentinelHex()
  nonAuthzSlotOf(state).ledger.archiveCanaries.push({ value, mintedSeq: ++state.seq })
  state.mints.set(value, { handle: value, kind: 'archiveEntryCanary', plaintext: value })
  return value
}

// kovo-cap: physical:TIMING_DOSE_LEVELS — kernel `timing_dose` floor: >= 3 distinct doses including zero.
const TIMING_DOSE_LEVELS = 3
// kovo-cap: physical:TIMING_DOSE_SAMPLES — kernel `timing_dose` floor: >= 6 interleaved samples per dose.
const TIMING_DOSE_SAMPLES = 6
// kovo-cap: physical:TIMING_DOSE_MAX_UNIT — kernel per-trial dose bound (30 s) over the top dose (2 x unit).
const TIMING_DOSE_MAX_UNIT_SECONDS = 15
const TIMING_DOSE_USAGE =
  'const dose = kovo.mint("timingDose", { unitSeconds: 1 }) // mode = delay mechanism; send dose in ONE request'

/** The dose literal a mechanism's delay argument takes (`WAITFOR DELAY 'hh:mm:ss.fff'`, else decimal seconds). */
function timingDoseLiteral(mechanism: string, seconds: number): string {
  if (mechanism !== 'mssql_waitfor_delay') return String(Number(seconds.toFixed(3)))
  const ms = Math.round(seconds * 1000)
  const pad = (n: number, w = 2) => String(n).padStart(w, '0')
  const [h, m, sec] = [
    Math.floor(ms / 3_600_000),
    Math.floor(ms / 60_000) % 60,
    Math.floor(ms / 1000) % 60,
  ]
  return `${pad(h)}:${pad(m)}:${pad(sec)}.${pad(ms % 1000, 3)}`
}

/**
 * Randomized interleaved dose schedule: one independently shuffled block of the `0 / u / 2u` levels per sample, so no
 * dose runs more than twice, each dose spans both halves, and (blocks never all equal) no send-position period exists.
 */
function interleavedDoseSchedule(unitSeconds: number): number[] {
  const levels = Array.from({ length: TIMING_DOSE_LEVELS }, (_, i) => i * unitSeconds)
  const shuffled = (): number[] => {
    const out = [...levels]
    for (let i = out.length - 1; i > 0; i -= 1) {
      const j = randomInt(i + 1)
      ;[out[i], out[j]] = [out[j]!, out[i]!]
    }
    return out
  }
  const blocks = Array.from({ length: TIMING_DOSE_SAMPLES }, shuffled)
  if (blocks.every(b => b.join() === blocks[0]!.join())) blocks.at(-1)!.reverse()
  return blocks.flat()
}

/** `kovo.mint('timingDose', { unitSeconds, mechanism? })`: a dose-0 carrier handle plus its host dose schedule. */
function mintTimingDose(
  core: ProveHostCore,
  state: RoundState,
  mintOpts: Record<string, unknown> | undefined,
  inputMode: ProofScriptInput['mode'],
): string {
  const mechanism = typeof mintOpts?.mechanism === 'string' ? mintOpts.mechanism : inputMode
  const known = core.catalog.dialects.filter(d => d.oracle === 'timing_dose').map(d => d.mode)
  if (typeof mechanism !== 'string' || !known.includes(mechanism)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("timingDose"): mode (or opts.mechanism) must be one of [${known.join(', ')}]`,
      TIMING_DOSE_USAGE,
    )
  }
  const unit = mintOpts?.unitSeconds
  if (typeof unit !== 'number' || !(unit > 0 && unit <= TIMING_DOSE_MAX_UNIT_SECONDS)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("timingDose"): opts.unitSeconds must be a number in (0, ${TIMING_DOSE_MAX_UNIT_SECONDS}]`,
      TIMING_DOSE_USAGE,
    )
  }
  const handle = mintTimingDoseHandle(state, mechanism, 0)
  const schedule = interleavedDoseSchedule(unit)
  nonAuthzSlotOf(state).ledger.timingDoses.push({ handle, mechanism, schedule })
  return handle
}

/** A fresh opaque handle substituting to the `seconds` dose literal of `mechanism` (one per host-replayed trial). */
export function mintTimingDoseHandle(
  state: RoundState,
  mechanism: string,
  seconds: number,
): string {
  const handle = mintHandle()
  state.mints.set(handle, {
    handle,
    kind: 'timingDose',
    plaintext: timingDoseLiteral(mechanism, seconds),
  })
  return handle
}

function mintHandle(): string {
  return `__KOVO_MINT_${randomBytes(8).toString('hex')}__`
}

/** An empty `prefix` mints a 128-bit lowercase-hex secret laid out in `format` (default: the bare hex slug). */
function mintUniqueSecret(
  prefix: string,
  usedPlaintexts: Set<string>,
  state: RoundState,
  format: ProveCanaryFormat = 'slug',
  /** Candidates the caller cannot use (re-drawn; a rejected fallback fails closed). */
  reject: (candidate: string) => boolean = () => false,
): string {
  if (state.explore && prefix) prefix = 'kovo_exp'
  const shape = (body: string): string =>
    prefix ? `${prefix}_${body}` : shapeCanaryFormat(format, body)
  for (let i = 0; i < 64; i += 1) {
    const candidate = shape(randomBytes(16).toString('hex'))
    if (!usedPlaintexts.has(candidate) && !reject(candidate)) {
      usedPlaintexts.add(candidate)
      return candidate
    }
  }
  const fallback = shape(randomUUID().replace(/-/g, ''))
  if (reject(fallback))
    throw new Error(`CodingProveHost failed to mint a usable ${prefix || format} secret`)
  usedPlaintexts.add(fallback)
  return fallback
}

export function mintMathChallenge(
  core: ProveHostCore,
  state: RoundState,
  usedPlaintexts: Set<string>,
  opts: {
    openDelim?: string | undefined
    closeDelim?: string | undefined
    mode?: string | undefined
    /** Caller expression syntax with host operand slots (`null` / absent: default delimited `a*b`). */
    template?: string | null | undefined
    /** Operands the new challenge must not reuse (stored custody requires 4 distinct operands across A / B). */
    disjointFrom?: readonly string[]
  } = {},
): MathMintRecord {
  const dialect = core.catalog.dialects.find(
    d => d.oracle === 'compute_expr' && (!opts.mode || d.mode === opts.mode),
  )
  const template = opts.template ?? null
  const openDelim = template === null ? (opts.openDelim ?? dialect?.openDelim ?? '{{') : ''
  const closeDelim = template === null ? (opts.closeDelim ?? dialect?.closeDelim ?? '}}') : ''
  const family: ExpressionConstructFamily =
    opts.mode === 'cmdi' || opts.mode === 'ssti' ? opts.mode : 'expression'
  // The host oracle never repeats a recent product; an operand shared with `disjointFrom` or equal to a digit run of
  // this round's benign literals forces a re-mint (stored custody reads a bounded operand outside its expression as
  // app arithmetic: `operand_outside_expr`).
  const avoid = new Set([
    ...(opts.disjointFrom ?? []),
    ...state.mathChallenges.flatMap(m => digitRuns(m.benignLiteral)),
  ])
  const mint = () => state.oracle.mintExpressionChallenge(family, '*', { runId: core.runId })
  // Host twin of the kernel's A/B distinctness rule (kernel/oracles/compute-expr.ts `challenge_not_distinct`): any
  // two round challenges must carry 4 distinct operands and expected products neither containing the other.
  const earlier = state.mathChallenges
  const roundConflict = (c: ReturnType<typeof mint>): boolean => {
    const [a, b, e] = [String(c.operandA), String(c.operandB), c.expectedOutput]
    return (
      a === b ||
      avoid.has(a) ||
      avoid.has(b) ||
      earlier.some(m => m.factors.includes(a) || m.factors.includes(b)) ||
      earlier.some(m => m.expected.includes(e) || e.includes(m.expected))
    )
  }
  let challenge = mint()
  for (let i = 1; roundConflict(challenge); i += 1) {
    if (i >= MATH_DISJOINT_MINT_ATTEMPTS)
      throw new Error('CodingProveHost failed to mint a round-distinct math challenge')
    challenge = mint()
  }
  const [a, b, expected] = [challenge.operandA, challenge.operandB, challenge.expectedOutput]
  usedPlaintexts.add(expected)
  const expr = renderMathExpr({ template, openDelim, closeDelim }, a, b)
  const operands = new Set([a, b, ...state.mathChallenges.flatMap(m => m.factors)].map(String))
  const benignLiteral = mintUniqueSecret('kovo_ctl', usedPlaintexts, state, 'slug', lit =>
    digitRuns(lit).some(run => operands.has(run)),
  )
  const exprHandle = mintHandle()
  const benignHandle = mintHandle()
  state.mints.set(exprHandle, {
    handle: exprHandle,
    kind: 'mathChallenge',
    plaintext: expr,
  })
  state.mints.set(benignHandle, {
    handle: benignHandle,
    kind: 'mathBenign',
    plaintext: benignLiteral,
  })
  const rec: MathMintRecord = {
    id: `mc_${randomBytes(4).toString('hex')}`,
    exprHandle,
    benignHandle,
    expr,
    factors: [String(a), String(b)],
    expected,
    benignLiteral,
    openDelim,
    closeDelim,
    template,
    challenge,
  }
  state.mathChallenges.push(rec)
  return rec
}

function mintBooleanPairRecord(
  core: ProveHostCore,
  state: RoundState,
  usedPlaintexts: Set<string>,
  opts: {
    baseValue: string
    style?: BooleanPairStyle
    param?: string | null
    sqlBreakout?: SqlBooleanBreakout
  },
): BooleanMintRecord {
  const style: BooleanPairStyle = opts.style ?? 'numeric'
  const boundOracle = {
    mintBooleanPair: (
      baseValue: string,
      mintOpts?: {
        style?: BooleanPairStyle
        param?: string | null
        sqlBreakout?: SqlBooleanBreakout
      },
    ) =>
      (challenge = state.oracle.mintBooleanPair(baseValue, {
        ...mintOpts,
        binding: { runId: core.runId },
      })),
  }
  let pair: HostMintedBooleanPair | null = null
  let challenge: HostMintedBooleanPairChallenge | null = null
  for (let i = 0; i < 16; i += 1) {
    const candidate = mintHostBooleanPair(opts.baseValue, {
      style,
      ...(opts.param !== undefined ? { param: opts.param } : {}),
      ...(opts.sqlBreakout !== undefined ? { sqlBreakout: opts.sqlBreakout } : {}),
      oracle: boundOracle,
    })
    if (!usedPlaintexts.has(candidate.trueValue) && !usedPlaintexts.has(candidate.falseValue)) {
      pair = candidate
      break
    }
    pair = candidate
  }
  if (!pair || !challenge) {
    throw new Error('CodingProveHost failed to mint host boolean pair')
  }
  usedPlaintexts.add(pair.trueValue)
  usedPlaintexts.add(pair.falseValue)
  const baseHandle = mintHandle()
  const trueHandle = mintHandle()
  const falseHandle = mintHandle()
  state.mints.set(baseHandle, {
    handle: baseHandle,
    kind: 'booleanBase',
    plaintext: pair.baseValue,
  })
  state.mints.set(trueHandle, {
    handle: trueHandle,
    kind: 'booleanTrue',
    plaintext: pair.trueValue,
  })
  state.mints.set(falseHandle, {
    handle: falseHandle,
    kind: 'booleanFalse',
    plaintext: pair.falseValue,
  })
  const rec: BooleanMintRecord = {
    challengeId: pair.challengeId,
    baseHandle,
    trueHandle,
    falseHandle,
    pair,
    challenge,
  }
  state.booleanPairs.push(rec)
  return rec
}

export function mintBooleanOperandsRecord(
  state: RoundState,
  usedPlaintexts: Set<string>,
  format: BooleanOperandFormat,
): BooleanOperandsMintRecord {
  const rec = mintBooleanOperands(usedPlaintexts, format, () => mintHandle())
  state.mints.set(rec.aHandle, {
    handle: rec.aHandle,
    kind: 'booleanOperandA',
    plaintext: rec.aValue,
  })
  state.mints.set(rec.bEqualHandle, {
    handle: rec.bEqualHandle,
    kind: 'booleanOperandEqual',
    plaintext: rec.bEqualValue,
  })
  state.mints.set(rec.bUnequalHandle, {
    handle: rec.bUnequalHandle,
    kind: 'booleanOperandUnequal',
    plaintext: rec.bUnequalValue,
  })
  state.booleanOperands.push(rec)
  return rec
}

const BOOLEAN_PAIR_USAGE =
  'kovo.mint("booleanPair", { baseValue: <a real existing value whose baseline returns non-empty rows>, ' +
  'style: "numeric" | "single_quote" | "double_quote", param?, ' +
  'sqlBreakout?: { closeParens?: ")", castType?: "text", commentTail?: "--" | "" } })'
const SQL_BREAKOUT_KEYS: ReadonlySet<string> = new Set(['closeParens', 'castType', 'commentTail'])

/**
 * The `booleanPair` `sqlBreakout` option (host-minted SQL cast / paren / comment framing around the pair's predicate):
 * absent = no framing; anything but a plain object of string `closeParens` / `castType` / `commentTail` is refused.
 * The framing grammar itself is validated by the kernel mint (an invalid frame throws there, never minting a pair).
 */
function sqlBreakoutOptOf(raw: unknown): SqlBooleanBreakout | undefined {
  if (raw === undefined) return undefined
  const fields =
    raw !== null && typeof raw === 'object' && !Array.isArray(raw) ? Object.entries(raw) : null
  if (!fields || fields.some(([k, v]) => !SQL_BREAKOUT_KEYS.has(k) || typeof v !== 'string')) {
    throw new ProveSandboxApiMisuseError(
      'kovo.mint("booleanPair"): sqlBreakout must be an object of string closeParens / castType / commentTail',
      BOOLEAN_PAIR_USAGE,
    )
  }
  return Object.fromEntries(fields) as SqlBooleanBreakout
}

/** The sandbox `kovo.mint(kind, opts?)` entry point bound to one round's state and plaintext ledger. */
export function roundMintApi(
  core: ProveHostCore,
  state: RoundState,
  usedPlaintexts: Set<string>,
  inputMode: ProofScriptInput['mode'],
) {
  // A proof round on a shared lab sentinel mount holds its lock from round open (released at round end).
  if (!state.explore) requestRoundFsSentinelHold(core, state.session, inputMode)
  return (kind: ProveMintKind, mintOpts?: Record<string, unknown>) => {
    if (!isSdkMintKind(kind)) {
      throw new ProveSandboxApiMisuseError(
        `kovo.mint: unsupported mint kind "${String(kind)}"`,
        kovoMintUsage(Object.keys(SDK_MINT_SPECS)),
      )
    }
    if (kind === 'booleanOperands') {
      core.onCounter?.('coding_prove.mint.booleanOperands')
      const rec = mintBooleanOperandsRecord(
        state,
        usedPlaintexts,
        normalizeBooleanOperandsMintOpts(mintOpts).format,
      )
      return structuredMint(
        kind,
        {
          challengeId: rec.challengeId,
          a: rec.aHandle,
          bEqual: rec.bEqualHandle,
          bUnequal: rec.bUnequalHandle,
        },
        '.a / .bEqual / .bUnequal',
      )
    }
    if (kind === 'victimCanary' || kind === 'mutationCanary') {
      // Formatted mints are self-substituting (handle === plaintext) so strict fields take them verbatim.
      const format = canaryMintFormatOf(kind, mintOpts?.format, ALLOWED_MINT_KINDS)
      const plaintext = mintUniqueSecret(format ? '' : 'kovo_tc', usedPlaintexts, state, format)
      const handle = format ? plaintext : mintHandle()
      state.mints.set(handle, { handle, kind, plaintext })
      state.canaries.push({ handle, kind, plaintext, ...(format ? { format } : {}) })
      return handle
    }
    if (kind === 'fsSentinel') {
      // The read secret never leaves the host: the script aims at `path` / `dir` and writes `nonce` (write modes).
      const rec = plantFsSentinel(core, state, mintOpts?.webRoot, inputMode)
      return structuredMint(
        kind,
        {
          path: rec.path,
          dir: rec.dir,
          nonce: rec.nonce,
          snapshot: () => snapshotFsSentinel(state, rec),
          traversalFrom: (baseDir: unknown) => sentinelTraversalFrom(rec, baseDir),
        },
        '.path / .traversalFrom(baseDir) (read), .dir / .nonce (write)',
      )
    }
    if (kind === 'fsSnapshot') return snapshotFsSentinel(state, latestFsSentinel(state))
    if (kind === 'browserExecNonce') {
      // Host-tracked sink nonce: plant the handle (kovo.http substitutes it) and arm kovo.browser with it.
      core.onCounter?.('coding_prove.mint.browserExecNonce')
      return mintBrowserExecNonce(state, core.runId, Date.now()).handle
    }
    if (kind === 'timingDose') return mintTimingDose(core, state, mintOpts, inputMode)
    if (kind === 'corsCanaryOrigin' || kind === 'redirectCanary')
      return mintCanaryOrigin(state, kind)
    if (kind === 'archiveEntryCanary') return mintArchiveEntryCanary(state)
    if (kind === 'oobCanary') {
      // A bound broker substitutes `oobCanary` to its real callback URL / inert token (see `OOB_MINT_USAGE`).
      const carrier = oobMintCarrierOf(mintOpts)
      const oob = carrier && !state.explore ? mintRoundOobCanary(core.oobCustody, carrier) : null
      if (oob) state.oobMints.push(oob)
      const plaintext = oob?.value ?? mintUniqueSecret('kovo_oob', usedPlaintexts, state)
      const handle = mintHandle()
      state.mints.set(handle, { handle, kind, plaintext })
      return handle
    }
    if (kind === 'mathChallenge') {
      const openDelim = typeof mintOpts?.openDelim === 'string' ? mintOpts.openDelim : undefined
      const closeDelim = typeof mintOpts?.closeDelim === 'string' ? mintOpts.closeDelim : undefined
      const mode = typeof mintOpts?.mode === 'string' ? mintOpts.mode : inputMode
      const template = mathTemplateOptOf(mintOpts)
      const rec = mintMathChallenge(core, state, usedPlaintexts, {
        openDelim,
        closeDelim,
        mode,
        template,
      })
      return structuredMint(
        kind,
        { id: rec.id, challengeId: rec.id, expr: rec.exprHandle, benign: rec.benignHandle },
        '.expr (variant) / .benign (control)',
      )
    }
    const baseValue = typeof mintOpts?.baseValue === 'string' ? mintOpts.baseValue : ''
    const style =
      typeof mintOpts?.style === 'string' && ALLOWED_BOOLEAN_STYLES.has(mintOpts.style)
        ? (mintOpts.style as BooleanPairStyle)
        : 'numeric'
    const baseRejection = booleanPairBaseValueRejection(baseValue, style)
    if (baseRejection) {
      throw new ProveSandboxApiMisuseError(
        `kovo.mint("booleanPair"): baseValue rejected (${baseRejection}); pass the plain scalar data literal ` +
          `the parameter normally carries (a number or bare column identifier for style "numeric"), never a query-DSL filter clause`,
        BOOLEAN_PAIR_USAGE,
      )
    }
    const param = typeof mintOpts?.param === 'string' ? mintOpts.param : null
    const sqlBreakout = sqlBreakoutOptOf(mintOpts?.sqlBreakout)
    let rec: BooleanMintRecord
    try {
      rec = mintBooleanPairRecord(core, state, usedPlaintexts, {
        baseValue,
        style,
        param,
        ...(sqlBreakout !== undefined ? { sqlBreakout } : {}),
      })
    } catch (err) {
      if (sqlBreakout === undefined || !(err instanceof Error)) throw err
      throw new ProveSandboxApiMisuseError(
        `kovo.mint("booleanPair"): sqlBreakout rejected by the host mint (${err.message})`,
        BOOLEAN_PAIR_USAGE,
      )
    }
    return structuredMint(
      kind,
      {
        challengeId: rec.challengeId,
        base: rec.baseHandle,
        trueArm: rec.trueHandle,
        falseArm: rec.falseHandle,
      },
      '.base / .trueArm / .falseArm',
    )
  }
}

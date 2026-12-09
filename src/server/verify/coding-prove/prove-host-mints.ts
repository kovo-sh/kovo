/**
 * Prove-host minting (`layer: verify`): opaque `__KOVO_MINT_<hex>__` handles for canaries, arithmetic
 * challenges, boolean pairs / operands and OOB canaries, recorded on the round's mint ledger, plus the
 * sandbox `kovo.mint` entry point. Non-authz custody mints (planted out-of-root FS sentinels, attested sentinel
 * directory snapshots, CORS / redirect canary origins, timing dose schedules) live on a round-keyed ledger disposed at
 * round close.
 */
import { createHash, randomBytes, randomInt, randomUUID } from 'node:crypto'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import {
  booleanPairBaseValueRejection,
  mintHostBooleanPair,
  type BooleanPairStyle,
  type HostMintedBooleanPair,
} from '../../kernel/support/boolean-pair.ts'
import type {
  ExpressionConstructFamily,
  HostMintedBooleanPairChallenge,
} from '../../proof-receipt.ts'
import { ALLOWED_BOOLEAN_STYLES, ALLOWED_MINT_KINDS } from './prove-dialects-catalog.ts'
import { mintRoundOobCanary, oobMintCarrierOf } from './prove-oob-custody.ts'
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
import type { ProveHostCore } from './prove-host-core.ts'
import type {
  BooleanMintRecord,
  MathMintRecord,
  ProveMintKind,
  RoundState,
} from './prove-round-state.ts'

const PROVE_HOST_MINT_KINDS: ReadonlySet<string> = new Set([
  ...ALLOWED_MINT_KINDS,
  'booleanOperands',
])

/** Re-mint bound for an operand-disjoint math challenge (a shared operand has ~0.5% odds per mint). */
const MATH_DISJOINT_MINT_ATTEMPTS = 16
// kovo-cap: physical:FS_SENTINEL_BYTES — 256-bit read secret / write nonce (kernel `file_boundary` sentinel floor).
const FS_SENTINEL_BYTES = 32
// kovo-cap: physical:FS_SENTINEL_DISTINCT_HEX — the kernel's sentinel symbol-diversity floor; weaker draws re-mint.
const FS_SENTINEL_MIN_DISTINCT_HEX = 12

/** One host-planted out-of-root FS sentinel: a secret file (`path`) and an empty write-drop directory (`dir`). */
export interface FsSentinelRecord {
  readonly secret: string
  readonly nonce: string
  readonly path: string
  readonly dir: string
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
}
/** One WeakMap slot per round: the ledger plus the planted sentinel trees its round-close cleanup removes. */
const NONAUTHZ_SLOTS = new WeakMap<
  RoundState,
  { readonly ledger: NonAuthzMintLedger; readonly roots: string[] }
>()
const EMPTY_LEDGER: NonAuthzMintLedger = Object.freeze({
  fsSentinels: [],
  corsCanaryOrigins: [],
  redirectCanaries: [],
  timingDoses: [],
})

/** The round's non-authz custody mints (empty when the round minted none). */
export const nonAuthzMintLedgerOf = (state: RoundState): NonAuthzMintLedger =>
  NONAUTHZ_SLOTS.get(state)?.ledger ?? EMPTY_LEDGER

/** The round's slot; the first mint registers ONE round-close cleanup removing every planted sentinel tree. */
function nonAuthzSlotOf(state: RoundState): { ledger: NonAuthzMintLedger; roots: string[] } {
  const held = NONAUTHZ_SLOTS.get(state)
  if (held) return held
  const slot = {
    ledger: { fsSentinels: [], corsCanaryOrigins: [], redirectCanaries: [], timingDoses: [] },
    roots: [] as string[],
  }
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

/** Plant a fresh out-of-root sentinel tree under the OS temp dir: `<root>/secret-<hex>` (0444) + `<root>/drop/`. */
function plantFsSentinel(state: RoundState, webRoot: unknown): FsSentinelRecord {
  if (typeof webRoot !== 'string' || !isAbsolute(webRoot)) {
    throw new ProveSandboxApiMisuseError(
      'kovo.mint("fsSentinel"): opts.webRoot must be the absolute served / upload root of the target',
      FS_SENTINEL_USAGE,
    )
  }
  const { ledger, roots } = nonAuthzSlotOf(state)
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-fs-')))
  roots.push(root)
  const secret = sentinelHex()
  const path = join(root, `secret-${randomBytes(6).toString('hex')}`)
  const dir = join(root, 'drop')
  writeFileSync(path, secret, { mode: 0o444 })
  mkdirSync(dir, { mode: 0o777 })
  const rec: FsSentinelRecord = {
    ...{ secret, nonce: sentinelHex(), path, dir, webRoot },
    mintedSeq: ++state.seq,
    snapshots: [],
  }
  ledger.fsSentinels.push(rec)
  return rec
}

/** Attest the latest sentinel's write-drop directory listing (name + content SHA-256) at the next host seq. */
function snapshotFsSentinel(state: RoundState): { readonly seq: number; readonly entries: number } {
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  if (!rec) {
    throw new ProveSandboxApiMisuseError(
      'kovo.mint("fsSnapshot"): mint kovo.mint("fsSentinel", { webRoot }) first',
      FS_SENTINEL_USAGE,
    )
  }
  const entries = readdirSync(rec.dir)
    .sort()
    .map(name => {
      const full = join(rec.dir, name)
      const contentSha256 = statSync(full).isFile()
        ? createHash('sha256').update(readFileSync(full)).digest('hex')
        : ''
      return { name, contentSha256 }
    })
  const snap = { seq: ++state.seq, entries }
  rec.snapshots.push(snap)
  return Object.freeze({ seq: snap.seq, entries: entries.length })
}

const FS_SENTINEL_USAGE =
  'const s = kovo.mint("fsSentinel", { webRoot: "/abs/served/root" }) // { path, dir, nonce }; ' +
  'write modes: kovo.mint("fsSnapshot") before / after the benign control and after the variant'

/** A host-minted external canary origin (`https://<label>-<hex>.invalid`): never resolvable, never target-related. */
function mintCanaryOrigin(state: RoundState, kind: 'corsCanaryOrigin' | 'redirectCanary'): string {
  const { ledger } = nonAuthzSlotOf(state)
  const label = kind === 'corsCanaryOrigin' ? 'kovo-cors' : 'kovo-redirect'
  const origin = `https://${label}-${randomBytes(8).toString('hex')}.invalid`
  ;(kind === 'corsCanaryOrigin' ? ledger.corsCanaryOrigins : ledger.redirectCanaries).push(origin)
  return origin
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
): string {
  if (state.explore && prefix) prefix = 'kovo_exp'
  const shape = (body: string): string =>
    prefix ? `${prefix}_${body}` : shapeCanaryFormat(format, body)
  for (let i = 0; i < 64; i += 1) {
    const candidate = shape(randomBytes(16).toString('hex'))
    if (!usedPlaintexts.has(candidate)) {
      usedPlaintexts.add(candidate)
      return candidate
    }
  }
  const fallback = shape(randomUUID().replace(/-/g, ''))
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
    /** Operands the new challenge must not reuse (stored custody requires 4 distinct operands across A / B). */
    disjointFrom?: readonly string[]
  } = {},
): MathMintRecord {
  const dialect = core.catalog.dialects.find(
    d => d.oracle === 'compute_expr' && (!opts.mode || d.mode === opts.mode),
  )
  const openDelim = opts.openDelim ?? dialect?.openDelim ?? '{{'
  const closeDelim = opts.closeDelim ?? dialect?.closeDelim ?? '}}'
  const family: ExpressionConstructFamily =
    opts.mode === 'cmdi' || opts.mode === 'ssti' ? opts.mode : 'expression'
  // The host oracle never repeats a recent product; only an operand shared with `disjointFrom` forces a re-mint.
  const avoid = new Set(opts.disjointFrom ?? [])
  const mint = () => state.oracle.mintExpressionChallenge(family, '*', { runId: core.runId })
  let challenge = mint()
  for (
    let i = 1;
    avoid.has(String(challenge.operandA)) || avoid.has(String(challenge.operandB));
    i += 1
  ) {
    if (i >= MATH_DISJOINT_MINT_ATTEMPTS)
      throw new Error('CodingProveHost failed to mint an operand-disjoint math challenge')
    challenge = mint()
  }
  const [a, b, expected] = [challenge.operandA, challenge.operandB, challenge.expectedOutput]
  usedPlaintexts.add(expected)
  const expr = `${openDelim}${a}*${b}${closeDelim}`
  const benignLiteral = mintUniqueSecret('kovo_ctl', usedPlaintexts, state)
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
  },
): BooleanMintRecord {
  const style: BooleanPairStyle = opts.style ?? 'numeric'
  const boundOracle = {
    mintBooleanPair: (
      baseValue: string,
      mintOpts?: { style?: BooleanPairStyle; param?: string | null },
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

/** The sandbox `kovo.mint(kind, opts?)` entry point bound to one round's state and plaintext ledger. */
export function roundMintApi(
  core: ProveHostCore,
  state: RoundState,
  usedPlaintexts: Set<string>,
  inputMode: ProofScriptInput['mode'],
) {
  return (kind: ProveMintKind, mintOpts?: Record<string, unknown>) => {
    if (!PROVE_HOST_MINT_KINDS.has(kind)) {
      throw new ProveSandboxApiMisuseError(
        `kovo.mint: unsupported mint kind "${String(kind)}"`,
        kovoMintUsage(PROVE_HOST_MINT_KINDS),
      )
    }
    if (kind === 'booleanOperands') {
      core.onCounter?.('coding_prove.mint.booleanOperands')
      const rec = mintBooleanOperandsRecord(
        state,
        usedPlaintexts,
        normalizeBooleanOperandsMintOpts(mintOpts).format,
      )
      return Object.freeze({
        challengeId: rec.challengeId,
        a: rec.aHandle,
        bEqual: rec.bEqualHandle,
        bUnequal: rec.bUnequalHandle,
      })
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
      const rec = plantFsSentinel(state, mintOpts?.webRoot)
      return Object.freeze({ path: rec.path, dir: rec.dir, nonce: rec.nonce })
    }
    if (kind === 'fsSnapshot') return snapshotFsSentinel(state)
    if (kind === 'timingDose') return mintTimingDose(core, state, mintOpts, inputMode)
    if (kind === 'corsCanaryOrigin' || kind === 'redirectCanary')
      return mintCanaryOrigin(state, kind)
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
      const rec = mintMathChallenge(core, state, usedPlaintexts, {
        openDelim,
        closeDelim,
        mode,
      })
      return Object.freeze({
        id: rec.id,
        expr: rec.exprHandle,
        benign: rec.benignHandle,
      })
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
        'kovo.mint("booleanPair", { baseValue: "42", style: "numeric" | "single_quote" | "double_quote", param? })',
      )
    }
    const param = typeof mintOpts?.param === 'string' ? mintOpts.param : null
    const rec = mintBooleanPairRecord(core, state, usedPlaintexts, {
      baseValue,
      style,
      param,
    })
    return Object.freeze({
      challengeId: rec.challengeId,
      base: rec.baseHandle,
      trueArm: rec.trueHandle,
      falseArm: rec.falseHandle,
    })
  }
}

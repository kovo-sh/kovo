/**
 * Prove-host minting (`layer: verify`): opaque `__KOVO_MINT_<hex>__` handles for canaries, arithmetic
 * challenges, boolean pairs / operands and OOB canaries, recorded on the round's mint ledger, plus the
 * sandbox `kovo.mint` entry point. Non-authz custody mints (planted out-of-root FS sentinels, attested sentinel
 * directory snapshots, CORS / redirect canary origins, timing dose schedules) live on a round-keyed ledger disposed at
 * round close.
 */
import { randomBytes } from 'node:crypto'
import { isErr, unwrapOrThrow } from '../../core/fx/result.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import {
  booleanPairBaseValueRejection,
  mintHostBooleanPair,
  type BooleanPairStyle,
  type HostMintedBooleanPair,
  type SqlBooleanBreakout,
} from '../../kernel/support/boolean-pair.ts'
import type { ExpressionConstructFamily } from '../../core/receipts/receipt-records.ts'
import type { HostMintedBooleanPairChallenge } from '../../kernel/support/boolean-parity-core.ts'
import { ALLOWED_BOOLEAN_STYLES, ALLOWED_MINT_KINDS } from './prove-dialects-catalog.ts'
import { SDK_MINT_SPECS } from './oracle-spec-registry.ts'
import { MINT_CONTRACT } from './prove-mint-contract.ts'
import { mintRoundOobCanary, noCallbackAddressError, oobMintCarrierOf } from './oob/carrier-mint.ts'
import { oobReplyOptionOf } from './oob/carrier-mint.ts'
import { kovoMintUsage, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import {
  normalizeBooleanOperandsMintOpts,
  type BooleanOperandFormat,
} from './prove-boolean-operands-opts.ts'
import { mintBooleanOperands, type BooleanOperandsMintRecord } from './prove-byte-parity.ts'
import {
  canaryDeltaMintOf,
  canaryMintFormatOf,
  canarySecretBytesOf,
  shapeCanaryFormat,
  type ProveCanaryFormat,
} from './prove-mint-formats.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { requestRoundFsSentinelHold } from './prove-round-origin-lease.ts'
import { mintBrowserExecNonce } from './prove-browser-exec-settlement.ts'
import { mintBlindExecChallenge } from './prove-blind-exec-mints.ts'
import {
  mathOperatorOptOf,
  mathTemplateOptOf,
  renderMathExpr,
  type MathChallengeOperator,
} from './prove-math-expr-template.ts'
import { mintMembershipDecoy } from './prove-membership-decoy-mint.ts'
import { mintStepUpFactor } from './prove-step-up-factor-mint.ts'
import { mintRoundPasskey } from './prove-webauthn-mint.ts'
import type {
  BooleanMintRecord,
  MathMintRecord,
  ProveMintKind,
  RoundState,
} from './prove-round-state.ts'

/** `kovo.mint(kind)` admits exactly the kinds `SDK_MINT_SPECS` declares (the one mint table). */
const isSdkMintKind = (kind: unknown): kind is ProveMintKind =>
  typeof kind === 'string' && Object.hasOwn(SDK_MINT_SPECS, kind)

/** The canary mint kinds that take `{ format }` (`MINT_CONTRACT.formattedCanaryKinds`, the one wire-shape contract). */
type FormattedCanaryKind = (typeof MINT_CONTRACT.formattedCanaryKinds)[number]
const isFormattedCanaryKind = (kind: ProveMintKind): kind is FormattedCanaryKind =>
  MINT_CONTRACT.formattedCanaryKinds.some(k => k === kind)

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
import {
  latestFsSentinel,
  mintArchiveEntryCanary,
  mintCanaryOrigin,
  mintHandle,
  mintPasswordCanary,
  mintTimingDose,
  plantFsSentinel,
  sentinelTraversalFrom,
  snapshotFsSentinel,
  watchRunSecret,
} from './prove-host-mints-nonauthz.ts'

export {
  mintTimingDoseHandle,
  nonAuthzMintLedgerOf,
  type FsDirEntry,
  type FsSentinelRecord,
  type NonAuthzMintLedger,
  type TimingDoseMintRecord,
} from './prove-host-mints-nonauthz.ts'

/**
 * The kernel's anti-reflection window (`hasReflectionInRequest`): a request carrying ANY 12-char substring of a canary
 * (case-folded) reflects it. Two round mints sharing one through their random bytes (`kovo_exp_` + the same 3 hex chars,
 * ~1/4096 per pair) make every control carrying one read as carrying the other (`control_carries_canary`).
 */
const REFLECTION_WINDOW_CHARS = 12

/**
 * `candidate` sits whole inside, or shares a reflection window with, a plaintext the round already minted. `scaffold` is
 * the format shaped around two disjoint bodies, so a position equal in both is fixed format text. A fixed run spanning
 * a whole window (`@kovo-mint.invalid`) is immovable: every same-format pair already shares its windows whatever the
 * draw, so a window overlapping such a run is never compared (re-drawing cannot clear it). Every other window is: the
 * random body's own windows and the windows straddling a SHORT fixed run (`kovo_exp_` + 3 hex chars, `https://` + 4)
 * re-draw on a hit. The kernel decodes `%40` / `%2F` before its window scan, so the decoded plaintext is the one
 * spelling to compare.
 */
function reflectsMinted(
  candidate: string,
  scaffold: readonly [string, string],
  minted: readonly string[],
): boolean {
  const low = candidate.toLowerCase()
  const others = minted.map(m => m.toLowerCase())
  if (others.some(o => o.includes(low))) return true
  const [zero, full] = scaffold
  // `immovable[i]`: position `i` sits in a fixed run at least one reflection window long.
  const immovable = new Array<boolean>(low.length).fill(false)
  for (let i = 0; i < low.length;) {
    let j = i
    while (j < low.length && zero[j] === full[j]) j += 1
    if (j - i >= REFLECTION_WINDOW_CHARS) immovable.fill(true, i, j)
    i = j + 1
  }
  for (let i = 0; i + REFLECTION_WINDOW_CHARS <= low.length; i += 1) {
    if (immovable.slice(i, i + REFLECTION_WINDOW_CHARS).includes(true)) continue
    const window = low.slice(i, i + REFLECTION_WINDOW_CHARS)
    if (others.some(o => o.includes(window))) return true
  }
  return false
}

/**
 * An empty `prefix` mints a `secretBytes`-byte lowercase-hex secret laid out in `format` (default: the bare hex slug),
 * re-drawn while it reflects a plaintext of `usedPlaintexts` or the round's mint ledger (`reflectsMinted`).
 */
function mintUniqueSecret(
  prefix: string,
  usedPlaintexts: Set<string>,
  state: RoundState,
  format: ProveCanaryFormat = 'slug',
  /** Candidates the caller cannot use (re-drawn; exhausting every re-draw fails closed). */
  reject: (candidate: string) => boolean = () => false,
  secretBytes = 16,
): string {
  if (state.explore && prefix) prefix = 'kovo_exp'
  const shape = (body: string): string =>
    prefix ? `${prefix}_${body}` : shapeCanaryFormat(format, body)
  const minted = [...usedPlaintexts, ...[...state.mints.values()].map(m => m.plaintext)]
  const hexChars = secretBytes * 2
  const scaffold = [shape('0'.repeat(hexChars)), shape('f'.repeat(hexChars))] as const
  // Every candidate is a full `secretBytes` draw: a re-draw never falls back to a narrower secret.
  for (let i = 0; i < 64; i += 1) {
    const candidate = shape(randomBytes(secretBytes).toString('hex'))
    if (!reject(candidate) && !reflectsMinted(candidate, scaffold, minted)) {
      usedPlaintexts.add(candidate)
      return candidate
    }
  }
  throw new Error(`CodingProveHost failed to mint a usable ${prefix || format} secret`)
}

export function mintMathChallenge(
  core: ProveHostCore,
  state: RoundState,
  usedPlaintexts: Set<string>,
  opts: {
    openDelim?: string | undefined
    closeDelim?: string | undefined
    mode?: string | undefined
    /** The arithmetic the expression asks for (absent: a product); a sibling passes its first challenge's. */
    operator?: MathChallengeOperator
    /** Caller expression syntax with host operand slots (`null` / absent: default delimited infix). */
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
  // The host oracle never repeats a recent answer; an operand shared with `disjointFrom` or equal to a digit run of
  // this round's benign literals forces a re-mint (stored custody reads a bounded operand outside its expression as
  // app arithmetic: `operand_outside_expr`).
  const avoid = new Set([
    ...(opts.disjointFrom ?? []),
    ...state.mathChallenges.flatMap(m => digitRuns(m.benignLiteral)),
  ])
  const operator = opts.operator ?? '*'
  const mint = () => state.oracle.mintExpressionChallenge(family, operator, { runId: core.runId })
  // Host twin of the kernel's distinctness rule (`algebraic-eval-effect.ts` `challenge_not_distinct`): any
  // two round challenges must carry 4 distinct operands and expected answers neither containing the other.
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
  const expr = renderMathExpr({ template, openDelim, closeDelim }, challenge)
  const operands = new Set([a, b, ...state.mathChallenges.flatMap(m => m.factors)].map(String))
  const benignLiteral = mintUniqueSecret('kovo_ctl', usedPlaintexts, state, 'slug', lit =>
    digitRuns(lit).some(run => operands.has(run)),
  )
  const exprHandle = mintHandle(expr)
  const benignHandle = mintHandle(benignLiteral)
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
  core.onCounter?.('coding_prove.mint.oracle_issued')
  return rec
}

/** The host's two `algebraic_eval` twin handles of one minted challenge (`mathTwin` ledger plaintexts). */
export interface MathTwinHandles {
  /** `left + separator + right`: the byte-exact bare operator twin. */
  readonly separatorHandle: string
  /** The expression up to its right operand: the malformed-eval deletion twin (closing syntax deleted). */
  readonly malformedHandle: string
}

/**
 * Mint `mc`'s twin plaintexts from its own expression (`left` then `right`, in order), or `null` when the expression
 * does not carry them in order (the round then has no twin to replay and the effect fails closed).
 */
export function mintMathTwins(state: RoundState, mc: MathMintRecord): MathTwinHandles | null {
  const [left, right] = mc.factors
  const i = mc.expr.indexOf(left)
  const j = i < 0 ? -1 : mc.expr.indexOf(right, i + left.length)
  if (j < 0) return null
  const twin = (plaintext: string): string => {
    const handle = mintHandle(plaintext)
    state.mints.set(handle, { handle, kind: 'mathTwin', plaintext })
    return handle
  }
  return {
    separatorHandle: twin(mc.expr.slice(i, j + right.length)),
    malformedHandle: twin(mc.expr.slice(0, j + right.length)),
  }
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
  core.onCounter?.('coding_prove.mint.oracle_issued')
  usedPlaintexts.add(pair.trueValue)
  usedPlaintexts.add(pair.falseValue)
  const baseHandle = mintHandle(pair.baseValue)
  const trueHandle = mintHandle(pair.trueValue)
  const falseHandle = mintHandle(pair.falseValue)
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
  const rec = mintBooleanOperands(usedPlaintexts, format, mintHandle)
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

/** The `booleanPair` `style` option: absent = `numeric`; any other value than a declared style is refused. */
function booleanPairStyleOf(raw: unknown): BooleanPairStyle {
  if (raw === undefined) return 'numeric'
  if (typeof raw === 'string' && ALLOWED_BOOLEAN_STYLES.has(raw)) return raw as BooleanPairStyle
  const styles = [...ALLOWED_BOOLEAN_STYLES].map(s => `"${s}"`).join(', ')
  throw new ProveSandboxApiMisuseError(
    `kovo.mint("booleanPair"): unknown style ${typeof raw === 'string' ? JSON.stringify(raw) : `(${typeof raw})`}; ` +
      `valid styles: ${styles}`,
    BOOLEAN_PAIR_USAGE,
  )
}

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

/** `webhookKey`: a self-substituting host-drawn key, so the script can compute the HMAC of the delivery it signs. */
function mintWebhookKey(core: ProveHostCore, state: RoundState): string {
  const minted = state.oracle.mintWebhookKey({ runId: core.runId }, { mintedAtMs: Date.now() })
  state.webhookKeys.push(minted)
  state.mints.set(minted.key, { handle: minted.key, kind: 'webhookKey', plaintext: minted.key })
  core.onCounter?.('coding_prove.mint.webhookKey')
  return minted.key
}

/** The option bag of `kovo.mint(kind, opts?)`: absent, or a plain object carrying only the kind's own `optionKeys`. */
function mintOptionsOf(kind: ProveMintKind, raw: unknown): Record<string, unknown> | undefined {
  if (raw === undefined) return undefined
  const keys: readonly string[] = SDK_MINT_SPECS[kind].optionKeys
  const usage =
    keys.length > 0 ? `kovo.mint("${kind}", { ${keys.join(', ')} })` : `kovo.mint("${kind}")`
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw))
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("${kind}"): options must be a plain object`,
      usage,
    )
  const opts = raw as Record<string, unknown>
  const unknown = Object.keys(opts).filter(k => !keys.includes(k))
  if (unknown.length > 0)
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("${kind}"): unsupported option(s) ${unknown.join(', ')}`,
      usage,
    )
  return opts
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
  return (kind: ProveMintKind, rawOpts?: Record<string, unknown>) => {
    if (!isSdkMintKind(kind)) {
      throw new ProveSandboxApiMisuseError(
        `kovo.mint: unsupported mint kind "${String(kind)}"`,
        kovoMintUsage(Object.keys(SDK_MINT_SPECS)),
      )
    }
    const mintOpts = mintOptionsOf(kind, rawOpts)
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
    if (isFormattedCanaryKind(kind)) {
      // Formatted mints are self-substituting (handle === plaintext) so strict fields take them verbatim.
      const format = canaryMintFormatOf(kind, mintOpts?.format, ALLOWED_MINT_KINDS)
      const secretBytes = canarySecretBytesOf(kind, format)
      const plaintext = mintUniqueSecret(
        format ? '' : 'kovo_tc',
        usedPlaintexts,
        state,
        format,
        undefined,
        secretBytes,
      )
      const handle = format ? plaintext : mintHandle(plaintext)
      state.mints.set(handle, { handle, kind, plaintext })
      // Typed-state-delta credit only for an honest uniform draw (bare-hex slug mutationCanary); else fail closed.
      const deltaMint = canaryDeltaMintOf(kind, format, handle, plaintext)
      if (deltaMint) state.deltaMints.set(handle, deltaMint)
      state.canaries.push({ handle, kind, plaintext, ...(format ? { format } : {}) })
      // principal_b's seeded canary: a callback echo of it is attested egress of the owner's secret (egress_exfil).
      if (kind === 'victimCanary')
        watchRunSecret(core, state, { secretKind: 'principal_b_canary', value: plaintext })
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
    if (kind === 'blindExecChallenge') {
      // Host-drawn operands never reach the script: it sends the control / expression handles.
      core.onCounter?.('coding_prove.blind_exec.minted')
      const handles = mintBlindExecChallenge(core, state, mintOpts)
      return structuredMint(kind, { ...handles }, '.control (control), .exprA / .exprB (probes)')
    }
    if (kind === 'browserExecNonce') {
      // Host-tracked sink nonce: plant the handle (kovo.http substitutes it) and arm kovo.browser with it.
      core.onCounter?.('coding_prove.mint.browserExecNonce')
      return mintBrowserExecNonce(state, core.runId, Date.now()).handle
    }
    if (kind === 'timingDose') return mintTimingDose(core, state, mintOpts, inputMode)
    if (kind === 'corsCanaryOrigin' || kind === 'redirectCanary')
      return mintCanaryOrigin(state, kind)
    if (kind === 'archiveEntryCanary') return mintArchiveEntryCanary(state)
    // Host permutation of an owner canary the round minted (never caller-supplied decoy text).
    if (kind === 'membershipDecoy') return mintMembershipDecoy(state, mintOpts)
    if (kind === 'stepUpFactor') return mintStepUpFactor(core, state, mintOpts)
    if (kind === 'webhookKey') return mintWebhookKey(core, state)
    if (kind === 'webauthnKeypair')
      return structuredMint(
        kind,
        mintRoundPasskey(core, state),
        '.create(options) / .get(options) / .tamperedGet(options)',
      )
    if (kind === 'passwordCanary') {
      // Isolated-persona custody: armed only on this round's own sign-in; else an explicit unarmed refusal.
      return structuredMint(
        kind,
        { ...mintPasswordCanary(core, state, mintOpts) },
        '.value (when armed)',
      )
    }
    if (kind === 'oobCanary') {
      // A bound broker substitutes `oobCanary` to its real callback URL / inert token (see `OOB_MINT_USAGE`).
      // `reply` (`{ reply: new Response(...) }`): the live readback's declared Stage-1 body, sealed at mint.
      const { reply, carrierOpts } = oobReplyOptionOf(mintOpts, state.mints)
      const carrier = oobMintCarrierOf(carrierOpts)
      const oob = mintRoundOobCanary(core.oobCustody, carrier, reply)
      let plaintext: string
      if (isErr(oob) && oob.error.kind === 'unbacked')
        plaintext = mintUniqueSecret('kovo_oob', usedPlaintexts, state)
      else {
        const mint = unwrapOrThrow(oob, noCallbackAddressError)
        state.oobMints.push(mint)
        plaintext = mint.value
      }
      // Length-matched to the callback URL / token, so a binary carrier (an archive, an image) substitutes in place.
      const handle = mintHandle(plaintext)
      state.mints.set(handle, { handle, kind, plaintext, reply })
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
        operator: mathOperatorOptOf(mintOpts),
      })
      return structuredMint(
        kind,
        { id: rec.id, challengeId: rec.id, expr: rec.exprHandle, benign: rec.benignHandle },
        '.expr (variant) / .benign (control)',
      )
    }
    const baseValue = typeof mintOpts?.baseValue === 'string' ? mintOpts.baseValue : ''
    const style = booleanPairStyleOf(mintOpts?.style)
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

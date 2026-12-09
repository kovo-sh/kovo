/**
 * Prove-host minting (`layer: verify`): opaque `__KOVO_MINT_<hex>__` handles for canaries, arithmetic
 * challenges, boolean pairs / operands and OOB canaries, recorded on the round's mint ledger, plus the
 * sandbox `kovo.mint` entry point.
 */
import { randomBytes, randomUUID } from 'node:crypto'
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
    if (kind === 'oobCanary' || kind === 'fsSentinel') {
      // A bound broker substitutes `oobCanary` to its real callback URL / inert token (see `OOB_MINT_USAGE`).
      const carrier = kind === 'oobCanary' ? oobMintCarrierOf(mintOpts) : null
      const oob = carrier && !state.explore ? mintRoundOobCanary(core.oobCustody, carrier) : null
      if (oob) state.oobMints.push(oob)
      const prefix = kind === 'oobCanary' ? 'kovo_oob' : 'kovo_fs'
      const plaintext = oob?.value ?? mintUniqueSecret(prefix, usedPlaintexts, state)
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

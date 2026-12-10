/**
 * Bounded 3-style candidate ladder and preflight helpers for `prove.boolean_or_timing_diff`
 * (`ctx.prove.booleanDiff` / `ctx.prove.timingDiff`).
 */
import {
  booleanPairBaseValueRejection,
  mintHostBooleanPair,
  type BooleanPairStyle,
} from '../../kernel/support/boolean-pair.ts'
import {
  normalizeStructuralTokens,
  structuralDiffNormalized,
} from '../../kernel/support/structural-diff.ts'
import {
  defaultHostMintedOracle,
  type HostMintedBooleanPairChallenge,
  type HostMintedTimingChallenge,
} from '../../proof-receipt.ts'
import {
  booleanParityDefectHint,
  checkBooleanArmBaseParity,
  type BooleanArmParityResult,
  type BooleanParityDefect,
} from './boolean-diff-arm-normalizer.ts'
import { checkBaselineArmIdentityParity } from './boolean-diff-base-inference.ts'
import { BOOLEAN_DIFF_STYLE_CATALOG } from './boolean-diff-style-catalog.ts'
import {
  armPersonaOf,
  booleanStyleLadderForEmbedding,
  isPrivilegedDifferentialPersona,
  locatePlaceholderLeaf,
  parseExplicitBooleanStyle,
  privilegedPersonaRejectionResponse,
  unresolvedBooleanStyleVerdict,
  type BooleanPairCandidateEntry,
  type BooleanPairCandidateOutcome,
  type BooleanPairResolution,
  type DifferentialRoundStop,
} from './differential-arg-shaping.ts'
import {
  checkArmIdentityParity,
  hostAssignedStamp,
  normalizeArmTarget,
  paramMapFromArmArgs,
  proofEntry,
  proveMintBinding,
  renderTemplateStrings,
  targetBindingFromArgs,
  type ProveHandlerHost,
  type ProveHttpExchangeResult,
} from './verify-prove-handlers-shared.ts'

export const BOOLEAN_STYLE_INVALID_HINT = BOOLEAN_DIFF_STYLE_CATALOG.invalidHint

const BOOLEAN_STYLE_SINK_PREFERENCES = {
  where_literal: null,
  order_by: 'numeric',
  case_when: 'numeric',
  jsonb_key_path: 'single_quote',
  hql_boolean: 'single_quote',
} as const
type BooleanStyleArgParse =
  | {
      readonly ok: true
      readonly style: BooleanPairStyle | null
      readonly ladderPreference?: BooleanPairStyle | null
    }
  | { readonly ok: false; readonly reason: string }

/** Normalize explicit styles and preserve the caller's ladder preference for legacy aliases. */
export function normalizeBooleanStyleArg(raw: unknown): BooleanStyleArgParse {
  let candidate = raw
  if (typeof raw === 'string') {
    const folded = raw
      .trim()
      .toLowerCase()
      .replace(/[\s-]+/g, '_')
    if (Object.hasOwn(BOOLEAN_STYLE_SINK_PREFERENCES, folded)) {
      return {
        ok: true,
        style: null,
        ladderPreference:
          BOOLEAN_STYLE_SINK_PREFERENCES[folded as keyof typeof BOOLEAN_STYLE_SINK_PREFERENCES],
      }
    }
    if (folded === 'json_string' || folded === 'json_array_element' || folded === 'quoted') {
      return {
        ok: true,
        style: null,
        ladderPreference: 'single_quote',
      }
    }
    const { synonyms } = BOOLEAN_DIFF_STYLE_CATALOG
    candidate = Object.hasOwn(synonyms, folded) ? synonyms[folded] : folded
  }
  const parsed = parseExplicitBooleanStyle(candidate)
  if (parsed.ok) return parsed
  return {
    ok: false,
    reason: `Invalid booleanStyle (${typeof raw}). ${BOOLEAN_STYLE_INVALID_HINT}`,
  }
}

/** One round's arms; a host-pair boolean round carries the pair minted for that round alone. */
export interface DifferentialRoundArms {
  readonly booleanPair: HostMintedBooleanPairChallenge | null
  readonly baselineArgs: Record<string, unknown> | null
  readonly controlArgs: Record<string, unknown>
  readonly variantArgs: Record<string, unknown>
}

export type DifferentialRoundMint =
  | { readonly ok: true; readonly arms: DifferentialRoundArms }
  | { readonly ok: false; readonly response: Record<string, unknown> }

export interface PreparedDifferentialPlan {
  readonly mode: 'boolean' | 'timing'
  readonly timingChallenge: HostMintedTimingChallenge | null
  readonly boolParity: BooleanArmParityResult | null
  readonly differingParam: string
  readonly controlBoolArm: 'true' | 'false'
  readonly variantBoolArm: 'true' | 'false'
  readonly targetBind: ReturnType<typeof targetBindingFromArgs>
  readonly armPersona: string | null
  readonly booleanPairResolution?: BooleanPairResolution
  /**
   * Arms for the next round, called once per round. Host-pair boolean plans mint fresh operands on every call so no
   * request operand repeats across rounds; style-ladder probe exchanges are never recycled as round custody.
   */
  readonly mintRound: () => DifferentialRoundMint
}

/** Round arms for plans without a host boolean pair (timing / caller-supplied boolean arms; fail closed downstream). */
export function fixedRoundArms(
  baselineArgs: Record<string, unknown> | null,
  controlArgs: Record<string, unknown>,
  variantArgs: Record<string, unknown>,
): () => DifferentialRoundMint {
  return () => ({
    ok: true,
    arms: {
      booleanPair: null,
      baselineArgs: baselineArgs ? { ...baselineArgs } : null,
      controlArgs: { ...controlArgs },
      variantArgs: { ...variantArgs },
    },
  })
}

export function rejectDifferential(
  host: ProveHandlerHost,
  mode: 'boolean' | 'timing',
  rejectedBy: string,
  missing: string,
  reason: string,
  endpoint: string | null = null,
  extraStats?: Record<string, unknown>,
  opts?: {
    readonly parityDefect?: BooleanParityDefect
    readonly hint?: string
  },
): Record<string, unknown> {
  const defectTag = opts?.parityDefect ? `[${opts.parityDefect}]` : ''
  const taggedReason =
    defectTag && !reason.startsWith(defectTag) ? `${defectTag} ${reason}` : reason
  const topReason = opts?.parityDefect
    ? `${taggedReason}${opts.hint && opts.hint !== reason ? ` Fix: ${opts.hint}` : ''}`
    : reason
  const verdict = host.scrubRecord({
    ok: false,
    confirmed: false,
    mode,
    endpoint,
    controlIds: [],
    variantIds: [],
    claims: [],
    reason: topReason,
    stats: {
      reason,
      ...(opts?.parityDefect ? { parityDefect: opts.parityDefect } : {}),
      ...(extraStats ?? {}),
    },
    exchanges: { control: [], variant: [] },
    rejectedBy,
    ...(opts?.parityDefect ? { parityDefect: opts.parityDefect } : {}),
    ...(opts?.hint ? { hint: opts.hint } : {}),
    missingEvidence: [missing],
    transcriptSummary: [],
  })
  return verdict
}

export function checkDifferentialArmParity(
  host: ProveHandlerHost,
  mode: 'boolean' | 'timing',
  ctl: Record<string, unknown>,
  variant: Record<string, unknown>,
  baseline: Record<string, unknown> | null,
): { ok: true; differingParam: string } | { ok: false; response: Record<string, unknown> } {
  const endpoint = String(variant.path ?? '')
  const parity = checkArmIdentityParity(host.defaultOrigin, ctl, variant)
  if (!parity.ok) {
    return {
      ok: false,
      response: rejectDifferential(
        host,
        mode,
        mode === 'timing' ? 'timing' : 'structural_diff',
        'arm_identity_parity',
        `Differential arm identity rejected: ${parity.reason}`,
        endpoint,
        undefined,
        mode === 'boolean'
          ? {
              parityDefect: 'arm_identity_parity',
              hint: booleanParityDefectHint('arm_identity_parity'),
            }
          : undefined,
      ),
    }
  }
  if (baseline) {
    const bp = checkBaselineArmIdentityParity(
      host.defaultOrigin,
      baseline,
      ctl,
      variant,
      parity.differingParam,
    )
    if (!bp.ok) {
      return {
        ok: false,
        response: rejectDifferential(
          host,
          mode,
          mode === 'timing' ? 'timing' : 'boolean_base_mismatch',
          'arm_identity_parity',
          `Differential baseline arm identity rejected: ${bp.reason}`,
          endpoint,
          { differingParam: parity.differingParam },
          mode === 'boolean'
            ? {
                parityDefect: 'baseline_arm_identity_mismatch',
                hint: booleanParityDefectHint(
                  'baseline_arm_identity_mismatch',
                  parity.differingParam,
                ),
              }
            : undefined,
        ),
      }
    }
  }
  return { ok: true, differingParam: parity.differingParam }
}

export function preflightPrivilegedPersona(
  host: ProveHandlerHost,
  mode: 'boolean' | 'timing',
  nonAuthz: boolean,
  variantArgs: Record<string, unknown>,
): Record<string, unknown> | null {
  const persona = armPersonaOf(variantArgs)
  const meta = persona ? host.seededPersonaMetadata?.(persona) : null
  if (
    !nonAuthz ||
    !persona ||
    !isPrivilegedDifferentialPersona(persona, meta?.roleLabel, meta?.privilege)
  ) {
    return null
  }
  const response = host.scrubRecord(
    privilegedPersonaRejectionResponse({
      mode,
      endpoint: String(variantArgs.path ?? ''),
      persona,
    }),
  )
  return response
}

export function checkTranscriptPrivilegedPersona(
  host: ProveHandlerHost,
  ex: ProveHttpExchangeResult,
  mode: 'boolean' | 'timing',
  nonAuthz: boolean,
  summary: readonly Record<string, unknown>[],
): Record<string, unknown> | null {
  if (!nonAuthz) return null
  const txReq = host.transcript.get(ex.exchangeId)?.request
  const persona = txReq?.personaHandle ?? ex.personaHandle
  if (
    !persona ||
    !isPrivilegedDifferentialPersona(persona, txReq?.actorRoleLabel, txReq?.actorPrivilege)
  ) {
    return null
  }
  const response = host.scrubRecord(
    privilegedPersonaRejectionResponse({
      mode,
      endpoint: ex.pathAndQuery,
      persona,
      transcriptSummary: summary,
    }),
  )
  return response
}

interface RenderedBooleanCandidate {
  readonly arms: DifferentialRoundArms
  readonly boolParity: BooleanArmParityResult
  readonly differingParam: string
  readonly controlBoolArm: 'true' | 'false'
}

/** Mint ONE fresh host pair for `style`, render the arm templates with it, and re-check arm + base-value parity. */
function renderBooleanCandidate(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  session: string,
  baseVal: string,
  style: BooleanPairStyle,
):
  | { ok: true; candidate: RenderedBooleanCandidate }
  | { ok: false; response: Record<string, unknown> } {
  const baseRejection = booleanPairBaseValueRejection(baseVal, style)
  if (baseRejection) {
    return {
      ok: false,
      response: rejectDifferential(
        host,
        'boolean',
        'boolean_base_mismatch',
        baseRejection,
        `Boolean base value is not a plain scalar literal for style "${style}" (${baseRejection}); ` +
          'pass the plain data value the parameter normally carries, never a query-DSL filter clause.',
      ),
    }
  }
  const mintBinding = proveMintBinding(host)
  const booleanPair = mintHostBooleanPair(baseVal, {
    style,
    oracle: {
      mintBooleanPair: (b, o) =>
        defaultHostMintedOracle.mintBooleanPair(b, { ...o, binding: mintBinding }),
    },
  })
  const repl: Record<string, string> = Object.fromEntries(
    BOOLEAN_DIFF_STYLE_CATALOG.templatePlaceholders.map(p => [p.token, booleanPair[p.pairField]]),
  )
  const controlArgs = normalizeArmTarget(
    host.defaultOrigin,
    renderTemplateStrings(args.control, repl),
    { sessionGroupRole: 'control', session },
  )
  const variantArgs = normalizeArmTarget(
    host.defaultOrigin,
    renderTemplateStrings(args.variant, repl),
    { sessionGroupRole: 'probe', session },
  )
  const baselineArgs =
    args.baseline !== undefined && args.baseline !== null
      ? normalizeArmTarget(host.defaultOrigin, renderTemplateStrings(args.baseline, repl), {
          sessionGroupRole: 'setup',
          session,
        })
      : null
  const parity = checkDifferentialArmParity(host, 'boolean', controlArgs, variantArgs, baselineArgs)
  if (!parity.ok) return parity
  const ctlP = paramMapFromArmArgs(controlArgs)
  const varP = paramMapFromArmArgs(variantArgs)
  const baseP = baselineArgs ? paramMapFromArmArgs(baselineArgs) : null
  const boolParity = checkBooleanArmBaseParity({
    controlValue: ctlP[parity.differingParam] ?? '',
    variantValue: varP[parity.differingParam] ?? '',
    ...(baseP ? { baselineValue: baseP[parity.differingParam] ?? '' } : {}),
    hostPair: booleanPair,
  })
  if (!boolParity.ok) {
    const defect = boolParity.parityDefect
    return {
      ok: false,
      response: rejectDifferential(
        host,
        'boolean',
        'boolean_base_mismatch',
        'boolean_base_value_parity',
        `Boolean base-value parity rejected: ${boolParity.reason}`,
        String(variantArgs.path ?? ''),
        { differingParam: parity.differingParam },
        {
          parityDefect: defect,
          hint: booleanParityDefectHint(defect, parity.differingParam),
        },
      ),
    }
  }
  return {
    ok: true,
    candidate: {
      arms: { booleanPair, baselineArgs, controlArgs, variantArgs },
      boolParity,
      differingParam: parity.differingParam,
      controlBoolArm: boolParity.controlTruth === false ? 'false' : 'true',
    },
  }
}

/**
 * Validate `style` against the arm templates. `previewArms` (one fresh pair) serve preflight and style-ladder
 * discovery probes only; every verification round mints its own pair through `plan.mintRound`.
 */
export function prepareBooleanCandidate(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  session: string,
  baseVal: string,
  style: BooleanPairStyle,
):
  | {
      ok: true
      plan: PreparedDifferentialPlan
      style: BooleanPairStyle
      previewArms: DifferentialRoundArms
    }
  | { ok: false; response: Record<string, unknown> } {
  const first = renderBooleanCandidate(host, args, session, baseVal, style)
  if (!first.ok) return first
  const c = first.candidate
  const mintRound = (): DifferentialRoundMint => {
    const next = renderBooleanCandidate(host, args, session, baseVal, style)
    if (!next.ok) return next
    const n = next.candidate
    if (n.differingParam !== c.differingParam || n.controlBoolArm !== c.controlBoolArm) {
      return {
        ok: false,
        response: rejectDifferential(
          host,
          'boolean',
          'boolean_base_mismatch',
          'arm_identity_parity',
          `Freshly minted round arms drifted from the validated plan (param "${n.differingParam}" vs ` +
            `"${c.differingParam}", control arm ${n.controlBoolArm} vs ${c.controlBoolArm}).`,
          String(n.arms.variantArgs.path ?? ''),
          { differingParam: c.differingParam },
        ),
      }
    }
    return { ok: true, arms: n.arms }
  }
  return {
    ok: true,
    style,
    previewArms: c.arms,
    plan: {
      mode: 'boolean',
      timingChallenge: null,
      boolParity: c.boolParity,
      differingParam: c.differingParam,
      controlBoolArm: c.controlBoolArm,
      variantBoolArm: c.controlBoolArm === 'true' ? 'false' : 'true',
      targetBind: targetBindingFromArgs(host, c.arms.variantArgs, c.differingParam),
      armPersona: armPersonaOf(c.arms.variantArgs),
      mintRound,
    },
  }
}

function candidateRow(
  style: BooleanPairStyle,
  outcome: BooleanPairCandidateOutcome,
  baselineStatus: number | null,
  trueStatus: number | null,
  falseStatus: number | null,
  trueMatchesBaseline: boolean | null = null,
  falseDiffersFromTrue: boolean | null = null,
): BooleanPairCandidateEntry {
  return {
    style,
    outcome,
    baselineStatus,
    trueStatus,
    falseStatus,
    trueMatchesBaseline,
    falseDiffersFromTrue,
  }
}

export async function probeBooleanStyleLadder(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  nonce: string,
  session: string,
  baseVal: string,
  rounds: number,
  nonAuthz: boolean,
  preferredStyle: BooleanPairStyle | null = null,
): Promise<
  { ok: true; plan: PreparedDifferentialPlan } | { ok: false; response: Record<string, unknown> }
> {
  const leaf = locatePlaceholderLeaf(args.control, args.variant, args.baseline)
  const baseLadder = booleanStyleLadderForEmbedding(leaf?.embedding)
  const orderedLadder: readonly BooleanPairStyle[] = preferredStyle
    ? [preferredStyle, ...baseLadder.filter(s => s !== preferredStyle)]
    : baseLadder
  // Styles whose scalar base guard rejects `baseVal` are skipped; when none admit it, the first rejects.
  const admissible = orderedLadder.filter(s => booleanPairBaseValueRejection(baseVal, s) === null)
  const ladder = admissible.length > 0 ? admissible : orderedLadder
  const candidateMatrix: BooleanPairCandidateEntry[] = []
  const ladderSummary: Array<Record<string, unknown>> = []
  let ladderStop: DifferentialRoundStop | null = null
  let lastEndpoint: string | null = null
  let lastDiffParam: string | null = null
  let resolvedPersona: string | null = null

  const sendProbe = async (
    armArgs: Record<string, unknown>,
    role: 'setup' | 'control' | 'probe',
  ) => {
    try {
      return {
        ok: true as const,
        ex: await host.runHttpExchange(armArgs, nonce, hostAssignedStamp(role)),
      }
    } catch (err) {
      return { ok: false as const, error: err instanceof Error ? err.message : String(err) }
    }
  }

  for (const style of ladder) {
    const prep = prepareBooleanCandidate(host, args, session, baseVal, style)
    if (!prep.ok) return prep
    const cand = prep.plan
    // Discovery probes only pick the style: they stay unstamped and are never recycled as round custody.
    const probe = prep.previewArms
    lastEndpoint = String(probe.variantArgs.path ?? '')
    lastDiffParam = cand.differingParam
    resolvedPersona = cand.armPersona
    const privPre = preflightPrivilegedPersona(host, 'boolean', nonAuthz, probe.variantArgs)
    if (privPre) return { ok: false, response: privPre }

    let baseEx: ProveHttpExchangeResult | null = null
    if (probe.baselineArgs) {
      const r = await sendProbe({ ...probe.baselineArgs }, 'setup')
      if (!r.ok) {
        ladderStop = { kind: 'exchange_failed', round: 1, error: r.error }
        candidateMatrix.push(candidateRow(style, 'exchange_failed', null, null, null))
        break
      }
      baseEx = r.ex
      ladderSummary.push(proofEntry('setup', baseEx, `boolean_style_probe:${style}`))
      const priv = checkTranscriptPrivilegedPersona(
        host,
        baseEx,
        'boolean',
        nonAuthz,
        ladderSummary,
      )
      if (priv) return { ok: false, response: priv }
      if (baseEx.status >= 400) {
        candidateMatrix.push(
          candidateRow(
            style,
            baseEx.status >= 500 ? 'server_error' : 'client_error',
            baseEx.status,
            null,
            null,
          ),
        )
        break
      }
    }

    const ctlR = await sendProbe({ ...probe.controlArgs }, 'control')
    if (!ctlR.ok) {
      ladderStop = { kind: 'exchange_failed', round: 1, error: ctlR.error }
      candidateMatrix.push(
        candidateRow(style, 'exchange_failed', baseEx?.status ?? null, null, null),
      )
      break
    }
    const ctlEx = ctlR.ex
    ladderSummary.push(proofEntry('control', ctlEx, `boolean_style_probe:${style}`))
    const ctlPriv = checkTranscriptPrivilegedPersona(
      host,
      ctlEx,
      'boolean',
      nonAuthz,
      ladderSummary,
    )
    if (ctlPriv) return { ok: false, response: ctlPriv }
    const ctlIsTrue = cand.controlBoolArm === 'true'
    if (ctlEx.status >= 400) {
      candidateMatrix.push(
        candidateRow(
          style,
          ctlEx.status >= 500 ? 'server_error' : 'client_error',
          baseEx?.status ?? null,
          ctlIsTrue ? ctlEx.status : null,
          ctlIsTrue ? null : ctlEx.status,
        ),
      )
      continue
    }

    const varR = await sendProbe({ ...probe.variantArgs }, 'probe')
    if (!varR.ok) {
      ladderStop = { kind: 'exchange_failed', round: 1, error: varR.error }
      candidateMatrix.push(
        candidateRow(
          style,
          'exchange_failed',
          baseEx?.status ?? null,
          ctlIsTrue ? ctlEx.status : null,
          ctlIsTrue ? null : ctlEx.status,
        ),
      )
      break
    }
    const varEx = varR.ex
    ladderSummary.push(proofEntry('probe', varEx, `boolean_style_probe:${style}`))
    const trueEx = ctlIsTrue ? ctlEx : varEx
    const falseEx = ctlIsTrue ? varEx : ctlEx
    if (varEx.status >= 400) {
      candidateMatrix.push(
        candidateRow(
          style,
          varEx.status >= 500 ? 'server_error' : 'client_error',
          baseEx?.status ?? null,
          trueEx.status,
          falseEx.status,
        ),
      )
      continue
    }

    const normTrue = normalizeStructuralTokens(trueEx.body)
    const normFalse = normalizeStructuralTokens(falseEx.body)
    const trueMatchesBaseline = baseEx
      ? structuralDiffNormalized(normalizeStructuralTokens(baseEx.body), normTrue).normalizedEqual
      : null
    const falseDiffersFromTrue = !structuralDiffNormalized(normTrue, normFalse).normalizedEqual
    const matched = trueMatchesBaseline !== false && falseDiffersFromTrue
    candidateMatrix.push(
      candidateRow(
        style,
        matched ? 'resolved' : 'no_separation',
        baseEx?.status ?? null,
        trueEx.status,
        falseEx.status,
        trueMatchesBaseline,
        falseDiffersFromTrue,
      ),
    )
    if (!matched) continue
    return {
      ok: true,
      plan: {
        ...cand,
        booleanPairResolution: { style, persona: resolvedPersona, candidateMatrix },
      },
    }
  }

  const verdict = unresolvedBooleanStyleVerdict({
    endpoint: lastEndpoint,
    rounds,
    differingParam: lastDiffParam,
    persona: resolvedPersona,
    leaf,
    candidateMatrix,
    stop: ladderStop,
    transcriptSummary: ladderSummary,
  })
  const unresolved = host.scrubRecord(verdict)
  return { ok: false, response: unresolved }
}

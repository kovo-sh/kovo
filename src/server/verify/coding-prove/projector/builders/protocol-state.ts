/**
 * `protocol_state` custody builder (`layer: verify`, synchronous, zero sends): maps a finished round's role-tagged,
 * host-recorded exchanges onto the untouched protocol-state kernel sub-oracles through `judgeKernelWithKis`.
 * Each sub-oracle is one `oracles/protocol-state/<sub-oracle>.variant.ts` (`ProtocolVariant`, shared kit in
 * `prove-protocol-state-contracts.ts`); this module names the sub-oracle, renders the registry-derived arm choreography
 * into every rejection hint, relays the kernel verdict and applies the variant's confirmation obligation (PGT-E5
 * `mixed_op_race` causal veto). The host legs a tag-free `kovo.diff` round leaves to the host were already sent
 * (`preparations/protocol-state.ts`). A variant the causal kernel settles alone (P2-2B-2 `jwt_oauth_bypass`) hands back
 * its `evaluateCausalProof` verdict, relayed verbatim. The host never decides a verdict and never reads the script's return value. Settlement params are the
 * round's effective args (`--args` overlaid with `kovo.bind({ params })`); required roles, role synonyms, host mints
 * and params of each sub-oracle come from `ORACLE_SPEC_REGISTRY`.
 */
import type { ProofScriptInput } from '../../../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import { evaluateProtocolStateOracle } from '../../../../kernel/index.ts'
import type { AuthorityTwinMassAssignInput } from '../../../../kernel/oracles/protocol-state.ts'
import { cleanPath, type JsonPath } from '../../../../kernel/oracles/protocol-state-helpers.ts'
import {
  type NonAuthzCustodyOutcome,
  protocolStateOutcomeOf,
} from '../../../inline/non-authz-dispatch.ts'
import { assertNever } from '../../../../../shared/run-status.ts'
import type { ProjectorSettle, TranscriptRound } from '../../oracle-module-contract.ts'
import { causalMissRejection } from '../../causal/producer-kit.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import {
  type CausalSettled,
  contractOf,
  ProtocolParamError,
  type ProtocolSubOracle,
  type ProtocolVariant,
  protocolStateSubOracleNamed,
  type ShapeOutcome,
} from '../../prove-protocol-state-contracts.ts'
import {
  armSubGapsOf,
  armTargetMismatchOf,
  citedArmsOf,
  protocolCustodyFactsOf,
} from '../../prove-protocol-state-witness.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'
import {
  type ResolvedProtocolCustodySubGap,
  type RoundRejectFacts,
  withRejectFacts,
} from '../../prove-reject-facts-types.ts'
import { adjudicateRoundProbe } from '../../prove-round-probe.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import {
  confirmedSettlement,
  rejectedSettlement,
  relayCustodyOutcome,
} from '../../prove-terminal-evidence.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'
import { captureRecordedRound } from '../recorded-round-capture.ts'
import {
  protocolStateCallOf,
  protocolStateResultOf,
} from '../../../replay/kis-recorded-call-capsules.ts'
import { variant as authorityTwinMassAssign } from '../../oracles/protocol-state/authority-twin-mass-assign.variant.ts'
import { variant as credentialRedemption } from '../../oracles/protocol-state/credential-redemption.variant.ts'
import { variant as csrfBypass } from '../../oracles/protocol-state/csrf-contract.variant.ts'
import { variant as forcedSessionInvalidation } from '../../oracles/protocol-state/forced-session-invalidation.variant.ts'
import { variant as jwtOauthBypass } from '../../oracles/protocol-state/jwt-oauth-contract.variant.ts'
import { variant as mixedOpRace } from '../../oracles/protocol-state/mixed-op-race.variant.ts'
import { variant as prerequisiteOmission } from '../../oracles/protocol-state/prerequisite-omission.variant.ts'
import { variant as serialTwinRace } from '../../oracles/protocol-state/serial-twin-race.variant.ts'
import { variant as stepUpBypass } from '../../oracles/protocol-state/step-up-contract.variant.ts'

/** Every kernel sub-oracle's variant (a sub-oracle without one is a tsc error). */
const VARIANTS: Readonly<Record<ProtocolSubOracle, ProtocolVariant>> = {
  jwt_oauth_bypass: jwtOauthBypass,
  csrf_bypass: csrfBypass,
  serial_twin_race: serialTwinRace,
  mixed_op_race: mixedOpRace,
  authority_twin_mass_assign: authorityTwinMassAssign,
  step_up_bypass: stepUpBypass,
  forced_session_invalidation: forcedSessionInvalidation,
  credential_redemption: credentialRedemption,
  prerequisite_omission: prerequisiteOmission,
}

/** The sub-oracle's arm choreography, rendered from its registry contract (roles in order, mints, params). */
function armHintOf(oracle: ProtocolSubOracle): string {
  const c = contractOf(oracle)
  const order = c.chronologyGroups.map(g => g.join(' + ')).join(' < ')
  const optional = c.optionalRoles.join(', ')
  const mints = c.requiredMints.map(k => `kovo.mint('${k}')`).join(', ')
  const params = c.requiredParams.map(p => `${p.name} (${p.summary})`).join('; ')
  return (
    `${oracle}: arms ${order}${optional ? `; optional ${optional}` : ''}` +
    `${mints ? `; host mints ${mints}` : ''}` +
    `${params ? `; params via --args: ${params}` : ''}.`
  )
}

const named = (v: unknown): ProtocolSubOracle | null =>
  protocolStateSubOracleNamed(
    typeof v === 'string' ? v.trim().toLowerCase() : '',
  ) as ProtocolSubOracle | null

/** The sub-oracle named by the called oracle, else (a universal round) by `mode`. */
export const protocolSubOracleOf = (
  input: Pick<ProofScriptInput, 'oracle' | 'mode'>,
): ProtocolSubOracle | null => named(input.oracle) ?? named(input.mode)

/** Whether the kernel refused with exactly `code` (its verdict id is `<sub-oracle>_<code>`, never a suffix match). */
const kernelRejected = (out: NonAuthzCustodyOutcome, code: string): boolean =>
  !out.confirmed && out.reasonCode === `${out.oracle}_${code}`

/**
 * Every pair behind the kernel's `benign_not_distinct`, by the kernel's own path equality (trimmed segments, an omitted
 * `benignReadPath` read at `benignFieldPath`). Names params and paths only: a colliding value is never printed.
 */
function benignOverlapHintOf(input: AuthorityTwinMassAssignInput): string {
  const keyOf = (p: JsonPath) => cleanPath(p)?.join('\u0001')
  const readPath = input.benignReadPath ?? input.benignFieldPath
  const isFieldRead = keyOf(readPath) === keyOf(input.benignFieldPath)
  const readName = `benignReadPath${isFieldRead ? ' (same as benignFieldPath)' : ''}`
  const pairs: readonly (readonly [string, JsonPath, string, JsonPath])[] = [
    ['benignFieldPath', input.benignFieldPath, 'restrictedWritePath', input.restrictedWritePath],
    ['benignFieldPath', input.benignFieldPath, 'restrictedReadPath', input.restrictedReadPath],
    [readName, readPath, 'restrictedReadPath', input.restrictedReadPath],
  ]
  const overlaps = pairs
    .filter(([, benign, , restricted]) => keyOf(benign) === keyOf(restricted))
    .map(([name, benign, other]) => `${name} equals ${other} (${JSON.stringify(benign)})`)
  if (input.benignValue === input.attackerValue)
    overlaps.push(
      `benignValue === attackerValue (the same ${typeof input.benignValue}, sent by benignControl at ` +
        'benignFieldPath and by probe at restrictedWritePath)',
    )
  return `Overlap: ${overlaps.join('; ')}. `
}

/** A causal kernel verdict relayed verbatim: its typed miss, or a confirmation carrying the cited receipt. */
function relayCausal(oracle: ProtocolSubOracle, shaped: CausalSettled): RoundExecutionResult {
  const resolvedPath = normalizePathTemplate(shaped.probe.path)
  const v = shaped.causal
  if (!v.ok) return causalMissRejection(resolvedPath, v, 'protocol_state')
  return confirmedSettlement(v.verdict, resolvedPath, oracle, {
    oracle,
    mode: oracle,
    vulnClass: shaped.vulnClass,
    causalFamily: v.family,
    decidingExchangeId: shaped.probe.exchangeId,
    exchangeIds: [...new Set(shaped.cited.map(e => e.exchangeId))],
  })
}

/**
 * The untagged arm a sub-oracle judges: a race's first `parallel` arm, a prerequisite round's `omission` terminal
 * (`undefined`: the round's marked `probe`, which anchors it without an adjudication, or no decisive arm at all).
 */
const decisiveArmOf = (exchanges: readonly RecordedRoundExchange[]) =>
  exchanges.some(e => e.roleTag === 'probe')
    ? undefined
    : exchanges.find(e => e.roleTag === 'parallel' || e.roleTag === 'omission')

/** The round's shaped sub-oracle request -> the untouched kernel -> its verdict, vetoed or relayed. */
export function settleProtocolState(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state)
  const oracle = protocolSubOracleOf(input)
  const reject = (reasonCode: string, hint: string, facts: RoundRejectFacts | null) =>
    withRejectFacts(rejectedSettlement(pathTemplate, reasonCode, hint, 'protocol_state'), facts)
  // Only a route of this settlement reaches it, and each one is a sub-oracle.
  if (oracle === null)
    throw new TypeError(`protocol-state settlement: ${input.oracle} names no sub-oracle`)
  const decisive = decisiveArmOf(state.exchanges)
  if (decisive !== undefined) adjudicateRoundProbe(state, decisive, state.exchanges)
  const variant = VARIANTS[oracle]
  const custody = (g: ResolvedProtocolCustodySubGap | null | undefined) =>
    protocolCustodyFactsOf(oracle, g ?? null)
  const armGap = () => armSubGapsOf(oracle, contractOf(oracle), state)[0]
  let shaped: ShapeOutcome
  try {
    shaped = variant.shape(core, state)
  } catch (err) {
    if (!(err instanceof ProtocolParamError)) throw err
    const hint = `Malformed param ${err.message}. ${armHintOf(oracle)}`
    return reject('protocol_state_param_malformed', hint, custody(err.subGap))
  }
  if (shaped === null) {
    const hint = `${citedArmsOf(state.exchanges)}${armHintOf(oracle)}`
    return reject('missing_protocol_state_custody', hint, custody(armGap()))
  }
  if ('gap' in shaped) {
    const facts =
      shaped.reasonCode === 'missing_protocol_state_custody' ? citedArmsOf(state.exchanges) : ''
    const hint = `${shaped.gap}. ${facts}${armHintOf(oracle)}`
    // The shaper's own typed refusal is the round's cause; a contract arm gap stays the fallback.
    return reject(shaped.reasonCode, hint, custody(shaped.subGap ?? armGap()))
  }
  if ('causal' in shaped) return relayCausal(oracle, shaped)
  const { input: request } = shaped.request
  const cited = shaped.cited.filter((e): e is RecordedRoundExchange => e !== undefined)
  // A round with no probe arm is only ever refused: its refusal names the last arm it holds.
  const probe = shaped.probe ?? cited.at(-1)
  const resolvedPath = probe ? normalizePathTemplate(probe.path) : pathTemplate
  // ONLY the kernel's exact refusal of the host-defaulted writer tier is remapped (b13104363): no evidence refuted it.
  const isDefaultedTierRefusal = (v: NonAuthzCustodyOutcome): boolean =>
    shaped.writerRoleGap !== undefined &&
    kernelRejected(v, 'elevated_writer_role_dependent_premise')
  const judged = judgeKernelWithKis(core, {
    family: 'protocol_state',
    evaluate: () => protocolStateOutcomeOf(evaluateProtocolStateOracle(request)),
    // A confirmation the variant's host obligation refuses is vetoed (never upgraded; PGT-E5 `mixed_op_race`).
    veto: v => (v.confirmed ? variant.vetoConfirmed(core, state, resolvedPath) : null),
    capture: ({ kind, verdict }) =>
      captureRecordedRound(core, state, {
        oracle,
        input,
        probeId: probe?.exchangeId,
        stands: kind === 'standing' && !isDefaultedTierRefusal(verdict),
        call: () => protocolStateCallOf(request),
        result: protocolStateResultOf(verdict),
      }),
  })
  if (judged.kind === 'vetoed') return judged.veto
  const out = judged.verdict
  if (isDefaultedTierRefusal(out))
    return reject(
      'missing_protocol_state_custody',
      `${shaped.writerRoleGap}. ${armHintOf(oracle)}`,
      null,
    )
  const receipt = shaped.probe && {
    mode: oracle,
    vulnClass: shaped.vulnClass,
    decidingExchangeId: shaped.probe.exchangeId,
    exchangeIds: [...new Set(cited.map(e => e.exchangeId))],
  }
  const targetGap = shaped.targetGap ? `${shaped.targetGap}. ` : ''
  const targetMismatch = kernelRejected(out, 'target_mismatch')
  const mismatch = targetMismatch ? ` ${citedArmsOf(cited)}${targetGap}` : ' '
  const premiseGap = kernelRejected(out, 'restricted_premise_missing')
    ? shaped.premiseGap
    : undefined
  const premiseHint = premiseGap ? `${premiseGap.gap}. ` : ''
  const tokenHint =
    shaped.tokenGap && kernelRejected(out, 'probe_token_not_bypassed') ? `${shaped.tokenGap}. ` : ''
  const overlapHint =
    request.oracle === 'authority_twin_mass_assign' && kernelRejected(out, 'benign_not_distinct')
      ? benignOverlapHintOf(request.input)
      : ''
  const rejectionHint = out.confirmed
    ? out.reason
    : `${out.reason}${mismatch}${premiseHint}${tokenHint}${overlapHint}${armHintOf(oracle)}`
  // The kernel's obligation diff stays its own; the unfilled premise slot or the control-vs-probe operation (or the hint's arm gap) rides beside it.
  const targetFacts = targetMismatch
    ? armTargetMismatchOf(contractOf(oracle), cited, 'control')
    : null
  return withRejectFacts(
    relayCustodyOutcome(out, resolvedPath, receipt ?? null, rejectionHint),
    custody(premiseGap?.subGap ?? targetFacts ?? armGap()),
  )
}

export const settle: ProjectorSettle<TranscriptRound> = ({ core, state, input }) =>
  settleProtocolState(core, state, input)

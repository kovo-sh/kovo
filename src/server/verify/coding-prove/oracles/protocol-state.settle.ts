/**
 * Prove-host `protocol_state` route settlement (`layer: verify`): maps a finished round's role-tagged, host-recorded
 * exchanges onto the untouched protocol-state kernel sub-oracles through the shared non-authz custody adapters
 * (`dispatchNonAuthzCustody`). Each sub-oracle is one `protocol-state/<sub-oracle>.variant.ts` (`ProtocolVariant`,
 * shared kit in `prove-protocol-state-contracts.ts`); this module names the sub-oracle, renders the registry-derived
 * arm choreography into every rejection hint, relays the kernel verdict and applies the variant's confirmation
 * obligation (PGT-E5 `mixed_op_race` causal veto). A round whose `kovo.prove({ twins })` call the host ran names its
 * sub-oracle by its sealed twin kind (`race` / `race_mutual` -> `mixed_op_race`, a serial-first live `race` whose arms
 * carry no effect canary -> `serial_twin_race`, `prerequisite` -> `prerequisite_omission`) unless the oracle itself names one. A variant the causal kernel settles alone (P2-2B-2
 * `jwt_oauth_bypass`) hands back its `evaluateCausalProof` verdict, relayed verbatim. The host never decides a verdict and never reads the script's
 * return value. Settlement params are the round's effective args (`--args` overlaid with `kovo.bind({ params })`);
 * required roles, role synonyms, host mints and params of each sub-oracle come from `ORACLE_SPEC_REGISTRY`.
 */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import {
  dispatchNonAuthzCustody,
  type NonAuthzCustodyOutcome,
} from '../../inline/non-authz-dispatch.ts'
import { assertNever } from '../../../../shared/run-status.ts'
import type { RouteSettle } from '../oracle-module-contract.ts'
import { causalMissRejection } from '../prove-causal-veto.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import {
  type CausalSettled,
  contractOf,
  PROTOCOL_STATE_SUB_ORACLES as SUB_ORACLES,
  ProtocolParamError,
  type ProtocolSubOracle,
  type ProtocolVariant,
  protocolStateSubOracleNamed,
  type ShapeOutcome,
} from '../prove-protocol-state-contracts.ts'
import {
  armGapLines,
  armSubGapsOf,
  armTargetMismatchOf,
  citedArmsOf,
  custodyGapFacts,
  protocolCustodyFactsOf,
  subOracleUnresolvedFacts,
} from '../prove-protocol-state-witness.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import {
  type ResolvedProtocolCustodySubGap,
  type RoundRejectFacts,
  withRejectFacts,
} from '../prove-reject-facts-types.ts'
import { liveSerialTwinRace } from '../prove-protocol-race-settlement.ts'
import { roundTwinsOf, type ProveCallTwins } from '../prove-sealed-round-facts.ts'
import {
  inferPathTemplate,
  roundProbeOf,
  type RoundExecutionResult,
  type RoundState,
} from '../prove-round-state.ts'
import {
  confirmedSettlement,
  rejectedSettlement,
  relayCustodyOutcome,
} from '../prove-terminal-evidence.ts'
import { variant as authorityTwinMassAssign } from './protocol-state/authority-twin-mass-assign.variant.ts'
import { variant as credentialRedemption } from './protocol-state/credential-redemption.variant.ts'
import { variant as csrfBypass } from './protocol-state/csrf-contract.variant.ts'
import { variant as forcedSessionInvalidation } from './protocol-state/forced-session-invalidation.variant.ts'
import { variant as jwtOauthBypass } from './protocol-state/jwt-oauth-contract.variant.ts'
import { variant as mixedOpRace } from './protocol-state/mixed-op-race.variant.ts'
import { variant as prerequisiteOmission } from './protocol-state/prerequisite-omission.variant.ts'
import { variant as serialTwinRace } from './protocol-state/serial-twin-race.variant.ts'
import { variant as stepUpBypass } from './protocol-state/step-up-contract.variant.ts'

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

/** The round's concrete choreography gap lines, rendered FIRST in the rejection hint (empty when arms are present). */
const armGaps = (oracle: ProtocolSubOracle, state: RoundState): string[] =>
  armGapLines(oracle, armSubGapsOf(oracle, contractOf(oracle), state))

/** The `Fix first (<sub-oracle>): ...` hint lead for `gaps` (empty when there is none). */
const fixFirst = (oracle: ProtocolSubOracle, gaps: readonly string[]): string =>
  gaps.length > 0 ? `Fix first (${oracle}): ${gaps.join('; ')}. ` : ''
const armGapHint = (oracle: ProtocolSubOracle, state: RoundState): string =>
  fixFirst(oracle, armGaps(oracle, state))

const named = (v: unknown): ProtocolSubOracle | null =>
  protocolStateSubOracleNamed(
    typeof v === 'string' ? v.trim().toLowerCase() : '',
  ) as ProtocolSubOracle | null

/** The sub-oracle a host twin custody settles through (its run shapes are exactly that sub-oracle's arms). */
function twinSubOracleOf(
  twins: Extract<ProveCallTwins, { kind: 'twins' }>,
  state: Pick<RoundState, 'exchanges' | 'canaries'>,
): ProtocolSubOracle {
  switch (twins.of) {
    case 'race':
      return liveSerialTwinRace(twins, state) ? 'serial_twin_race' : 'mixed_op_race'
    case 'race_mutual':
      return 'mixed_op_race'
    case 'prerequisite':
      return 'prerequisite_omission'
    default:
      return assertNever(twins.of, 'ProveTwinKind')
  }
}

/**
 * The sub-oracle named by the oracle alias, else by the round's sealed `kovo.prove({ twins })` kind, else by `mode`
 * (`protocol_state` + `mode: '<sub-oracle>'`).
 */
function subOracleOf(
  input: Pick<ProofScriptInput, 'oracle' | 'mode'>,
  state: Pick<RoundState, 'proveCalls' | 'exchanges' | 'canaries'>,
): ProtocolSubOracle | null {
  const alias = named(input.oracle)
  if (alias !== null) return alias
  // Only an un-aliased round reads its twin custody (an alias names its sub-oracle whatever the round recorded).
  const twins = roundTwinsOf(state.proveCalls)
  return twins ? twinSubOracleOf(twins, state) : named(input.mode)
}

/** Whether the kernel refused with exactly `code` (its verdict id is `<sub-oracle>_<code>`, never a suffix match). */
const kernelRejected = (out: NonAuthzCustodyOutcome, code: string): boolean =>
  !out.confirmed && out.reasonCode === `${out.oracle}_${code}`

/** A causal kernel verdict relayed verbatim: its typed miss, or a confirmation carrying the cited receipt. */
function relayCausal(
  oracle: ProtocolSubOracle,
  shaped: CausalSettled,
  pathTemplate: string | undefined,
): RoundExecutionResult {
  const probe = roundProbeOf(shaped.cited)
  const resolvedPath = probe ? normalizePathTemplate(probe.path) : pathTemplate
  const v = shaped.causal
  if (!v.ok) return causalMissRejection(resolvedPath, v, 'protocol_state')
  return confirmedSettlement(v.verdict, resolvedPath, oracle, {
    oracle,
    mode: oracle,
    vulnClass: shaped.vulnClass,
    causalFamily: v.family,
    exchangeIds: [...new Set(shaped.cited.map(e => e.exchangeId))],
  })
}

/** `protocol_state` -> `dispatchNonAuthzCustody` -> the untouched `evaluateProtocolStateOracle` verdict, relayed. */
export function settleProtocolState(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const oracle = subOracleOf(input, state)
  const reject = (reasonCode: string, hint: string, facts: RoundRejectFacts | null) =>
    withRejectFacts(rejectedSettlement(pathTemplate, reasonCode, hint, 'protocol_state'), facts)
  if (oracle === null) {
    return reject(
      'missing_protocol_state_oracle',
      `Name the sub-oracle as the oracle or mode: one of [${[...SUB_ORACLES].join(', ')}].`,
      subOracleUnresolvedFacts(input.mode ?? input.oracle),
    )
  }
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
    const hint = `${armGapHint(oracle, state)}${custodyGapFacts(oracle, state)}${armHintOf(oracle)}`
    return reject('missing_protocol_state_custody', hint, custody(armGap()))
  }
  if ('gap' in shaped) {
    const gaps = [...armGaps(oracle, state), shaped.gap]
    const facts =
      shaped.reasonCode === 'missing_protocol_state_custody' ? custodyGapFacts(oracle, state) : ''
    const hint = `${fixFirst(oracle, gaps)}${facts}${armHintOf(oracle)}`
    // The shaper's own typed refusal is the round's cause; a contract arm gap stays the fallback.
    return reject(shaped.reasonCode, hint, custody(shaped.subGap ?? armGap()))
  }
  if ('causal' in shaped) return relayCausal(oracle, shaped, pathTemplate)
  const out = dispatchNonAuthzCustody(shaped.request)
  // The untouched kernel judges first; ONLY its exact refusal of the host-defaulted writer tier is remapped (b13104363).
  if (shaped.writerRoleGap && kernelRejected(out, 'elevated_writer_role_dependent_premise'))
    return reject(
      'missing_protocol_state_custody',
      `${shaped.writerRoleGap}. ${armHintOf(oracle)}`,
      null,
    )
  const cited = shaped.cited.filter((e): e is RecordedRoundExchange => e !== undefined)
  const probe = roundProbeOf(cited)
  const resolvedPath = probe ? normalizePathTemplate(probe.path) : pathTemplate
  const receipt = {
    mode: oracle,
    vulnClass: shaped.vulnClass,
    exchangeIds: [...new Set(cited.map(e => e.exchangeId))],
  }
  const targetGap = shaped.targetGap ? `${shaped.targetGap}. ` : ''
  const targetMismatch = kernelRejected(out, 'target_mismatch')
  const mismatch = targetMismatch ? ` ${citedArmsOf(cited)}${targetGap}` : ' '
  const premiseHint =
    shaped.premiseGap && kernelRejected(out, 'restricted_premise_missing')
      ? `${shaped.premiseGap}. `
      : ''
  const rejectionHint = out.confirmed
    ? out.reason
    : `${armGapHint(oracle, state)}${out.reason}${mismatch}${premiseHint}${armHintOf(oracle)}`
  // The kernel's obligation diff stays its own; the control-vs-probe operation (or the hint's arm gap) rides beside it.
  const targetFacts = targetMismatch
    ? armTargetMismatchOf(contractOf(oracle), cited, 'control')
    : null
  const relayed = withRejectFacts(
    relayCustodyOutcome(out, resolvedPath, receipt, rejectionHint),
    custody(targetFacts ?? armGap()),
  )
  // A confirmation the variant's host obligation refuses is vetoed (never upgraded; PGT-E5 `mixed_op_race`).
  const veto = relayed.confirmed ? variant.vetoConfirmed(core, state, resolvedPath) : null
  return veto ?? relayed
}

/**
 * Hook 1 of a `kovo.diff` round (`KovoDiffDeps.afterControl`): the resolved `control` phase's exchange handed to the
 * variant of the sub-oracle the call names (its oracle, else its `--mode`, which the preflight pins to a mode of the
 * call's own route); a no-op on an explore round or a call naming no sub-oracle. The variant's hook sends only its
 * mode's registry `hostRoles`.
 */
export async function protocolStateDiffAfterControl(
  core: ProveHostCore,
  state: RoundState,
  input: Pick<ProofScriptInput, 'mode'> & Partial<Pick<ProofScriptInput, 'oracle'>>,
  control: RecordedRoundExchange,
): Promise<void> {
  const declared = input.oracle
  if (state.explore || declared === undefined) return
  const oracle = subOracleOf(
    { oracle: declared, ...(input.mode === undefined ? {} : { mode: input.mode }) },
    state,
  )
  if (oracle !== null) await VARIANTS[oracle].diffHooks.afterControl(core, state, control)
}

export const settle: RouteSettle = async ({ core, state, input }) => {
  // Hook 2: the host legs a tag-free `kovo.diff` round leaves to the host go out before the round is shaped.
  const oracle = subOracleOf(input, state)
  if (oracle !== null) await VARIANTS[oracle].diffHooks.beforeSettle(core, state)
  return settleProtocolState(core, state, input)
}

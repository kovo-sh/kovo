/**
 * PGT-E5: the `sensitive_disclosure` prove route (`layer: verify`). It maps a finished round's role-tagged recorded arms
 * and its claimed JSON paths (`kovo.bind({ params })` / `--args`) onto a `SensitiveDisclosureCausalSpec`, records the
 * anonymous control of every exposure through the shared host control spine and binds the citation to its custody. The
 * verdict is `projector/disclosure-settlement.ts` -> `kernel.evaluateCausalProof` (the only source; relayed verbatim).
 *  - `secret_mint`: the first `lowBefore`, `plant` and `exposure` arms; param `fieldPath`; optionally (C101 M2, a
 *    2-role tenant) the first `served` (the owner's) and `withheld` (the viewer's) reads of ONE exact request after
 *    the plant, tagged together or not at all.
 *  - `projection_differential`: the i-th `privileged`, `lowBefore` and `exposure` arms form target i (`>= 2` targets,
 *    equal counts); params `privilegedEntityPath`, `privilegedFieldPath`, `exposureEntityPath`, `exposureFieldPath`.
 * Every producer miss is a typed host reject naming its unarmed reason; the host never judges a status or a body.
 */
import type { ProjectorSettlementContext } from './oracle-module-contract.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import {
  bindSensitiveDisclosureSpec,
  type DisclosureCodecPath,
  type DisclosureTargetIds,
  type SensitiveDisclosureCausalSpec,
} from './prove-causal-disclosure-producer.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { oracleModeContractsOf } from './prove-oracle-routing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { contractRoleSlotGap } from './prove-role-arity.ts'
import { armPlannedAnonReplay } from './prove-neg-control-planner.ts'
import {
  evaluateBoundDisclosure,
  SENSITIVE_DISCLOSURE_ORACLE,
  type PreparedDisclosure,
  type SensitiveDisclosureCausalSettlement,
} from './projector/disclosure-settlement.ts'

const ORACLE = SENSITIVE_DISCLOSURE_ORACLE
const SECRET_MINT = 'secret_mint'
const PROJECTION = 'projection_differential'

/** The round's claim: a spec plus its exposure arms, or the host gap naming what is missing. */
type DisclosureClaim =
  | {
      readonly kind: 'claim'
      readonly spec: SensitiveDisclosureCausalSpec
      readonly exposures: readonly RecordedProveExchange[]
    }
  | { readonly kind: 'gap'; readonly reasonCode: string; readonly hint: string }

class ClaimGap extends Error {
  readonly reasonCode: string
  constructor(reasonCode: string, hint: string) {
    super(hint)
    this.reasonCode = reasonCode
  }
}

function pathParam(args: Readonly<Record<string, unknown>>, key: string): DisclosureCodecPath {
  const raw = args[key]
  if (typeof raw !== 'string' && !Array.isArray(raw))
    throw new ClaimGap(
      'missing_disclosure_claim',
      `Name the claimed JSON path: kovo.bind({ params: { ${key} } }) or --args ${key}.`,
    )
  try {
    return parseProveJsonPath(raw as string | readonly string[])
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    throw new ClaimGap('missing_disclosure_claim', `${key}: ${err.message}`)
  }
}

/** A projection differential's per-role arity: one privileged / lowBefore / exposure arm per entity, >= 2 entities. */
const PROJECTION_MIN_ARMS: Readonly<Record<string, number>> = {
  privileged: 2,
  lowBefore: 2,
  exposure: 2,
}

function claimOf(core: ProveHostCore, state: RoundState, mode: string): DisclosureClaim {
  const modes = oracleModeContractsOf(ORACLE, mode)
  const armsOf = (role: string): RecordedProveExchange[] => {
    const tags = new Set([role, ...modes.flatMap(m => m.roleAliases[role] ?? [])])
    return state.exchanges.filter(e => e.roleTag !== undefined && tags.has(e.roleTag))
  }
  const arms = (role: string): [RecordedProveExchange, ...RecordedProveExchange[]] => {
    const [first, ...rest] = armsOf(role)
    if (first === undefined)
      throw new ClaimGap(
        'missing_witness_role',
        `Bind the ${role} arm: kovo.bind({ ${role}: res }).`,
      )
    return [first, ...rest]
  }
  const args = effectiveProveArgs(state.bindings)
  try {
    if (mode === SECRET_MINT) {
      const exposure = arms('exposure')[0]
      const [served, withheld] = [armsOf('served')[0], armsOf('withheld')[0]]
      if ((served === undefined) !== (withheld === undefined))
        throw new ClaimGap(
          'missing_witness_role',
          'Bind both arms: kovo.bind({ served: a, withheld: b }).',
        )
      return {
        kind: 'claim',
        exposures: [exposure],
        spec: {
          mode: SECRET_MINT,
          plant: arms('plant')[0].exchangeId,
          lowBefore: arms('lowBefore')[0].exchangeId,
          exposure: exposure.exchangeId,
          fieldPath: pathParam(args, 'fieldPath'),
          withheldPair:
            served === undefined || withheld === undefined
              ? { kind: 'untagged' }
              : { kind: 'tagged', served: served.exchangeId, withheld: withheld.exchangeId },
        },
      }
    }
    const privileged = arms('privileged')
    const lowBefore = arms('lowBefore')
    const exposures = arms('exposure')
    if (privileged.length !== lowBefore.length || privileged.length !== exposures.length)
      throw new ClaimGap(
        'ambiguous_witness_role',
        `Tag one privileged, lowBefore and exposure arm per entity (got ${privileged.length} / ` +
          `${lowBefore.length} / ${exposures.length}).`,
      )
    const target = (i: number): DisclosureTargetIds => ({
      privileged: privileged[i]!.exchangeId,
      lowBefore: lowBefore[i]!.exchangeId,
      exposure: exposures[i]!.exchangeId,
    })
    if (privileged.length < 2)
      throw new ClaimGap(
        'missing_witness_role',
        `A projection differential needs >= ${PROJECTION_MIN_ARMS['privileged']} entities.`,
      )
    const [, , ...rest] = privileged
    return {
      kind: 'claim',
      exposures,
      spec: {
        mode: PROJECTION,
        privilegedSite: {
          entityPath: pathParam(args, 'privilegedEntityPath'),
          fieldPath: pathParam(args, 'privilegedFieldPath'),
        },
        exposureSite: {
          entityPath: pathParam(args, 'exposureEntityPath'),
          fieldPath: pathParam(args, 'exposureFieldPath'),
        },
        targets: [target(0), target(1), ...rest.map((_, i) => target(i + 2))],
      },
    }
  } catch (err) {
    if (!(err instanceof ClaimGap)) throw err
    core.onCounter?.(`coding_prove.sensitive_disclosure.claim_gap.${err.reasonCode}`)
    return { kind: 'gap', reasonCode: err.reasonCode, hint: err.message }
  }
}

/**
 * Everything a `sensitive_disclosure` round needs from the wire before it settles: its claim, the anonymous replay of
 * every exposure, and the citation's host binding (which may send one third-tenant control).
 */
export async function prepareSensitiveDisclosure({
  core,
  state,
  input,
}: ProjectorSettlementContext): Promise<PreparedDisclosure> {
  const rejected = (result: RoundExecutionResult): PreparedDisclosure => ({
    kind: 'rejected',
    result,
  })
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const mode = input.mode ?? SECRET_MINT
  if (mode !== SECRET_MINT && mode !== PROJECTION)
    return rejected(
      rejectedSettlement(
        pathTemplate,
        'missing_disclosure_claim',
        `Name the mode: ${SECRET_MINT} or ${PROJECTION}.`,
      ),
    )
  const claim = claimOf(core, state, mode)
  if (claim.kind === 'gap')
    return rejected(
      withRejectFacts(
        rejectedSettlement(pathTemplate, claim.reasonCode, claim.hint),
        claim.reasonCode === 'missing_witness_role'
          ? contractRoleSlotGap(
              core.personaMap.keys(),
              state.exchanges,
              oracleModeContractsOf(ORACLE, mode),
              mode === PROJECTION ? PROJECTION_MIN_ARMS : {},
            )
          : null,
      ),
    )
  // The producer cites each exposure's latest anonymous replay after the owner arm (the host records it here).
  for (const exposure of claim.exposures) await armPlannedAnonReplay(core, state, input, exposure)
  return {
    kind: 'claimed',
    mode,
    exposurePath: claim.exposures[0]!.path,
    bound: await bindSensitiveDisclosureSpec(core, state, claim.spec),
  }
}

/**
 * PGT-E2: settle an authorized-read `sensitive_disclosure` (`secret_mint` / `projection_differential` across an
 * `outranked_peer_denied` or, C101 M2, a 2-role `role_withheld_projection` boundary; or, canary-less custody W2, a
 * cross-tenant `secret_mint` under a third-tenant `peer_denied` control) on `kernel.evaluateCausalProof`. The host only binds the citation to its custody
 * and cites the round's raw ledger (`prove-causal-disclosure-producer.ts`); the kernel seals, mints every arm, decides.
 */
export async function settleSensitiveDisclosureCausal(
  core: ProveHostCore,
  state: RoundState,
  spec: SensitiveDisclosureCausalSpec,
): Promise<SensitiveDisclosureCausalSettlement> {
  return evaluateBoundDisclosure(core, state, await bindSensitiveDisclosureSpec(core, state, spec))
}

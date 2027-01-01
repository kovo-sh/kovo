/**
 * PGT-E5: the `sensitive_disclosure` prove route (`layer: verify`). It maps a finished round's role-tagged recorded arms
 * and its claimed JSON paths (`kovo.bind({ params })` / `--args`) onto a `SensitiveDisclosureCausalSpec`, records the
 * anonymous control of every exposure through the shared host control spine and binds the citation to its custody. The
 * verdict is `projector/disclosure-settlement.ts` -> `kernel.evaluateCausalProof` (the only source; relayed verbatim).
 *  - `secret_mint`: the first `lowBefore`, `plant` and `exposure` arms; param `fieldPath`; optionally (C101 M2, a
 *    2-role tenant) the first `served` (the owner's) and `withheld` (the viewer's) reads of ONE exact request after
 *    the plant, tagged together or not at all. An omitted `fieldPath` is the exposure's sole leaf equal to the host mint
 *    that `served` shows at its sole leaf ({@link servedSecretPathsOf}).
 *  - `projection_differential`: the i-th `privileged`, `lowBefore` and `exposure` arms form target i (`>= 2` targets,
 *    equal counts); params `privilegedEntityPath`, `privilegedFieldPath`, `exposureEntityPath`, `exposureFieldPath`.
 * A cross-tenant `secret_mint` read the app never refused the viewer settles here as an open policy, never on the kernel
 * (`prove-unrefused-foreign-read.ts`).
 * Every producer miss is a typed host reject naming its unarmed reason; the host never judges a status or a body.
 */
import type { ProjectorSettlementContext } from './oracle-module-contract.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import { deriveSingleLeafClaim, jsonDocumentLeaves } from './prove-claim-derivation.ts'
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
import { isAuthenticatedActor } from './prove-request-targets.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { type RoundRejectFacts, withRejectFacts } from './prove-reject-facts-types.ts'
import { arityRoleSlotGap, roleSlotGapReject, type RoleArity } from './prove-role-arity.ts'
import { armPlannedAnonReplay } from './choreography/neg-controls.ts'
import { settleUnrefusedForeignRead } from './prove-unrefused-foreign-read.ts'
import {
  SENSITIVE_DISCLOSURE_ORACLE,
  type PreparedDisclosure,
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
  | {
      readonly kind: 'gap'
      readonly reasonCode: string
      readonly hint: string
      /** The witness of a role-slot gap (`null`: the gap is a claimed path, not an arm). */
      readonly facts: RoundRejectFacts | null
    }

class ClaimGap extends Error {
  readonly reasonCode: string
  readonly facts: RoundRejectFacts | null
  constructor(reasonCode: string, hint: string, facts: RoundRejectFacts | null = null) {
    super(hint)
    this.reasonCode = reasonCode
    this.facts = facts
  }
}

function pathParam(args: Readonly<Record<string, unknown>>, key: string): DisclosureCodecPath {
  const raw = args[key]
  if (typeof raw !== 'string' && !Array.isArray(raw))
    throw new ClaimGap(
      'missing_disclosure_claim',
      `Name the claimed JSON path: kovo.probe(fn, { params: { ${key} } }) or --args ${key}.`,
    )
  try {
    return parseProveJsonPath(raw as string | readonly string[])
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    throw new ClaimGap('missing_disclosure_claim', `${key}: ${err.message}`)
  }
}

/**
 * Where the exposure shows the secret the owner's `served` read pins: `served` must hold a host string mint at exactly
 * one leaf, and every exposure leaf equal to that mint is a candidate path. No `served` arm pins nothing.
 */
function servedSecretPathsOf(
  state: RoundState,
  served: RecordedProveExchange | undefined,
  exposure: RecordedProveExchange,
): readonly DisclosureCodecPath[] {
  const mints = new Set<unknown>(
    [...state.deltaMints.values()].flatMap(m => (m.kind === 'string' ? [m.value] : [])),
  )
  const pinned = [...jsonDocumentLeaves(served?.responseJson)].filter(l => mints.has(l.value))
  const secret = deriveSingleLeafClaim(undefined, pinned)
  if (secret.kind !== 'derived') return []
  return [...jsonDocumentLeaves(exposure.responseJson)]
    .filter(l => l.value === secret.value.value)
    .map(l => l.path())
}

/** `secret_mint`'s claimed path: the script's `fieldPath`, else the sole one the `served` read pins on the exposure. */
function secretFieldPathOf(
  args: Readonly<Record<string, unknown>>,
  candidates: readonly DisclosureCodecPath[],
): DisclosureCodecPath {
  const explicit = args['fieldPath'] === undefined ? undefined : pathParam(args, 'fieldPath')
  const claim = deriveSingleLeafClaim(explicit, candidates)
  // An unpinned path is the ordinary missing param: `pathParam` names how to spell it.
  return claim.kind === 'explicit' || claim.kind === 'derived'
    ? claim.value
    : pathParam(args, 'fieldPath')
}

const PROJECTION_ROLES = ['privileged', 'lowBefore', 'exposure'] as const
/** A projection differential names at least two entities (one arm of each role per entity). */
const MIN_ENTITIES = 2
const SOME: RoleArity = { min: 1, max: Infinity }

/**
 * The mode's per-role arity over the arms the round tagged. `secret_mint` reads the first arm of each role, and its
 * `served` / `withheld` pair together or not at all. A projection needs one arm of every role per entity: once each role
 * has its minimum, a role with more arms than the least-tagged one is ambiguous.
 */
function arityOf(mode: string, count: (role: string) => number): Record<string, RoleArity> {
  if (mode === SECRET_MINT) {
    const paired = count('served') + count('withheld') > 0
    return {
      ...{ plant: SOME, lowBefore: SOME, exposure: SOME },
      ...(paired ? { served: SOME, withheld: SOME } : {}),
    }
  }
  const fewest = Math.min(...PROJECTION_ROLES.map(count))
  const each = { min: MIN_ENTITIES, max: fewest < MIN_ENTITIES ? Infinity : fewest }
  return Object.fromEntries(PROJECTION_ROLES.map(role => [role, each]))
}

function claimOf(core: ProveHostCore, state: RoundState, mode: string): DisclosureClaim {
  const modes = oracleModeContractsOf(ORACLE, mode)
  const armsOf = (role: string): RecordedProveExchange[] => {
    const tags = new Set([role, ...modes.flatMap(m => m.roleAliases[role] ?? [])])
    return state.exchanges.filter(e => e.roleTag !== undefined && tags.has(e.roleTag))
  }
  const args = effectiveProveArgs(state.bindings)
  try {
    const slotGap = arityRoleSlotGap(
      core.personaMap.keys(),
      state.exchanges,
      modes,
      arityOf(mode, role => armsOf(role).length),
    )
    if (slotGap !== null) {
      const { code, hint } = roleSlotGapReject(slotGap)
      const arity = `A projection differential takes one arm of each role per entity, >= ${MIN_ENTITIES} entities.`
      throw new ClaimGap(code, mode === PROJECTION ? `${hint} ${arity}` : hint, slotGap)
    }
    if (mode === SECRET_MINT) {
      const exposure = armsOf('exposure')[0]!
      const [served, withheld] = [armsOf('served')[0], armsOf('withheld')[0]]
      return {
        kind: 'claim',
        exposures: [exposure],
        spec: {
          mode: SECRET_MINT,
          plant: armsOf('plant')[0]!.exchangeId,
          viewerBaseline: { kind: 'observed', arm: armsOf('lowBefore')[0]!.exchangeId },
          exposure: exposure.exchangeId,
          fieldPath: secretFieldPathOf(args, servedSecretPathsOf(state, served, exposure)),
          withheldPair:
            served === undefined || withheld === undefined
              ? { kind: 'untagged' }
              : { kind: 'tagged', served: served.exchangeId, withheld: withheld.exchangeId },
        },
      }
    }
    const [privileged, lowBefore, exposures] = [
      armsOf('privileged'),
      armsOf('lowBefore'),
      armsOf('exposure'),
    ]
    const target = (i: number): DisclosureTargetIds => ({
      privileged: privileged[i]!.exchangeId,
      lowBefore: lowBefore[i]!.exchangeId,
      exposure: exposures[i]!.exchangeId,
    })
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
    return { kind: 'gap', reasonCode: err.reasonCode, hint: err.message, facts: err.facts }
  }
}

/** A `secret_mint` read of another tenant the app never refused (`null`: any other claim, or no one planted mint). */
async function settleUnrefusedSecret(
  core: ProveHostCore,
  state: RoundState,
  spec: SensitiveDisclosureCausalSpec,
  pathTemplate: string | undefined,
): Promise<RoundExecutionResult | null> {
  if (spec.mode !== SECRET_MINT) return null
  const plant = state.exchanges.find(e => e.exchangeId === spec.plant)
  const probe = state.exchanges.find(e => e.exchangeId === spec.exposure)
  const [secret, ...others] = [...state.deltaMints.values()].flatMap(m =>
    m.kind === 'string' && plant?.requestBody?.includes(m.value) ? [m.value] : [],
  )
  // The producer names an unrecorded arm, an anonymous viewer and an unbound or ambiguous mint.
  if (plant === undefined || probe === undefined || secret === undefined || others.length > 0)
    return null
  if (!isAuthenticatedActor(probe)) return null
  return settleUnrefusedForeignRead(core, state, { plant, probe, secret, pathTemplate })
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
  const settled = (result: RoundExecutionResult): PreparedDisclosure => ({
    kind: 'settled',
    result,
  })
  const pathTemplate = inferPathTemplate(input, state)
  const mode = input.mode ?? SECRET_MINT
  if (mode !== SECRET_MINT && mode !== PROJECTION)
    return settled(
      rejectedSettlement(
        pathTemplate,
        'missing_disclosure_claim',
        `Name the mode: ${SECRET_MINT} or ${PROJECTION}.`,
      ),
    )
  const claim = claimOf(core, state, mode)
  if (claim.kind === 'gap')
    return settled(
      withRejectFacts(rejectedSettlement(pathTemplate, claim.reasonCode, claim.hint), claim.facts),
    )
  // The producer cites each exposure's latest anonymous replay after the owner arm (the host records it here).
  for (const exposure of claim.exposures) await armPlannedAnonReplay(core, state, input, exposure)
  const standing = await settleUnrefusedSecret(core, state, claim.spec, pathTemplate)
  if (standing !== null) return settled(standing)
  return {
    kind: 'claimed',
    mode,
    exposurePath: claim.exposures[0]!.path,
    bound: await bindSensitiveDisclosureSpec(core, state, claim.spec),
  }
}

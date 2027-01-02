/**
 * Prove-host `protocol_state` `prerequisite_omission` arm shaping (`layer: verify`). A round records three sibling
 * runs (the kernel requires host order refusal < omission < control), each opened by its own `role:'freshState'` setup
 * and bracketed by `beforeRead` / `afterRead` readbacks: the control run carries the tagged `prerequisite` and
 * `terminal`, the omission run carries the tagged `omission` terminal, and the third run is the refusal run. A round that
 * marked its arms with the primitives' own slots reads the same way: the marked `probe` is the omission terminal, and the
 * `control` of the prerequisite's run is its terminal ({@link armOf}; an explicit tag always wins). The
 * refusal run's terminal is derived deterministically by `foldRequestKey` matching against the control run's recorded
 * request, never from a script's thunk return values. The ONE boundary this producer can build is the kernel's only
 * confirming one (`restricted_transition_premise`: a host-verified restricted-field premise binds the omission's sole
 * written field to the `params.leafPath` effect); a cross-actor gate or a conserved cost proves the prerequisite
 * guards something, never that the sibling request reached it, so neither is offered. Every field is a host fact
 * (fact-log timing, host mints, recorded exchanges, host-verified premises) or stays absent so the kernel rejects
 * fail-closed; the host never decides a verdict.
 */
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'
import type {
  ProtocolReadArm,
  ProtocolStateOracleRequest,
} from '../../kernel/oracles/protocol-state.ts'
import * as H from '../../kernel/oracles/protocol-state-helpers.ts'
import { decodeOp } from '../../kernel/oracles/protocol-state-mass-premise.ts'
import { foldRequestKey } from '../../kernel/support/protocol-state-fresh-state.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { roundHostOrder } from './prove-host-order.ts'
import {
  sourceAuthorityTwinPremise,
  type UnresolvedRestrictedPremise,
} from './prove-mass-assign-premise.ts'
import { writerAuthorityPrivilege } from './prove-persona-privilege.ts'
import { freshStateOf, mutationCanariesOf } from './prove-protocol-race-settlement.ts'
import {
  paramsOf,
  pathArg,
  protocolArmOf,
  type ShapeOutcome,
} from './prove-protocol-state-contracts.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

type Ex = RecordedRoundExchange
type Run = { readonly fresh: Ex; readonly xs: readonly Ex[] }
type Token = { readonly id: string; readonly token: string }

const RUN_FIX =
  'three sibling runs in order refusal < omission < control, each opened by its own freshState setup ' +
  "(kovo.control('freshState', fn)) and bracketed by beforeRead / afterRead GET readbacks: refusal = the control " +
  "terminal request with no prerequisite (kovo.control('terminal', fn)), omission = a DIFFERENT terminal request " +
  'writing only params.restrictedWritePath (kovo.probe(fn, { observe })), control = the prerequisite then the terminal ' +
  "(kovo.control('prerequisite', fn), kovo.control('terminal', fn))"

const gap = (detail: string, reasonCode = 'missing_protocol_state_custody'): ShapeOutcome => ({
  gap: `prerequisite_omission ${detail}: ${RUN_FIX}`,
  reasonCode,
  subGap: null,
})

/** Runs in host seq order: each `freshState` opens one and every later exchange joins it until the next setup. */
function runsOf(exchanges: readonly Ex[]): Run[] {
  const runs: { fresh: Ex; xs: Ex[] }[] = []
  for (const ex of [...exchanges].sort((a, b) => a.seq - b.seq)) {
    if (ex.roleTag === 'freshState') runs.push({ fresh: ex, xs: [] })
    else runs.at(-1)?.xs.push(ex)
  }
  return runs
}

const tagged = (run: Run, role: string): Ex | undefined => run.xs.find(x => x.roleTag === role)
/**
 * A run's arm by its own `role`, else by the primitive slot that marks it when no run of the round holds `role`: a round
 * never mixes the two spellings of one arm, so a second candidate is never picked over the named one.
 */
const armOf = (runs: readonly Run[], run: Run, role: string, slot: string): Ex | undefined =>
  runs.some(r => tagged(r, role)) ? tagged(run, role) : tagged(run, slot)
const after = (run: Run, ex: Ex | undefined, role: string): Ex | undefined =>
  ex ? run.xs.find(x => x.seq > ex.seq && x.roleTag === role) : undefined

/**
 * `prerequisite_omission` custody over the round's three runs (`timed` = the settlement's host-timed kernel arm of one
 * exchange). Witness: the `params.leafPath` `state_leaf_transition`. Boundary: the restricted-field premise over
 * `params.restrictedWritePath`.
 */
export function shapePrerequisiteOmission(
  core: ProveHostCore,
  state: RoundState,
  timed: (ex: Ex) => ProtocolReadArm,
): ShapeOutcome {
  const params = paramsOf(state)
  const malformed = (name: string, detail: string): ShapeOutcome => ({
    gap: `param ${name} ${detail}`,
    reasonCode: 'protocol_state_param_malformed',
    subGap: { gap: 'param_malformed', name },
  })
  // R3-05 P0 pmr-32b290248004: the kernel confirms only the restricted-field premise, so a cross-actor gate or a
  // conserved-cost boundary is refused here (never a round that can only end `effect_unattributed`).
  if (params['boundary'] !== undefined)
    return malformed(
      'boundary',
      `${JSON.stringify(params['boundary'])}: not a prerequisite_omission param (the restricted-field premise over ` +
        'params.restrictedWritePath is the only boundary that ties the effect to the gated step)',
    )
  const leafPath = pathArg(state, 'leafPath')
  if (leafPath.length === 0)
    return malformed('leafPath', 'missing: name the readback leaf the restricted write moves')
  const runs = runsOf(state.exchanges)
  const terminalOf = (r: Run) => armOf(runs, r, 'terminal', 'control')
  const omissionOf = (r: Run) => armOf(runs, r, 'omission', 'probe')
  const control = runs.find(r => tagged(r, 'prerequisite') && terminalOf(r))
  const omission = runs.find(r => r !== control && omissionOf(r))
  const rest = runs.filter(r => r !== control && r !== omission)
  if (runs.length !== 3 || !control || !omission || rest.length !== 1)
    return gap(`needs exactly 3 runs (recorded ${runs.length})`)
  const refusal = rest[0]!
  const canaries = mutationCanariesOf(state)
  const reads = (r: Run) => [r.xs.find(x => x.roleTag === 'beforeRead'), tagged(r, 'afterRead')]
  const tokens = new Map<Run, Token | null>(
    runs.map(r => {
      const rb = reads(r).filter((x): x is Ex => x !== undefined)
      return [r, rb.length === 2 ? freshStateOf(r.fresh, rb, canaries, state.fork.scopes) : null]
    }),
  )
  const unfresh = runs.filter(r => !tokens.get(r)).map(r => r.fresh.exchangeId)
  if (unfresh.length > 0)
    return gap(
      `freshState ${unfresh.join(', ')} minted no state its readbacks carry`,
      'race_fresh_state_unbound',
    )
  const key = (ex: Ex, run: Run) => foldRequestKey(timed(ex), null, tokens.get(run)!.token, H)
  const cTerminal = terminalOf(control)!
  const prereq = tagged(control, 'prerequisite')!
  const oTerminal = omissionOf(omission)!
  const want = key(cTerminal, control)
  const [rBefore] = reads(refusal)
  const rTerminal = refusal.xs.find(
    x => x.seq > (rBefore?.seq ?? Infinity) && key(x, refusal) === want,
  )
  if (!rTerminal) return gap('records no refusal-run replay of the control terminal request')
  const runOf = (r: Run, terminal: Ex) => {
    const [before, afterRead] = [reads(r)[0], after(r, terminal, 'afterRead')]
    if (!before || !afterRead) return null
    const setup = { exchange: timed(r.fresh), token: tokens.get(r)!.token }
    return {
      setup,
      beforeReadback: timed(before),
      terminal: timed(terminal),
      afterReadback: timed(afterRead),
    }
  }
  const [c, r, o] = [
    runOf(control, cTerminal),
    runOf(refusal, rTerminal),
    runOf(omission, oTerminal),
  ]
  if (!c || !r || !o) return gap('records a terminal with no later afterRead readback in its run')
  const boundary = restrictedPremiseOf(core, state, oTerminal)
  const input = {
    control: { ...c, prerequisite: timed(prereq) },
    refusal: r,
    omission: o,
    witness: { kind: 'state_leaf_transition', leafPath } as const,
    boundary: boundary.boundary,
    transcript: state.exchanges.map(timed),
  }
  const cited = [...runs.flatMap(r => [r.fresh, ...r.xs]), boundary.evidence]
  return {
    request: { family: 'protocol_state', input: { oracle: 'prerequisite_omission', input } },
    cited,
    probe: oTerminal,
    vulnClass: 'business_logic',
    ...(boundary.premiseGap ? { premiseGap: boundary.premiseGap } : {}),
  }
}

/**
 * The kernel's ONLY confirming boundary: the cross-actor-gate and conserved-cost variants reject `effect_unattributed`
 * (no host premise ties the reproduced leaf to the gated step), so this seam cannot construct them.
 */
type RestrictedBoundary = Extract<
  Extract<ProtocolStateOracleRequest, { oracle: 'prerequisite_omission' }>['input']['boundary'],
  { readonly kind: 'restricted_transition_premise' }
>

/** The omission writer's authority and the host-verified restricted-field premise (absent stays `null`: kernel rejects). */
function restrictedPremiseOf(
  core: ProveHostCore,
  state: RoundState,
  omission: Ex,
): {
  boundary: RestrictedBoundary
  evidence?: RecordedRoundExchange
  premiseGap?: UnresolvedRestrictedPremise
} {
  const restrictedWritePath = pathArg(state, 'restrictedWritePath')
  const writer = personaInfoOf(core, omission.actorPersona)
  const sourced = sourceAuthorityTwinPremise({
    core,
    bindings: state.bindings,
    exchanges: state.exchanges,
    probe: omission,
    fieldPath: restrictedWritePath,
    opId: decodeOp(protocolArmOf(core, state, omission)).opId,
    hostOrder: id => roundHostOrder(state, id),
  })
  const writerAuthority = writer.authenticated
    ? {
        hostVerified: attestHostVerifiedPremise('writer_authority'),
        principalId: omission.actorPersona,
        privilege: writerAuthorityPrivilege(writer),
        tenant: writer.tenant,
      }
    : null
  return {
    boundary: {
      kind: 'restricted_transition_premise',
      restrictedWritePath,
      writerAuthority,
      restrictedFieldPremise: sourced.kind === 'unresolved' ? null : sourced.premise,
    },
    ...(sourced.kind === 'resolved' ? { evidence: sourced.evidence } : {}),
    ...(sourced.kind === 'unresolved' ? { premiseGap: sourced } : {}),
  }
}

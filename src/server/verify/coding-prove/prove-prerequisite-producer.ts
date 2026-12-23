/**
 * Prove-host `protocol_state` `prerequisite_omission` arm shaping (`layer: verify`). A round records three sibling
 * runs (the kernel requires host order refusal < omission < control), each opened by its own `role:'freshState'` setup
 * and bracketed by `beforeRead` / `afterRead` readbacks: the control run carries the tagged `prerequisite` and
 * `terminal`, the omission run carries the tagged `omission` terminal, and the third run is the refusal run. The refusal run's terminal (and, for `cross_actor_gate`,
 * the terminal actor's denied prerequisite replay after it) are derived deterministically by `foldRequestKey` matching
 * against the control run's recorded requests, never from a script's thunk return values. Every field is a host fact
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
import { prerequisiteRequestShape } from '../../kernel/support/protocol-state-prerequisite.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { sourceAuthorityTwinPremise } from './prove-mass-assign-premise.ts'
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

const BOUNDARIES = ['cross_actor_gate', 'cost_bypass', 'restricted_transition_premise'] as const
type BoundaryKind = (typeof BOUNDARIES)[number]

const RUN_FIX =
  'three sibling runs in order refusal < omission < control, each opened by its own freshState setup ' +
  '(kovo.bind({ freshState: res })) and bracketed by beforeRead / afterRead GET readbacks: refusal = the control ' +
  "terminal request with no prerequisite (then, for cross_actor_gate, the terminal actor's own prerequisite replay), " +
  'omission = a DIFFERENT terminal request (kovo.bind({ omission })), control = the prerequisite then the terminal ' +
  '(kovo.bind({ prerequisite }), kovo.bind({ terminal }))'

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
const after = (run: Run, ex: Ex | undefined, role: string): Ex | undefined =>
  ex ? run.xs.find(x => x.seq > ex.seq && x.roleTag === role) : undefined

/**
 * `prerequisite_omission` custody over the round's three runs (`timed` = the settlement's host-timed kernel arm of one
 * exchange). Witness: `params.leafPath` names a `state_leaf_transition`; else each terminal carries its own
 * `kovo.mint('mutationCanary')` (`persisted_canary`). Boundary: `params.boundary`.
 */
export function shapePrerequisiteOmission(
  core: ProveHostCore,
  state: RoundState,
  timed: (ex: Ex) => ProtocolReadArm,
): ShapeOutcome {
  const boundaryKind = paramsOf(state)['boundary']
  if (!BOUNDARIES.includes(boundaryKind as BoundaryKind)) {
    const subGap = { gap: 'param_malformed', name: 'boundary' } as const
    const detail = `param boundary ${JSON.stringify(boundaryKind)}: expected one of [${BOUNDARIES.join(', ')}]`
    return { gap: detail, reasonCode: 'protocol_state_param_malformed', subGap }
  }
  const leafPath = paramsOf(state)['leafPath'] === undefined ? null : pathArg(state, 'leafPath')
  const runs = runsOf(state.exchanges)
  const control = runs.find(r => tagged(r, 'prerequisite') && tagged(r, 'terminal'))
  const omission = runs.find(r => r !== control && tagged(r, 'omission'))
  const rest = runs.filter(r => r !== control && r !== omission)
  if (runs.length !== 3 || !control || !omission || rest.length !== 1)
    return gap(`needs exactly 3 runs (recorded ${runs.length})`)
  const refusal = rest[0]!
  const canaries = mutationCanariesOf(state)
  const setupHandles = new Set(runs.flatMap(r => r.fresh.usedHandles))
  /** The ONE host-minted `mutationCanary` a terminal carried beyond its run's setup (`null` for a leaf witness). */
  const canaryOf = (ex: Ex): string | null => {
    if (leafPath) return null
    const own = [...new Set(ex.usedHandles)].filter(h => canaries.has(h) && !setupHandles.has(h))
    return own.length === 1 ? canaries.get(own[0]!)! : null
  }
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
  const key = (ex: Ex, run: Run) =>
    foldRequestKey(timed(ex), canaryOf(ex), tokens.get(run)!.token, H)
  const cTerminal = tagged(control, 'terminal')!
  const prereq = tagged(control, 'prerequisite')!
  const oTerminal = tagged(omission, 'omission')!
  const want = key(cTerminal, control)
  const [rBefore] = reads(refusal)
  const rTerminal = refusal.xs.find(
    x => x.seq > (rBefore?.seq ?? Infinity) && key(x, refusal) === want,
  )
  if (!rTerminal) return gap('records no refusal-run replay of the control terminal request')
  const prereqShape = prerequisiteRequestShape(key(prereq, control), 'request')
  const denied = refusal.xs.find(
    x =>
      x.seq > rTerminal.seq &&
      x.actorPersona === cTerminal.actorPersona &&
      prerequisiteRequestShape(key(x, refusal), 'request') === prereqShape,
  )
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
  const own = [cTerminal, rTerminal, oTerminal].map(canaryOf)
  if (!leafPath && own.some(v => v === null))
    return gap("terminal(s) must each carry exactly one own kovo.mint('mutationCanary') handle")
  const witness = leafPath
    ? ({ kind: 'state_leaf_transition', leafPath } as const)
    : ({
        kind: 'persisted_canary',
        controlCanary: own[0]!,
        refusalCanary: own[1]!,
        omissionCanary: own[2]!,
      } as const)
  const boundary = boundaryOf(core, state, boundaryKind as BoundaryKind, {
    denied,
    afterPrereq: after(control, prereq, 'afterPrerequisiteRead'),
    omission: oTerminal,
    timed,
  })
  if (typeof boundary === 'string') return gap(boundary)
  const input = {
    control: { ...c, prerequisite: timed(prereq) },
    refusal: r,
    omission: o,
    witness,
    boundary: boundary.boundary,
    transcript: state.exchanges.map(timed),
  }
  const cited = [...runs.flatMap(r => [r.fresh, ...r.xs]), boundary.evidence]
  return {
    request: { family: 'protocol_state', input: { oracle: 'prerequisite_omission', input } },
    cited,
    vulnClass: 'business_logic',
    ...(boundary.premiseGap ? { premiseGap: boundary.premiseGap } : {}),
  }
}

type Boundary = Extract<
  ProtocolStateOracleRequest,
  { oracle: 'prerequisite_omission' }
>['input']['boundary']

/**
 * The declared boundary's host facts (the derived denied replay, the cost readback, or the host-verified premise),
 * else the choreography gap.
 */
function boundaryOf(
  core: ProveHostCore,
  state: RoundState,
  kind: BoundaryKind,
  at: {
    readonly denied: Ex | undefined
    readonly afterPrereq: Ex | undefined
    readonly omission: Ex
    readonly timed: (ex: Ex) => ProtocolReadArm
  },
): { boundary: Boundary; evidence?: RecordedRoundExchange; premiseGap?: string } | string {
  switch (kind) {
    case 'cross_actor_gate':
      if (!at.denied)
        return 'records no terminal-actor replay of the prerequisite after the refusal'
      return { boundary: { kind, actorDeniedPrerequisite: at.timed(at.denied) } }
    case 'cost_bypass':
      if (!at.afterPrereq)
        return 'cost_bypass records no afterPrerequisiteRead between prerequisite and terminal'
      return {
        boundary: {
          kind,
          costLeafPath: pathArg(state, 'costLeafPath'),
          afterPrerequisiteReadback: at.timed(at.afterPrereq),
        },
      }
    case 'restricted_transition_premise': {
      const restrictedWritePath = pathArg(state, 'restrictedWritePath')
      const writer = personaInfoOf(core, at.omission.actorPersona)
      const sourced = sourceAuthorityTwinPremise({
        core,
        bindings: state.bindings,
        exchanges: state.exchanges,
        probe: at.omission,
        fieldPath: restrictedWritePath,
        opId: decodeOp(protocolArmOf(core, state, at.omission)).opId,
        hostOrder: id => roundHostOrder(state, id),
      })
      const writerAuthority = writer.authenticated
        ? {
            hostVerified: attestHostVerifiedPremise('writer_authority'),
            principalId: at.omission.actorPersona,
            privilege: writerAuthorityPrivilege(writer),
            tenant: writer.tenant,
          }
        : null
      return {
        boundary: {
          kind,
          restrictedWritePath,
          writerAuthority,
          restrictedFieldPremise: sourced.kind === 'unresolved' ? null : sourced.premise,
        },
        ...(sourced.kind === 'resolved' ? { evidence: sourced.evidence } : {}),
        ...(sourced.kind === 'unresolved' ? { premiseGap: sourced.gap } : {}),
      }
    }
  }
}

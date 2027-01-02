/**
 * c85 W3-DEL-a (M4): the typed rejection facts of a rejected `kovo-run --prove` (`layer: verify`), rendered by the
 * verdict's `kernel:` / `why:` / `fix:` lines and its `--json` v2 document (`kovo-run-prove-text.ts`). A rejection
 * reaches the worker as typed host facts, never as English recipes keyed on a reject code:
 *   - `witness`: the sole discriminant (`witness.kind`) of what the reject rests on: the kernel's typed obligation
 *     UNSAT diff (`obligation`) or causal primitive miss (`primitive`), a settlement's typed facts or kernel citation (`typed_fact`), a registry contract slot
 *     the round left open (`contract_slot`: the first `contractGaps` entry, never repeated), a round that failed before
 *     any verdict (`round_fault`: a thrown script, a timeout, a failed send; it opens no contract gap), else `null`: the
 *     settlement attached no structured witness (that settlement site is tracked debt of the prose-coaching
 *     ratchet's `missing-witness` rule, never a new arm here);
 *   - `contractGaps`: closed id / enum tuples of the registry mode slots the rejecting round left open (zero prose);
 *   - `wireFacts`: secret-free wire observations (canary match class + leaf path, publicness-veto leaf key);
 *   - `repeatCount` ({@link ProveRejectRepeatCounter}): a threshold-free counter of identical rejections (same route,
 *     run-wide, distinct routes);
 *   - `truncation`: `{ truncated: true, ceiling, bytes }` when the registered console line ceiling clipped a leaf.
 * There is no next-move category: the worker reads the facts and decides (Harness Law 3). Every target-derived leaf
 * goes through the round's exact-value mint scrub, then `redact()`, then the console line ceiling.
 */
import type { ProveRejectionFactsWire } from '../../core/ports/kovo-scan-runtime.ts'
import type { ActorLinkCell } from '../../kernel/causal/db-row-diff-types.ts'
import type { CausalPrimitiveMiss } from '../../kernel/causal/evaluator-helpers.ts'
import type {
  KernelCitations,
  ObligationCause,
  ObligationNextMove,
} from '../../kernel/primitives/index.ts'
import { redact } from '../../redact.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { type WorkerCausalMove, workerMoveOf } from './causal/producer-kit.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import { type RoleSlotEvidence, roleSlotMissing } from './prove-rejection-browser-checklist.ts'
import { rejectFactsWithLeaves, type GrantWindowIntruderFacts } from './prove-reject-facts-types.ts'
import type { RejectedRoundResult } from './prove-rejection-diagnostics.ts'
import type { CanaryMatch, ProveStateDelta, VisibilityLeaf } from './prove-wire-diff.ts'

/** The registered ceiling every target-derived leaf of the facts is clipped to. */
const LEAF_CEILING = 'PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes'

/** The exchange id a kernel citation names: a FactGraph key (`oracleFactId`) carries a `#<seq>` suffix, stripped here. */
export function exchangeIdOfFactKey(key: string): string {
  const at = key.lastIndexOf('#')
  const seq = key.slice(at + 1)
  return at > 0 && seq !== '' && [...seq].every(d => d >= '0' && d <= '9') ? key.slice(0, at) : key
}

/** Exchange ids the kernel cites by role (`grant` / `entitlement_witness` / ...); `[]` when it cites none. */
export function citedIdsOf(
  citations: KernelCitations | undefined,
  role: KernelCitations['role'],
): readonly string[] {
  if (citations?.role !== role) return []
  return [...new Set(citations.exchangeIds.map(exchangeIdOfFactKey).filter(id => id.length > 0))]
}

/** A kernel citation resolved against the rejecting round (`step`: 1-based, `null` = not recorded by this round). */
export interface RejectionCitation {
  readonly role: KernelCitations['role']
  /** `null`: the kernel did not scope the citation. */
  readonly scope: 'in_window' | 'run_wide' | null
  readonly cited: readonly { readonly exchangeId: string; readonly step: number | null }[]
}

type RoundRejectFacts = NonNullable<RejectedRoundResult['facts']>

/**
 * What the reject rests on; `kind` is the only tag (no next-move category). The kernel's typed miss and the
 * settlement's typed facts are orthogonal: an `obligation` / `primitive` witness still carries the typed `fact`
 * (`null`: none, or the `unwitnessed` sentinel), so a kernel diff never shadows a computed host comparison.
 */
export type RejectionWitness =
  | {
      readonly kind: 'obligation'
      readonly code: string
      readonly cause: ObligationCause
      readonly nextMove: ObligationNextMove
      readonly rewitness: readonly string[]
      readonly unmet: readonly string[]
      readonly citation: RejectionCitation
      readonly fact: RoundRejectFacts | null
    }
  | {
      /** The causal primitive that failed closed and its closed reason (no obligation leaf reports it). */
      readonly kind: 'primitive'
      readonly primitive: CausalPrimitiveMiss['primitive']
      readonly reason: string
      /** `null`: the kernel's stage move is one only the host could make, and no typed fact names the script's own. */
      readonly nextMove: WorkerCausalMove | GrantWindowIntruderFacts['nextMove'] | null
      readonly citation: RejectionCitation | null
      readonly fact: RoundRejectFacts | null
      /** `db_row_diff_actor_linked` only: the columns that link the judged row to the actor, never their values. */
      readonly actorLink?: {
        readonly kind: string
        readonly target: string
        readonly actor: string
      }
    }
  | {
      readonly kind: 'typed_fact'
      readonly fact: RoundRejectFacts
      readonly citation: RejectionCitation | null
    }
  | { readonly kind: 'typed_fact'; readonly fact: null; readonly citation: RejectionCitation }
  /** The reject rests on `contractGaps[0]` (serialized once there, never repeated inside the witness). */
  | { readonly kind: 'contract_slot' }
  | RoundFaultWitness

/** The round failed before any verdict; `line`: the 1-based script line that threw (`null`: none attributed). */
interface RoundFaultWitness {
  readonly kind: 'round_fault'
  readonly line: number | null
}

/** One registry mode slot the rejecting round left open (ids / enums / steps only). */
export type ContractGap =
  | { readonly slot: 'mode_unresolved'; readonly modes: readonly string[] }
  | { readonly slot: 'role'; readonly role: string; readonly tags: readonly string[] }
  | { readonly slot: 'mint'; readonly kinds: readonly string[] }
  | { readonly slot: 'param'; readonly name: string }
  | { readonly slot: 'anon_control' }
  | {
      readonly slot: 'chronology'
      readonly early: string
      readonly earlyStep: number
      readonly late: string
      readonly lateStep: number
    }

/** The registry contract checklist as the gap projection reads it (`unresolvedModes` non-null = mode unresolved). */
export interface ContractSlotsView {
  readonly unresolvedModes: readonly string[] | null
  readonly roles: readonly RoleSlotEvidence[]
  readonly mints: readonly { readonly alts: readonly string[]; readonly minted: boolean }[]
  readonly params: readonly { readonly name: string; readonly supplied: boolean }[]
  readonly anonControlRecorded: boolean | null
  readonly chronology: Omit<Extract<ContractGap, { slot: 'chronology' }>, 'slot'> | null
}

/** Secret-free wire observations of the rejecting round (leaf key paths and steps, never values). */
export interface RejectionWireFacts {
  readonly canary: { readonly match: CanaryMatch; readonly leafPath: string | null } | null
  readonly publicnessVeto: {
    readonly step: number
    readonly roleTag: string
    readonly side: VisibilityLeaf['side']
    readonly path: string
  } | null
}

type Truncation = ProveRejectionFactsWire['truncation']

/** The host facts a settled round's rejection carries to the stdout boundary. */
export interface ProveRejectionFacts extends ProveRejectionFactsWire {
  /** `null`: the settlement attached no structured witness (read `reasonCode` / `failedStage` / `trace`). */
  readonly witness: RejectionWitness | null
  readonly contractGaps: readonly ContractGap[]
  readonly wireFacts: RejectionWireFacts
  readonly truncation: Truncation
}

/** Threshold-free identical-rejection counts: exact `(route, oracle, reasonCode)` and run-wide `(oracle, reasonCode)`. */
export interface RejectRepeatCount {
  /** `null`: the route is unresolved, so an exact-route identity cannot be attested. */
  readonly sameRoute: number | null
  readonly crossRoute: number
  readonly distinctRoutes: number
}

/**
 * Per-session identical-rejection counter (pure annotation: never refuses, delays or caps a call). An unresolved route
 * adds to the run-wide count but never to the distinct routes (an unknown route cannot attest distinctness).
 */
export class ProveRejectRepeatCounter {
  private readonly exact = new Map<string, number>()
  private readonly crossRoute = new Map<string, { count: number; readonly routes: Set<string> }>()

  observe(oracle: string, route: string | undefined, reasonCode: string | null): RejectRepeatCount {
    let sameRoute: number | null = null
    if (route !== undefined) {
      const key = JSON.stringify([route, oracle, reasonCode])
      sameRoute = (this.exact.get(key) ?? 0) + 1
      this.exact.set(key, sameRoute)
    }
    const key = JSON.stringify([oracle, reasonCode])
    const entry = this.crossRoute.get(key) ?? { count: 0, routes: new Set<string>() }
    entry.count += 1
    if (route !== undefined) entry.routes.add(route)
    this.crossRoute.set(key, entry)
    return { sameRoute, crossRoute: entry.count, distinctRoutes: entry.routes.size }
  }
}

/** The fault that ended the round (`null`: it ran to a settlement verdict). A faulted round says nothing of its slots. */
export function roundFaultOf(
  result: Pick<RejectedRoundResult, 'errorClass' | 'errorLine'>,
): RoundFaultWitness | null {
  if (result.errorClass === undefined && result.errorLine === undefined) return null
  return { kind: 'round_fault', line: result.errorLine ?? null }
}

/** One gap as a whitespace-free identifier (`role:afterRead`, `mint:mathChallenge`, `chronology:beforeRead#3>probe#2`). */
export function contractGapIdOf(g: ContractGap): string {
  switch (g.slot) {
    case 'mode_unresolved':
      return `${g.slot}:${g.modes.join('|')}`
    case 'role':
      return `${g.slot}:${g.role}`
    case 'mint':
      return `${g.slot}:${g.kinds.join('|')}`
    case 'param':
      return `${g.slot}:${g.name}`
    case 'anon_control':
      return g.slot
    case 'chronology':
      return `${g.slot}:${g.early}#${g.earlyStep}>${g.late}#${g.lateStep}`
    default:
      return assertNever(g, 'ContractGap')
  }
}

/** Open slots of the contract checklist. */
export function contractGapsOf(view: ContractSlotsView): ContractGap[] {
  const gaps: ContractGap[] = []
  if (view.unresolvedModes !== null)
    gaps.push({ slot: 'mode_unresolved', modes: view.unresolvedModes })
  for (const r of view.roles.filter(roleSlotMissing))
    gaps.push({ slot: 'role', role: r.role, tags: r.alts })
  for (const m of view.mints.filter(x => !x.minted)) gaps.push({ slot: 'mint', kinds: m.alts })
  for (const p of view.params.filter(x => !x.supplied)) gaps.push({ slot: 'param', name: p.name })
  if (view.anonControlRecorded === false) gaps.push({ slot: 'anon_control' })
  if (view.chronology) gaps.push({ slot: 'chronology', ...view.chronology })
  return gaps
}

export interface RejectionFactsInput {
  readonly result: Pick<
    RejectedRoundResult,
    'obligationUnsat' | 'primitiveMiss' | 'facts' | 'citations' | 'errorClass' | 'errorLine'
  >
  readonly rejecting: {
    readonly exchanges: readonly { readonly exchangeId: string }[]
    readonly scrub: (text: string) => string
  }
  readonly contract: ContractSlotsView
  readonly stateDelta: ProveStateDelta | null
  readonly visibility: VisibilityLeaf | null
  readonly onCounter: ((name: string) => void) | undefined
}

/** Scrub + `redact()` + clip target-derived leaves, totalling the clipped bytes for the truncation telemetry. */
function leafSanitizer(scrub: (text: string) => string): {
  readonly leaf: (text: string) => string
  readonly truncation: () => Truncation
} {
  let clipped = 0
  return {
    leaf: text => {
      const c = clipUtf8(redact(scrub(text)), PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes)
      clipped += c.clippedBytes
      return c.text
    },
    truncation: () =>
      clipped === 0
        ? { truncated: false }
        : { truncated: true, ceiling: LEAF_CEILING, bytes: clipped },
  }
}

function citationOf(
  c: KernelCitations,
  exchanges: readonly { readonly exchangeId: string }[],
): RejectionCitation {
  const cited = citedIdsOf(c, c.role).map(exchangeId => {
    const at = exchanges.findIndex(e => e.exchangeId === exchangeId)
    return { exchangeId, step: at < 0 ? null : at + 1 }
  })
  return { role: c.role, scope: c.scope ?? null, cited }
}

function witnessOf(
  input: RejectionFactsInput,
  gaps: readonly ContractGap[],
  leaf: (text: string) => string,
): RejectionWitness | null {
  const { obligationUnsat: unsat, primitiveMiss, facts, citations } = input.result
  const { exchanges } = input.rejecting
  // The `unwitnessed` sentinel is no typed fact: it falls through to a citation / contract slot, else `none`.
  const fact =
    facts !== undefined && facts.kind !== 'unwitnessed' ? rejectFactsWithLeaves(facts, leaf) : null
  if (unsat !== undefined) {
    return {
      kind: 'obligation',
      code: unsat.code,
      cause: unsat.cause,
      nextMove: unsat.nextMove,
      rewitness: unsat.edit.rewitness,
      unmet: unsat.core,
      citation: citationOf(unsat.citations, exchanges),
      fact,
    }
  }
  const citation = citations ? citationOf(citations, exchanges) : null
  if (primitiveMiss !== undefined) {
    const link = primitiveMiss.actorLink
    const at = (c: ActorLinkCell): string => leaf(`${c.table}.${c.column}`)
    return {
      kind: 'primitive',
      primitive: primitiveMiss.primitive,
      reason: leaf(primitiveMiss.reason),
      nextMove:
        fact?.kind === 'grant_window_intruder' ? fact.nextMove : workerMoveOf(primitiveMiss),
      citation,
      fact,
      ...(link === undefined
        ? {}
        : { actorLink: { kind: link.kind, target: at(link.target), actor: at(link.actor) } }),
    }
  }
  if (fact !== null) return { kind: 'typed_fact', fact, citation }
  if (citation !== null) return { kind: 'typed_fact', fact: null, citation }
  return roundFaultOf(input.result) ?? (gaps.length > 0 ? { kind: 'contract_slot' } : null)
}

/** The structured facts of a settled round's rejection (`onCounter`: `coding_prove.reject.witness_kind.<kind|none>`). */
export function rejectionFactsOf(input: RejectionFactsInput): ProveRejectionFacts {
  const { leaf, truncation } = leafSanitizer(input.rejecting.scrub)
  const contractGaps = roundFaultOf(input.result) === null ? contractGapsOf(input.contract) : []
  const witness = witnessOf(input, contractGaps, leaf)
  const state = input.stateDelta
  const veto = input.visibility
  const wireFacts: RejectionWireFacts = {
    canary: state
      ? {
          match: state.canaryMatch,
          leafPath: state.substringPath === null ? null : leaf(state.substringPath),
        }
      : null,
    publicnessVeto: veto
      ? { step: veto.step, roleTag: leaf(veto.roleTag), side: veto.side, path: leaf(veto.path) }
      : null,
  }
  input.onCounter?.(`coding_prove.reject.witness_kind.${witness?.kind ?? 'none'}`)
  const t = truncation()
  if (t.truncated) input.onCounter?.('coding_prove.rejection_facts_clipped')
  return { witness, contractGaps, wireFacts, truncation: t }
}

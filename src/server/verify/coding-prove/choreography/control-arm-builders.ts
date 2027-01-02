/**
 * Host-brokered causal arms (`layer: verify`; host sends only, never a verdict input): the closed arm vocabulary and the
 * round's settlement intent, the ONE sandwich executor every arm is dispatched through, and the request builders of the
 * controls the pre-probe spine (`pre-probe-spine.ts`) and the DB brackets share.
 *
 * A causal arm is one control / baseline / readback exchange the confirmation kernel needs beside the script's own
 * `role: 'probe'`, named by a closed {@link ArmDemandCode} and placed relative to the probe ({@link ArmPlacement}). Which
 * arms a round may broker comes strictly from its {@link RoundSettlementIntent}: the proof call's DECLARED oracle +
 * resolved mode, never a raw HTTP verb or the mere presence of a canary mint.
 *
 * The executor holds two structural invariants, no numeric cap:
 * - **One recorded dispatch per demand per probe bracket:** an arm is keyed on `(ArmDemandCode, decoded operation)`; a
 *   repeated demand of the bracket adopts the first dispatch's recorded exchange instead of sending again. A failed send
 *   recorded nothing, so it holds no demand: a later demand of the round (a re-judged settlement) sends the arm anew.
 * - **Strict R1 -> R2 round-local isolation:** the ledger is a field of the round (`RoundState.choreography.armDemands`,
 *   a fresh one per proof round), so R2 re-derives and re-dispatches its own arms and never cites an R1 arm
 *   exchange. An adopted exchange that is not on the round's own transcript fails closed (`foreign_round_exchange`).
 *
 * A universal round hides one candidate's `control` tags from the next (`transcript-overlay.ts`): the candidate that
 * demands such an arm itself adopts the dispatched original back into its slot, tag included, so a refuter never stops
 * vetoing because a sibling sent it first.
 *
 * A round may re-send its probe (`choreography/dischargers.ts` `rebracket`), which starts a new bracket: every demand
 * of the earlier one is dropped ({@link resetSandwichLedger}), and a `post_probe` arm adopts only an exchange the host
 * sequenced after the round's current `probe` (an earlier one is refused and the arm is sent anew).
 */
import type { HeaderBag } from '../../../core/http/header-read.ts'
import { isErr, ok, type Result } from '../../../core/fx/result.ts'
import type { RawCallerHeaders } from '../../../core/http/header-planes.ts'
import type { decodeProtocolRequest } from '../../../protocol/operation-ir.ts'
import { assertNever } from '../../../run-status.ts'
import { isUniversalProveOracle } from '../kovo-run-grammar.ts'
import { ANONYMOUS_PERSONA } from '../persona-aliases.ts'
import { scriptAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { UnusableTwinAnswer } from './round-choreography-state.ts'
import type { BodyNotBuilt, ProveWireBody } from '../prove-http-body.ts'
import { resolveOracleRoute, settlementOracleName } from '../prove-oracle-routing.ts'
import { swapWireBodyText } from '../prove-recorded-wire-body.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import { blankSecretsExcept, type RoundState } from '../prove-round-state.ts'
import type { ProveHttpRequest } from '../prove-sandbox-api.ts'
import type { ArmSendFailure } from '../prove-transport-error.ts'
import { proveOperationKeyOf } from '../support/prove-exchange-custody-leaves.ts'
import {
  armPeerForgeryPlane,
  type ForgeryPlanePort,
} from '../support/prove-forgery-plane-custody.ts'

/** A host counter sink (required on every arm plan: a brokered arm is never silent). */
export type CounterSink = (name: string, delta?: number) => void

/**
 * Closed set of host-brokered causal arm demands (one dispatch per demand per decoded operation per round):
 * - `delete_anon_control`: a destructive tenancy probe's same-object anonymous control, sent BEFORE the probe;
 * - `owner_baseline_read` of a tenancy `read` round (`pre-probe-spine.ts`): the owner's read of the probe's exact
 *   target when its one `200` / `201` create returned the probed id but not the canary (the write form is listed below);
 * - `attacker_baseline`: the probe persona's REST parent-collection read between the owner anchor and the probe;
 * - `twin_disposal_read`: a disposable-twin RBAC form-`POST` round's `beforeRead` replayed on the twin before the probe;
 * - CONTROL_FIRST tenancy write arms (`pre-probe-spine.ts`), sent before an unsafe write probe in this order:
 *   `owner_baseline_read` (an in-round owner create with no scripted owner read: the owner's `GET` of the probe's own
 *   URL, else of the create's `Location`), the peer's `forgery_plane_render` (a read), `owner_baseline_reread` (an
 *   adopted entity's single owner read replayed), `control_first_anon`, `control_first_peer`, then `post_control_reread`;
 * - `counterparty_steady_read` (`counterparty-observer.ts`): the observer's `beforeRead` of a same-tenant RBAC write
 *   repeated right before the probe;
 * - post-probe tenancy arms (`choreography/refuters.ts`): `owner_probe_readback` (the owner's view of the probe's
 *   exact safe read), `prober_listing` / `prober_source_read` (E2 prior-entitlement witnesses), `after_read_replay`
 *   (the owner's bodiless `beforeRead` replayed after a write / delete probe) and `after_read_reread` (DJ-3: that
 *   owner readback replayed once more after it, the persistence witness `afterAgain` of a write);
 * - `db_read_probe_replay` (`prove-db-read-bracket.ts`, G5b): a `kovo.bind` read probe's byte-exact replay by its own
 *   actor at settlement, re-sent as the round's `probe` hop so the host's DB read bracket opens around it;
 * - `db_insert_bracket_arm` (`prove-db-insert-bracket.ts`, KU-3): a recorded round exchange's replay inside the host's
 *   DB row-insert bracket (each bracket member its own `demandKey`);
 * - `owner_prg_readback` (`pre-probe-spine.ts`, FL-ANCHOR-ID): a tenancy `read` round's bound PRG `302` / `303`
 *   create read back once by its owner at the one `Location` before the probe;
 * - `missing_auth_witness` (`prove-missing-auth-witness.ts`): a recorded create replayed credential-free (then as its own
 *   persona) after a served anonymous probe, the guard denial its kernel names missing;
 * - `sender_place_read`, then `owner_place_read` (`sender-read.ts`): the address of a value an outgoing message carried,
 *   read by the user who triggered the message and then by the value's owner.
 */
export type ArmDemandCode =
  | 'delete_anon_control'
  | 'attacker_baseline'
  | 'twin_disposal_read'
  | 'control_first_anon'
  | 'forgery_plane_render'
  | 'owner_baseline_read'
  | 'owner_baseline_reread'
  | 'owner_prg_readback'
  | 'control_first_peer'
  | 'post_control_reread'
  | 'counterparty_steady_read'
  | 'owner_probe_readback'
  | 'prober_listing'
  | 'prober_source_read'
  | 'after_read_replay'
  | 'after_read_reread'
  | 'db_read_probe_replay'
  | 'db_insert_bracket_arm'
  | 'missing_auth_witness'
  | 'sender_place_read'
  | 'owner_place_read'

/** Where an arm sits relative to the probe on the host order. */
export type ArmPlacement = 'pre_probe' | 'post_probe' | 'sandwich_replay'

/** The tenancy hop modes whose kernel judges host-brokered pre-probe arms. */
export type TenancyHopMode = 'read' | 'write' | 'delete'

/**
 * What a round's settlement will judge, from the declared proof call only (`none`: no arm is ever brokered).
 * `intra_tenant_rbac`: a same-tenant RBAC round. Its declared modes never name a destructive probe, so the hop's own
 * protocol semantics do: an HTTP `DELETE` probe (RFC 9110 §9.3.5), or a form `POST` probe whose round holds a
 * same-operation distinct-target (disposable-twin) privileged control, gets the same-object anonymous control strictly
 * BEFORE it (afterwards the object is gone and no control can witness its boundary).
 * `universal`: a flagless `kovo.prove` round. Setup-time hooks arm on it as is; each probe resolves it to one of the
 * other kinds ({@link HopSettlementIntent}).
 */
export type RoundSettlementIntent =
  | { readonly kind: 'tenancy'; readonly mode: TenancyHopMode }
  | { readonly kind: 'intra_tenant_rbac' }
  | { readonly kind: 'universal' }
  | {
      readonly kind: 'none'
      readonly reason:
        | 'explore'
        | 'non_tenancy_oracle'
        | 'non_hop_tenancy_mode'
        | 'unauthenticated_probe'
        | 'non_authz_mint'
    }

/** A round's intent resolved for ONE probe hop (`prove-universal-intent.ts`): what the arm brokers switch on. */
export type HopSettlementIntent = Exclude<RoundSettlementIntent, { readonly kind: 'universal' }>

/**
 * One host-brokered arm: its demand, placement, the persona it sends as, its host-owned role tag (`null`: an untagged
 * owner replay), and the exact request (`R`: a `kovo.http` request; a matrix row's arms carry its request object).
 */
export interface CausalArm<R = ProveHttpRequest, Role extends string | null = string | null> {
  readonly code: ArmDemandCode
  readonly placement: ArmPlacement
  readonly persona: string
  readonly role: Role
  readonly request: R
  /** The decoded operation the demand is keyed on (the arm's own target: dedupe never spans operations). */
  readonly demandKey: string
}

/** Any arm shape (the sandwich executor is generic over request / role). */
export type AnyCausalArm = CausalArm<unknown, string | null>

/** The arms one probe hop (or matrix row) demands under its round's intent. */
export interface ArmPlan<A extends AnyCausalArm = CausalArm> {
  readonly intent: RoundSettlementIntent
  readonly arms: readonly A[]
  readonly onCounter: CounterSink
}

/**
 * The round's settlement intent from its DECLARED proof call: the `preProbeIntent` its oracle's route row declares
 * (`none` for a route whose kernel orders its own hops), a `tenancy` one only with a resolved `read` / `write` /
 * `delete` mode (the settlement default is `read`). A flagless round (no oracle) is `universal`. Explore rounds never
 * settle, so they never broker an arm.
 */
export function roundSettlementIntentOf(
  round: 0 | 1 | 2,
  input: { readonly oracle?: string | undefined; readonly mode?: string | undefined },
): RoundSettlementIntent {
  if (round === 0 || input.oracle === undefined) return { kind: 'none', reason: 'explore' }
  if (isUniversalProveOracle(input.oracle)) return { kind: 'universal' }
  const intent = resolveOracleRoute(settlementOracleName(input.oracle))?.preProbeIntent ?? 'none'
  if (intent === 'intra_tenant_rbac') return { kind: 'intra_tenant_rbac' }
  if (intent === 'none') return { kind: 'none', reason: 'non_tenancy_oracle' }
  const mode = input.mode ?? 'read'
  switch (mode) {
    case 'read':
    case 'write':
    case 'delete':
      return { kind: 'tenancy', mode }
    default:
      return { kind: 'none', reason: 'non_hop_tenancy_mode' }
  }
}

/**
 * Residual Heuristic (Debt): the host's REST parent derivation (the caller-baseline read's parent route): the probe's decoded `pathTemplate` minus its last segment, only when that last
 * segment is an id placeholder (`{id}` / `:id`) and at least two segments remain; else `null` (no
 * parent read). Pinned by the host/decoder parity test in `tests/coding-prove-preprobe-and-multipart.test.ts`.
 */
export function restParentOf(pathTemplate: string): string | null {
  const segs = pathTemplate.split('/').filter(Boolean)
  const last = segs[segs.length - 1] ?? ''
  return segs.length >= 2 && (last.startsWith('{') || last.startsWith(':'))
    ? `/${segs.slice(0, -1).join('/')}`
    : null
}

/**
 * Where a same-operation anonymous control must sit relative to its probe for the kernel that judges it:
 * `after_probe` (read / write tenancy, secondary FK: a post-probe replay), `before_probe` (destructive delete: only the
 * control sent ahead of the probe at dispatch (`runPreProbeSpine`, `delete_anon_control`) can still reach the owner
 * object;
 * settlement never sends one after it), `any` (the caller's kernel orders the control itself).
 */
export type AnonControlPlacement = 'any' | 'after_probe' | 'before_probe'

/** `keepSecrets`: host-minted plaintexts the control keeps verbatim (the owner object id, the probe's mutation canary). */
export interface AnonControlPlan {
  readonly placement: AnonControlPlacement
  readonly keepSecrets: readonly string[]
}

/** The default anonymous-control plan (the caller's kernel orders the control; no secret kept). */
export const ANY_ANON_CONTROL: AnonControlPlan = { placement: 'any', keepSecrets: [] }

/** True when a control at `seq` sits on the plan's side of the probe at `probeSeq`. */
export function anonControlPlacedFor(
  placement: AnonControlPlacement,
  seq: number,
  probeSeq: number,
): boolean {
  switch (placement) {
    case 'any':
      return true
    case 'after_probe':
      return seq > probeSeq
    case 'before_probe':
      return seq < probeSeq
    default:
      return assertNever(placement, 'AnonControlPlacement')
  }
}

/** One arm's outcome: freshly dispatched, adopted from this round's earlier dispatch, or failed (counted). */
export type SandwichArmOutcome<A extends AnyCausalArm = AnyCausalArm> =
  | { readonly kind: 'dispatched'; readonly arm: A; readonly exchange: RecordedRoundExchange }
  | { readonly kind: 'adopted'; readonly arm: A; readonly exchange: RecordedRoundExchange }
  | {
      readonly kind: 'failed'
      readonly arm: A
      /** `send_threw`: a refused call shape or a bug of ours, no word of the target. */
      readonly cause:
        | ArmSendFailure
        | { readonly kind: 'send_threw'; readonly error: unknown }
        | { readonly kind: 'foreign_round_exchange' }
    }

/** The arm's wire send (the round's own dispatch path: persona gate, scope pinning, custody, recording). */
export type ArmDispatch<A extends AnyCausalArm, E extends ArmSendFailure = ArmSendFailure> = (
  arm: A,
) => Promise<Result<RecordedRoundExchange, E>>

/** The round an arm is demanded on: its demand ledger, and the transcript an adopted exchange must be on. */
export type ArmRound = Pick<RoundState, 'exchanges' | 'choreography'>

/** Drop every demand `round` holds: the bracket a re-sent probe opens sends its own controls and readbacks. */
export function resetSandwichLedger(round: ArmRound): void {
  round.choreography.armDemands.clear()
  round.choreography.lostBeforeProbe = null
}

/** `exchange` cannot fill a `post_probe` slot: the host sequenced it at or before the round's latest tagged probe. */
const precedesCurrentProbe = (
  round: ArmRound,
  arm: AnyCausalArm,
  exchange: RecordedRoundExchange,
): boolean =>
  arm.placement === 'post_probe' &&
  round.exchanges.some(e => e.roleTag === 'probe' && exchange.seq <= e.seq)

const demandIdOf = (arm: AnyCausalArm): string => `${arm.code}\0${arm.demandKey}`

/** Whether the round's current bracket already dispatched `arm`: demanding it again adopts that exchange. */
export const roundHoldsArm = (round: ArmRound, arm: AnyCausalArm): boolean =>
  round.choreography.armDemands.has(demandIdOf(arm))

/**
 * Dispatch `plan`'s arms in order on `round` (sequential: each arm's host order precedes the next). A failed
 * send is counted and reported, never thrown: the caller decides whether its claim can proceed without the arm.
 */
export async function runArmSandwich<A extends AnyCausalArm>(
  round: ArmRound,
  plan: ArmPlan<A>,
  dispatch: ArmDispatch<A>,
): Promise<readonly SandwichArmOutcome<A>[]> {
  const ledger = round.choreography.armDemands
  const outcomes: SandwichArmOutcome<A>[] = []
  for (const arm of plan.arms) {
    const id = demandIdOf(arm)
    const prior = ledger.get(id)
    if (prior !== undefined) {
      const adopted = await adoptedOutcome(round, plan, arm, prior)
      if (adopted !== 'stale_pre_probe') {
        outcomes.push(adopted)
        continue
      }
    }
    const sent = dispatch(arm)
    ledger.set(id, sent)
    const outcome = await settledSend('dispatched', arm, sent)
    outcomes.push(outcome)
    if (arm.code === 'delete_anon_control') round.choreography.lostBeforeProbe = lossOf(outcome)
    if (outcome.kind === 'failed') {
      if (ledger.get(id) === sent) ledger.delete(id)
      plan.onCounter(`coding_prove.causal_arm.${arm.code}.failed`)
    } else {
      plan.onCounter(`coding_prove.causal_arm.${arm.placement}.brokered`)
      plan.onCounter(`coding_prove.causal_arm.${arm.code}.sent`)
    }
  }
  return outcomes
}

/** Why `outcome` holds no answer of the target; `null`: it holds one. */
const lossOf = (outcome: SandwichArmOutcome): UnusableTwinAnswer | null => {
  if (outcome.kind !== 'failed') return null
  const { cause } = outcome
  const reason = 'reasonCode' in cause ? cause.reasonCode : 'send_failed'
  return { kind: 'no_response', reason }
}

/** What `sent` left the arm: its exchange, or why there is none. */
async function settledSend<A extends AnyCausalArm>(
  kind: 'dispatched' | 'adopted',
  arm: A,
  sent: ReturnType<ArmDispatch<A>>,
): Promise<SandwichArmOutcome<A>> {
  try {
    const answer = await sent
    return isErr(answer)
      ? { kind: 'failed', arm, cause: answer.error }
      : { kind, arm, exchange: answer.value }
  } catch (error) {
    return { kind: 'failed', arm, cause: { kind: 'send_threw', error } }
  }
}

async function adoptedOutcome<A extends AnyCausalArm>(
  round: ArmRound,
  plan: ArmPlan<A>,
  arm: A,
  prior: ReturnType<ArmDispatch<A>>,
): Promise<SandwichArmOutcome<A> | 'stale_pre_probe'> {
  const adopted = await settledSend('adopted', arm, prior)
  if (adopted.kind === 'failed') return adopted
  const { exchange } = adopted
  if (!round.choreography.transcript.adopt(round, exchange)) {
    plan.onCounter('coding_prove.causal_arm.foreign_round_exchange')
    return { kind: 'failed', arm, cause: { kind: 'foreign_round_exchange' } }
  }
  if (precedesCurrentProbe(round, arm, exchange)) {
    plan.onCounter(`coding_prove.causal_arm.${arm.code}.stale_pre_probe`)
    return 'stale_pre_probe'
  }
  plan.onCounter(`coding_prove.causal_arm.${arm.code}.adopted`)
  return adopted
}

/** The resolved (handles substituted, scope pinned) probe hop, before it reaches the wire. */
export interface PreProbeHop {
  readonly persona: string
  readonly role: string | undefined
  readonly method: string
  readonly resolvedHref: string
  readonly resolvedUrl: URL
  /** The hop's decoder query view (the dispatch's recorded `query`, built once per hop by `prepareExchange`). */
  readonly query: Readonly<Record<string, string>>
  readonly resolvedHeaders: NonNullable<HeaderBag>
  readonly resolvedBody: string | undefined
  readonly resolvedWireBody: ProveWireBody | undefined
  /** The mint handles the hop's request carries (the ones its recorded exchange will name). */
  readonly usedHandles: ReadonlySet<string>
}

/** A hop decoded by the shared protocol decoder. */
export type DecodedHop = ReturnType<typeof decodeProtocolRequest>

/**
 * The demand key of a probe hop's same-operation controls (anonymous and third-tenant peer). Inside a DB write bracket
 * that superseded an earlier one, the key carries the bracket's generation: the superseded bracket's controls sit
 * outside the new pre-window, so the sandwich must send this bracket's own instead of adopting those. The round's ledger
 * says which bracket is open, whichever universe's port opened it (the live lab's, or the round's own fork's).
 */
export function controlDemandKeyOf(
  state: Pick<RoundState, 'dbRowSnapshots'>,
  operationKey: string,
  href: string,
): string {
  const generation = state.dbRowSnapshots.scope?.generation ?? 0
  const base = `${operationKey}\0${href}`
  return generation === 0 ? base : `${base}\0bracket:${generation}`
}

/**
 * Which pre-probe anonymous control a hop sends: its demand code, and the host mints its replay keeps verbatim (every
 * other mint is blanked).
 * - `delete_anon_control`: the ONE anonymous control of a destructive probe, whoever demands it (the spine or the DB
 *   write bracket), so the sandwich never sends a second destructive replay. It names the owner's object: owner canaries
 *   are kept;
 * - `bracket_anon`: a DB bracket's non-destructive control, `control_first_anon` on the wire, owner canaries kept (the
 *   bracketed row may be addressed by one);
 * - `control_first_anon`: a canary-less write's control: no mint is kept.
 */
export type PreProbeAnonMode = 'delete_anon_control' | 'bracket_anon' | 'control_first_anon'

function anonModeSpecOf(mode: PreProbeAnonMode): {
  readonly code: 'delete_anon_control' | 'control_first_anon'
  readonly keepOwnerCanaries: boolean
} {
  switch (mode) {
    case 'delete_anon_control':
      return { code: 'delete_anon_control', keepOwnerCanaries: true }
    case 'bracket_anon':
      return { code: 'control_first_anon', keepOwnerCanaries: true }
    case 'control_first_anon':
      return { code: 'control_first_anon', keepOwnerCanaries: false }
    default:
      return assertNever(mode, 'PreProbeAnonMode')
  }
}

/**
 * The probe hop's same-operation anonymous control: credential-stripped headers (plus the actor's declared routing
 * headers) and the probe's body, its structured wire body when it carries one. The host dispatch rides it on the round's
 * isolated `control` jar (which strips the prober's foreign anti-forgery carriers once that jar holds the anonymous pair)
 * and follows a delete control's redirect answer to its landing before the probe (`closeCredentialFreeRedirect`).
 * `[]` (counted): its body cannot be built without the host's values, so it is never sent; settlement judges the gap.
 */
export function preProbeAnonArm(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  operationKey: string,
  mode: PreProbeAnonMode,
  onCounter: CounterSink,
): readonly CausalArm[] {
  const { code, keepOwnerCanaries } = anonModeSpecOf(mode)
  const kept = keepOwnerCanaries
    ? state.canaries.filter(c => c.kind === 'victimCanary').map(c => c.plaintext)
    : []
  const blank = (t: string): string => blankSecretsExcept(t, state, kept) ?? t
  const headers = scriptAnonReplayHeaders(core, hop.persona, hop.resolvedHeaders)
  const body = anonReplayBodyOf(hop.resolvedWireBody, hop.resolvedBody, blank, onCounter)
  if (isErr(body)) return []
  onCounter('coding_prove.anon_control.pre_probe')
  return [
    {
      code,
      placement: 'pre_probe',
      persona: ANONYMOUS_PERSONA,
      role: 'anon',
      request: { method: hop.method, url: hop.resolvedHref, headers, ...body.value, role: 'anon' },
      demandKey: controlDemandKeyOf(state, operationKey, hop.resolvedHref),
    },
  ]
}

/** The structured wire body a replay sends as such, never as its text transcript (counted); `null`: a text body. */
function structuredBodyOf(
  wire: ProveWireBody | undefined,
  onCounter: CounterSink,
): ProveWireBody | null {
  if (wire?.multipartParts === undefined && wire?.bodyBase64 === undefined) return null
  onCounter('coding_prove.anon_control.wire_body_preserved')
  return wire
}

/**
 * The replay body of an anonymous control: a structured wire body text-mapped by `blank` (multipart parts and base64
 * bytes preserved), else the blanked text body. One that cannot be built is counted here.
 */
export function anonReplayBodyOf(
  wire: ProveWireBody | undefined,
  text: string | undefined,
  blank: (t: string) => string,
  onCounter: CounterSink,
): Result<ProveWireBody & { readonly body?: string }, BodyNotBuilt> {
  const structured = structuredBodyOf(wire, onCounter)
  if (structured === null) return ok(text === undefined ? {} : { body: blank(text) })
  const blanked = swapWireBodyText(structured, blank)
  if (isErr(blanked)) onCounter('coding_prove.anon_control.body_not_built')
  return blanked
}

/** The pre-probe forgery-plane seams: the round ledger and the peer's form render as a sandwich arm. */
function preProbeForgeryPlanePort(
  state: RoundState,
  hop: PreProbeHop,
  demandKey: string,
  dispatch: ArmDispatch<CausalArm>,
  onCounter: CounterSink,
): ForgeryPlanePort {
  return {
    prober: hop.persona,
    recorded: [...state.exchanges],
    operationKeyOf: proveOperationKeyOf,
    render: async (persona, url) => {
      const arm = {
        code: 'forgery_plane_render',
        placement: 'pre_probe',
        persona,
        role: null,
        request: { method: 'GET', url },
        demandKey: `${demandKey}\0${persona}\0${url}`,
      } as const
      const plan = { intent: { kind: 'tenancy', mode: 'write' }, arms: [arm], onCounter } as const
      const [outcome] = await runArmSandwich(state, plan, dispatch)
      switch (outcome?.kind) {
        case 'dispatched':
        case 'adopted':
          return { kind: 'rendered', exchange: outcome.exchange }
        case 'failed':
        case undefined:
          return { kind: 'failed' }
        default:
          return assertNever(outcome, 'SandwichArmOutcome')
      }
    },
    onCounter,
  }
}

/**
 * The third-tenant peer's control of the probe hop, on the peer's own forgery-plane custody; `null` (counted) when that
 * custody is `unattested`: a verbatim replay of the prober's request could be a forgery-plane refusal of the PROBER's
 * token, never a peer authorization denial (H1), so no such control is ever recorded (fail closed).
 * `selfSuccess: 'post_persist'` (the DB row-diff bracket, DJ-DBDIFF S8) defers ONLY the session-capability premise: the
 * host itself sends the peer's served own-row run of the probe's request right after `s3Persist`, and the kernel's
 * order-free `sessionCapability` refuses the control without it. A form-plane miss still arms nothing.
 */
export async function peerControlArm(
  state: RoundState,
  hop: PreProbeHop,
  input: {
    readonly peer: string
    /** The peer's host-custodied credential fingerprint (`credentialFingerprintOf`; `null` = none attested). */
    readonly peerCredential: string | null
    readonly headers: RawCallerHeaders
    readonly operationKey: string
    readonly demandKey: string
    /** Where the peer's session-capability self-success comes from: already recorded, or sent after `s3Persist`. */
    readonly selfSuccess: 'recorded' | 'post_persist'
  },
  dispatch: ArmDispatch<CausalArm>,
  onCounter: CounterSink,
): Promise<CausalArm | null> {
  const { peer, peerCredential, headers, operationKey, demandKey } = input
  const method = hop.method.toUpperCase()
  const plane = preProbeForgeryPlanePort(state, hop, demandKey, dispatch, onCounter)
  // A structured (multipart / base64) body is replayed as such; only text / header carriers are re-armed.
  const wire = structuredBodyOf(hop.resolvedWireBody, onCounter)
  const body = wire === null ? hop.resolvedBody : undefined
  const req = { method, origin: hop.resolvedUrl.origin, operationKey }
  const armed = await armPeerForgeryPlane(
    plane,
    { ...req, headers, body },
    { persona: peer, credential: peerCredential },
  )
  if (armed.custody.kind === 'unattested') {
    const deferred =
      input.selfSuccess === 'post_persist' &&
      armed.custody.reason === 'peer_self_success_unobserved'
    if (!deferred) {
      onCounter(`coding_prove.control_first.peer_unarmed.${armed.custody.reason}`)
      return null
    }
    onCounter('coding_prove.control_first.peer_self_success_deferred')
  }
  const request = {
    method,
    url: hop.resolvedHref,
    headers: armed.headers,
    ...wire,
    ...(armed.body === undefined ? {} : { body: armed.body }),
    role: 'control',
  }
  return {
    code: 'control_first_peer',
    placement: 'pre_probe',
    persona: peer,
    role: 'control',
    request,
    demandKey,
  }
}

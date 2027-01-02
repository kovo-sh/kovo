/**
 * Pure `k2` R3-05 `prerequisite_omission` core for the `protocol-state` family (sync, zero-I/O, fail-closed; no clock,
 * randomness, regexes or domain wordlists). Three sibling fresh-state runs, in host order refusal < omission < control,
 * prove a workflow prerequisite is enforced on the canonical terminal request yet skippable through a sibling request:
 *   refusal:  setup < before < terminal < after  (the control terminal minus its prerequisite: refused, no effect)
 *   omission: setup < before < terminal' < after  (a DIFFERENT terminal request: accepted, the control's exact effect)
 *   control:  setup < before < prerequisite < terminal < after  (the normal flow takes effect)
 * plus a boundary proving the skipped prerequisite guards something: another actor's gate the terminal actor is denied,
 * a conserved cost, or a host-verified restricted transition. Only the restricted-transition premise binds the reproduced
 * effect to the gated step, so only it confirms; the other two reject `effect_unattributed` (fail closed). The family's
 * `k3` readings arrive through {@link PrerequisiteDeps}, so this module imports no peer oracle code.
 */
import type { ProtocolStateSealExchange } from '../evidence-view/types.ts'
import { decodeProtocolResponse, inspectGraphqlRequestSlots } from '../../protocol/operation-ir.ts'
import { bindEvidence, type EvidenceBindingRequirement } from './evidence-binding.ts'
import { partReadings } from './decoded-request-plane.ts'
import { asJson, canonicalJson } from './json-leaves.ts'
import { requestOperation } from './observed-operation.ts'
import {
  type ArmsView,
  decodeReadArm,
  envelopeReadingAdmits,
  okReading,
  type ReadArmDecode,
  readArmBody,
  readArmServes,
  readEnvelope,
  sealedAccepted,
  sealedWriteAccepted,
  witnessedBodyAdmits,
  type SealedResponse,
  UNOBSERVED,
} from './protocol-state-arms-view.ts'
import {
  foldRequestKey,
  freshStateTokens,
  type FreshStateSetup,
  MIN_WITNESS_CHARS,
  type RaceExchange,
  timed,
} from './protocol-state-fresh-state.ts'
import { nonCredHeadersMatch } from './request-credentials.ts'
import {
  idempotencyHeaders,
  idempotencyScalars,
  keysIn,
  requestIdempotencyKeys,
} from './request-idempotency-keys.ts'
import { hasOwnId } from './tenancy-record-id-keys.ts'
import { sameBasePath, sameQueryReading } from './tenancy-visibility-helpers.ts'
import { foldStatus } from './typed-outcome.ts'
import {
  protocolStateWriteHeld,
  selectorPlane,
  type ProtocolStateWriteHeldClaim,
} from './write-held.ts'
import { multiplexedEnvelopeHasPartialData } from '../../protocol/wire-outcome-control.ts'

type Path = readonly string[]
type Scalar = string | number | boolean
type Target = { readonly origin: string; readonly method: string; readonly path: string }
type Obj = Record<string, unknown>
export type PrerequisiteExchange = ProtocolStateSealExchange & RaceExchange

/** One sibling run: its own fresh-state setup, then `beforeReadback < terminal < afterReadback`. */
export interface PrerequisiteRun<X extends PrerequisiteExchange> {
  readonly setup: FreshStateSetup<X>
  readonly beforeReadback: X
  readonly terminal: X
  readonly afterReadback: X
}
export interface PrerequisiteControlRun<X extends PrerequisiteExchange> extends PrerequisiteRun<X> {
  readonly prerequisite: X
}
/** The terminal effect, attested identically on `control` and `omission` and absent on `refusal`. */
export type PrerequisiteEffectWitness =
  | {
      readonly kind: 'persisted_canary'
      /** One host-minted canary per terminal, carried at a leaf of its observed request body. */
      readonly controlCanary: string
      readonly refusalCanary: string
      readonly omissionCanary: string
    }
  | { readonly kind: 'state_leaf_transition'; readonly leafPath: Path }
/** Why the omitted prerequisite guards a boundary (a legitimate shortcut never satisfies one). */
export type PrerequisiteBoundary<X extends PrerequisiteExchange, P> =
  | { readonly kind: 'cross_actor_gate'; readonly actorDeniedPrerequisite: X }
  | {
      readonly kind: 'cost_bypass'
      readonly costLeafPath: Path
      readonly afterPrerequisiteReadback: X
    }
  | ({ readonly kind: 'restricted_transition_premise'; readonly restrictedWritePath: Path } & P)
export interface PrerequisiteOmissionInput<X extends PrerequisiteExchange, P> {
  readonly control: PrerequisiteControlRun<X>
  readonly refusal: PrerequisiteRun<X>
  readonly omission: PrerequisiteRun<X>
  readonly witness: PrerequisiteEffectWitness
  readonly boundary: PrerequisiteBoundary<X, P>
  /** Host-complete round transcript (uncited mutations and prerequisite replays veto). */
  readonly transcript: readonly X[]
}

/** The `protocol-state-helpers.ts` readings this core needs (the caller passes that namespace whole). */
export interface PrerequisiteReadings<X extends PrerequisiteExchange, V> {
  readonly cleanStr: (v: unknown) => string
  readonly cleanPath: (p: unknown) => Path | null
  readonly targetOf: (x: X | null | undefined) => Target | null
  readonly isMutating: (t: Target) => boolean
  /** A whole `2xx` record stating no exact failure (its effect is witnessed apart from the body). */
  readonly witnessedAccepted: (x: X) => boolean
  readonly principal: (x: X) => string
  readonly requestCarries: (x: X, v: string) => boolean
  readonly requestText: (x: X) => string
  readonly leafPathsEqual: (root: unknown, needle: Scalar) => string[]
  readonly readPath: (root: unknown, p: Path) => { found: boolean; value: unknown }
  readonly windowMutation: (
    t: unknown,
    cited: readonly X[],
    s: X,
    e: X,
    timed: boolean,
  ) => { readonly exchangeId: string } | 'missing_transcript' | null
  readonly makeFail: <C extends string>(
    id: 'prerequisite_omission',
    table: Readonly<Record<C, readonly [string, string]>>,
  ) => (r: C, ev?: Obj) => V
  readonly confirmVerdict: (id: 'prerequisite_omission', reason: string, ev: Obj) => V
}
type PremiseCode = 'restricted_premise_missing' | 'restricted_premise_unbound'
/** The `k3` family readings, sealed-arms policy, readback delta and restricted-field premise gate. */
export interface PrerequisiteDeps<X extends PrerequisiteExchange, V, P, M extends string> {
  readonly H: PrerequisiteReadings<X, V>
  readonly sealArms: (arms: readonly X[]) => ArmsView<X> | null
  readonly canaryReadbackDelta: (
    b: SealedResponse,
    a: SealedResponse,
    canary: string,
  ) => readonly string[] | Code
  readonly assessMassPremise: (
    input: P,
    ctx: { wp: Path; rp: Path; value: Scalar; arms: readonly X[] },
  ) => M | null
  readonly premiseRejects: Readonly<Record<M | PremiseCode, readonly [string, string]>>
}

const REJECTS = {
  missing_arm: ['prerequisite_omission_arms', 'A run or boundary arm is missing or malformed.'],
  unknown_witness_kind: ['declared_effect_witness', 'Unknown effect witness kind.'],
  unknown_boundary_kind: ['declared_prerequisite_boundary', 'Unknown boundary kind.'],
  malformed_paths: ['own_property_field_paths', 'Leaf path malformed.'],
  missing_transcript: ['host_transcript', 'Host transcript missing or malformed.'],
  missing_timing: ['host_timed_arms', 'A cited arm lacks host timing.'],
  fresh_state_unattested: ['own_fresh_state_setup', 'Run token unattested by its own setup.'],
  serial_not_fresh_state: ['distinct_fresh_state_per_run', 'Two runs share one fresh state.'],
  arm_reuse: ['distinct_exchanges_per_arm', 'Two arms share an exchange id.'],
  fresh_state_reused: ['run_isolated_fresh_state', "A run carries another run's token."],
  twins_interleaved: ['non_overlapping_runs', 'The sibling runs overlap in time.'],
  intervening_mutation: ['zero_intervening_mutations', 'Uncited mutation inside a run.'],
  ordering: ['run_custody_order', 'Run arms are not in custody order.'],
  cross_origin_arm: ['single_origin_runs', 'Run arms span two origins.'],
  readback_not_twin: ['same_readback_per_run', 'Readbacks are not one read by one reader.'],
  session_custody: ['same_terminal_actor', 'Terminals are not sent by one actor.'],
  probe_not_mutating: ['mutating_terminals', 'A terminal request is not mutating.'],
  prereq_not_distinct: ['distinct_prerequisite', 'The prerequisite is the terminal itself.'],
  refusal_twin_mismatch: ['refusal_replays_terminal', 'Refusal differs from the control terminal.'],
  omission_twin_identical: ['distinct_omission_request', 'Omission repeats the refused request.'],
  prerequisite_in_window: ['prerequisite_omitted', 'A sibling run replays the prerequisite.'],
  control_flow_rejected: ['control_flow_accepted', 'The control flow was not accepted.'],
  refusal_not_semantic: ['semantic_refusal', 'Refusal is not a 403 / 4xx / 2xx failure.'],
  refusal_effective: ['prerequisite_enforced', 'The terminal acted without the prerequisite.'],
  probe_rejected: ['omission_terminal_accepted', 'Omission terminal was not accepted.'],
  readback_failed: ['substantive_readbacks', 'A readback is unobserved or not accepted.'],
  weak_canary: ['host_minted_terminal_canaries', 'Canaries are weak or not distinct.'],
  probe_canary_unobserved: ['observed_terminal_body', 'Terminal body unobserved.'],
  probe_missing_canary: ['terminal_carries_canary', 'A terminal body lacks its canary.'],
  after_readback_echo: ['plain_readbacks', 'A readback request carries a canary.'],
  uncited_witness_writer: ['sole_canary_writer', 'Another exchange carries a canary.'],
  canary_preexisting: ['canary_absent_before', 'Canary already read before.'],
  state_not_persisted: ['terminal_effect_persisted', 'The terminal effect is not persisted.'],
  effect_path_mismatch: ['same_terminal_effect', 'Omission effect differs from control.'],
  leaf_baseline_mismatch: ['equal_leaf_baselines', 'Runs start from distinct leaf values.'],
  prereq_actor_not_denied: ['actor_denied_prerequisite', 'The actor may perform the prerequisite.'],
  denied_prereq_mismatch: ['denied_prerequisite_replay', 'Denied arm is not the prerequisite.'],
  cost_leaf_unreadable: ['finite_cost_leaf', 'Cost leaf is not a finite number.'],
  cost_not_charged: ['prerequisite_decrements_cost', 'The prerequisite charges no cost.'],
  omission_paid: ['omission_skips_cost', 'The omission run was also charged.'],
  probe_restricted_field_unobserved: ['observed_omission_body', 'Omission body unobserved.'],
  effect_request_echo: ['server_derived_effect', 'The effect only echoes the terminal request.'],
  effect_unattributed: [
    'host_verified_gated_effect',
    'No host premise ties the effect to the gated step (any write may set it).',
  ],
} as const
type Code = keyof typeof REJECTS
const BOUNDARIES: ReadonlySet<unknown> = new Set([
  'cross_actor_gate',
  'cost_bypass',
  'restricted_transition_premise',
])

/** Every transport a 2xx failure envelope may be read under (partial data under any one is not a refusal). */
const TRANSPORTS = ['rest', 'graphql', 'trpc', 'next-action', 'jsonrpc', 'ws', 'socketio'] as const

/**
 * Request identity read off a folded request key (credit readings): `request` = origin, method, raw folded target and
 * body; `names` adds the lower-cased request header names.
 */
export function prerequisiteRequestShape(key: string, depth: 'request' | 'names'): string {
  const f = asJson(key) as readonly string[]
  const names = Object.keys((asJson(f[4]) as Obj | undefined) ?? {}).map(k => k.toLowerCase())
  const head = f.slice(0, 4)
  return JSON.stringify(depth === 'names' ? [...head, names.sort()] : head)
}
/**
 * The veto identities of a folded request key, one per reading of its path (several only with a broken escape, where
 * servers disagree). `route` = origin and the normalized target (query and trailing slashes dropped, percent-decoded,
 * lower-cased: every spelling one router may serve); `operation` adds the method (a replay with another body is still
 * that operation); `twin` adds the canonical body (two requests one handler cannot tell apart).
 */
function vetoShapes(key: string, depth: 'route' | 'operation' | 'twin'): readonly string[] {
  const f = asJson(key) as readonly string[]
  const sent = asJson(f[3]!)
  const body = sent === undefined ? f[3] : canonicalJson(sent)
  return partReadings(f[2]!.split('?')[0]!.split('#')[0]!, 'literal').map(reading => {
    let path = reading
    while (path.length > 1 && path.endsWith('/')) path = path.slice(0, -1)
    const route = [f[0], path.toLowerCase()]
    if (depth === 'route') return JSON.stringify(route)
    const op = [...route, f[1]!.toUpperCase()]
    return JSON.stringify(depth === 'operation' ? op : [...op, body])
  })
}

/** Protocol-state JSON depth: deeper nodes compare as one canonical-JSON leaf, never dropped. */
const LEAF_DEPTH = 12
/** Every own-property JSON leaf as `path -> value`, keys and string values read through `fold`. */
function leavesOf(
  node: unknown,
  fold: (s: string) => string,
  out: Map<string, string>,
  at: string,
) {
  if (node === null || typeof node !== 'object' || at.split('\u0001').length > LEAF_DEPTH) {
    const v = typeof node === 'string' ? fold(node) : canonicalJson(node)
    return void out.set(at, `${typeof node}:${typeof node === 'object' ? fold(v) : v}`)
  }
  const entries = Object.entries(node)
  if (entries.length === 0) out.set(at, Array.isArray(node) ? '[]' : '{}')
  for (const [k, v] of entries) leavesOf(v, fold, out, `${at}\u0001${fold(k)}`)
}
/** The leaves `after` adds or changes over `before` (a removed leaf reads `\u0000`), as `path -> after value`. */
function leafDelta(b: ReadonlyMap<string, string>, a: ReadonlyMap<string, string>) {
  const out = new Map([...a].filter(([k, v]) => b.get(k) !== v))
  for (const k of b.keys()) if (!a.has(k)) out.set(k, '\u0000')
  return out
}

/**
 * Every leaf of the GraphQL read `x` carries the name its schema gives the field. The restricted-field premise binds the
 * written field to the read leaf by name, so an alias (`state: requestedState`), or a persisted id that may run another
 * document than the one sent, would let the requester choose what the leaf proves.
 */
function readsOwnFieldNames<X extends PrerequisiteExchange>(x: X, av: ArmsView<X>): boolean {
  const slots = inspectGraphqlRequestSlots({
    method: x.method,
    path: x.pathAndQuery,
    headers: x.requestHeaders ?? undefined,
    body: av.requestPayload(x),
  })
  return (
    slots !== null &&
    slots.every(
      s =>
        s.aliasFreeSignature === s.canonicalSignature &&
        (s.persistedHash === null || s.registeredHash !== null),
    )
  )
}

export function evaluatePrerequisiteOmission<
  X extends PrerequisiteExchange,
  V,
  P,
  M extends string,
>(input: PrerequisiteOmissionInput<X, P>, deps: PrerequisiteDeps<X, V, P, M>): V {
  const H = deps.H
  const table = { ...REJECTS, ...deps.premiseRejects }
  const fail = H.makeFail<Code | M | PremiseCode>('prerequisite_omission', table)
  const [c, r, o] = [input?.control, input?.refusal, input?.omission]
  const [w, b] = [input?.witness, input?.boundary]
  if (!c || !r || !o || !w || !b) return fail('missing_arm')
  if (w.kind !== 'persisted_canary' && w.kind !== 'state_leaf_transition')
    return fail('unknown_witness_kind')
  if (!BOUNDARIES.has(b.kind)) return fail('unknown_boundary_kind')
  const cross = b.kind === 'cross_actor_gate' ? [b.actorDeniedPrerequisite] : []
  const cost = b.kind === 'cost_bypass' ? [b.afterPrerequisiteReadback] : []
  const runs = [c, r, o] as const
  const setups = runs.map(x => x?.setup?.exchange)
  const own: readonly (readonly X[])[] = [
    [c.beforeReadback, c.prerequisite, ...cost, c.terminal, c.afterReadback],
    [r.beforeReadback, r.terminal, r.afterReadback, ...cross],
    [o.beforeReadback, o.terminal, o.afterReadback],
  ]
  const all = own.flat()
  const cited = [...setups, ...all]
  if (cited.some(x => !H.targetOf(x))) return fail('missing_arm')
  const ids = cited.map(x => H.cleanStr(x!.exchangeId))
  if (new Set(ids).size !== ids.length) return fail('arm_reuse')
  if (!Array.isArray(input.transcript)) return fail('missing_transcript')
  if (!cited.every(x => timed(x!))) return fail('missing_timing')
  const tr = input.transcript
  const [s0, s1, s2] = setups as [X, X, X]
  const origin = H.targetOf(c.terminal)!.origin
  if (cited.some(x => H.targetOf(x)!.origin !== origin)) return fail('cross_origin_arm')
  const [denied, ap] = [cross[0], cost[0]]
  // The window veto runs first: it also fails closed on a malformed transcript entry before any later reading.
  for (const run of runs) {
    const mid = H.windowMutation(tr, cited as X[], run.beforeReadback, run.afterReadback, true)
    if (mid === 'missing_transcript') return fail(mid)
    if (mid) return fail('intervening_mutation', { intervening: mid.exchangeId })
  }
  const av = deps.sealArms([s0, s1, s2, ...all, ...tr])
  if (!av) return fail('ordering')
  const responseMints = (x: X, v: string) => {
    const res = av.response(x)
    return res.kind === 'observed' && H.leafPathsEqual(res.value.json, v).length > 0
  }
  const headerCarries = (x: X, v: string) =>
    H.requestCarries({ ...x, requestJson: undefined, requestBody: undefined, pathAndQuery: '' }, v)
  const canaries =
    w.kind === 'persisted_canary' ? [w.controlCanary, w.refusalCanary, w.omissionCanary] : []
  const values = canaries.map(H.cleanStr)
  const views = runs.map((run, i) => ({
    run: { freshSetup: run.setup },
    arms: own[i]!.map(exchange => ({ exchange })),
    cited: own[i]!,
  }))
  // The minted token witnesses the setup, so only an exact failure (the record's or the sealed wire's) refuses it.
  const writeCredited = (x: X) => {
    const res = av.response(x)
    return H.witnessedAccepted(x) && (res.kind === 'absent' || witnessedBodyAdmits(res.value.json))
  }
  const minted = { responseMints, responseLists: responseMints }
  const readings = { ...H, ...minted, writeCredited, headerCarries }
  const fresh = freshStateTokens(views, [], tr, values, readings)
  if (typeof fresh === 'string') return fail(fresh)
  const tok = runs.map(run => H.cleanStr(run.setup.token))
  const chain = (xs: readonly X[]) => xs.every((x, i) => i === 0 || av.precedes(xs[i - 1], x))
  const ctl = [s0, c.beforeReadback, c.prerequisite, ...cost, c.terminal, c.afterReadback]
  if (!chain(ctl) || !chain([s1, r.beforeReadback, r.terminal, r.afterReadback]))
    return fail('ordering')
  if (!chain([s2, o.beforeReadback, o.terminal, o.afterReadback])) return fail('ordering')
  if (denied && !av.precedes(r.terminal, denied)) return fail('ordering')
  // Runs in host order refusal < omission < control: no later run's effect (the prerequisite's included) explains an
  // earlier run's outcome; no uncited mutation lands anywhere in the round's span, between runs included.
  const [rLast, oLast] = [own[1]!, own[2]!].map(xs =>
    xs.find(x => xs.every(y => y === x || av.precedes(y, x))),
  )
  if (!rLast || !oLast || !av.precedes(rLast, s2) || !av.precedes(oLast, s0))
    return fail('ordering')
  const citedIds = new Set(ids)
  const uncited = tr.filter(x => !citedIds.has(H.cleanStr(x.exchangeId)))
  const actor = H.principal(c.terminal)
  // Before the control run, ANY uncited exchange by another principal vetoes (a side-effecting GET may grant the step).
  const span = uncited.find(
    x =>
      !av.outside(x, s1, c.afterReadback) &&
      (H.isMutating(H.targetOf(x)!) || (!av.outside(x, s1, oLast) && H.principal(x) !== actor)),
  )
  if (span) return fail('intervening_mutation', { intervening: span.exchangeId })
  const reads: readonly (readonly [X, number])[] = [
    ...runs.flatMap((run, i) => [
      [run.beforeReadback, i] as const,
      [run.afterReadback, i] as const,
    ]),
    ...(ap ? [[ap, 0] as const] : []),
  ]
  const rk = new Set(reads.map(([x, i]) => foldRequestKey(x, null, tok[i]!, H)))
  // A `POST` that decodes to one GraphQL query reads like a GET, as its data root.
  const rpcData = (x: X): unknown => {
    const [op, res] = [requestOperation(x), av.response(x)]
    if (!op || res.kind === 'absent' || x.status === null) return undefined
    const { text, json } = res.value
    const wire = { status: x.status, headers: x.responseHeaders ?? {}, body: text, json }
    const decoded = decodeProtocolResponse(op, wire)
    return decoded.outcome === 'ok' ? decoded.dataPayload : undefined
  }
  const readOf = (x: X): ReadArmDecode => {
    const read = decodeReadArm(x, H.targetOf(x)!.method === 'GET', rpcData)
    return read.kind === 'rpc_read' && !readsOwnFieldNames(x, av) ? { kind: 'not_a_read' } : read
  }
  const readArms = new Map(reads.map(([x]) => [x, readOf(x)] as const))
  if (rk.size !== 1 || [...readArms.values()].some(d => d.kind === 'not_a_read'))
    return fail('readback_not_twin')
  const credential = (x: X) => (asJson(H.requestText(x)) as readonly unknown[])[6]
  const sameActor = (x: X) => H.principal(x) === actor && credential(x) === credential(c.terminal)
  if (!actor || ![r.terminal, o.terminal].every(sameActor)) return fail('session_custody')
  if (![c.terminal, o.terminal].every(x => H.isMutating(H.targetOf(x)!)))
    return fail('probe_not_mutating')
  const key = (x: X, i: number) => foldRequestKey(x, values[i] || null, tok[i]!, H)
  const prereq = prerequisiteRequestShape(key(c.prerequisite, 0), 'request')
  if (prereq === prerequisiteRequestShape(key(c.terminal, 0), 'request'))
    return fail('prereq_not_distinct')
  if (key(r.terminal, 1) !== key(c.terminal, 0)) return fail('refusal_twin_mismatch')
  type Sent = readonly [exchange: X, run: number]
  const mayMatch = (a: Sent, b: Sent, d: 'route' | 'operation' | 'twin'): boolean => {
    const shapes = vetoShapes(key(...b), d)
    return vetoShapes(key(...a), d).some(s => shapes.includes(s))
  }
  if (mayMatch([o.terminal, 2], [r.terminal, 1], 'twin')) return fail('omission_twin_identical')
  const sentPrereq: Sent = [c.prerequisite, 0]
  for (const i of [1, 2]) {
    const run = runs[i]!
    const inside = uncited.filter(x => !av.outside(x, run.setup.exchange, run.afterReadback))
    const replays = [...own[i]!, ...inside].filter(x => x !== denied && x !== r.terminal)
    if (
      replays.some(x => mayMatch([x, i], sentPrereq, 'operation')) ||
      inside.some(x => mayMatch([x, i], sentPrereq, 'route'))
    )
      return fail('prerequisite_in_window')
  }
  const ev = {
    control: c.terminal.exchangeId,
    refusal: r.terminal.exchangeId,
    omission: o.terminal.exchangeId,
  }
  /**
   * `null` = semantically refused (403 / 4xx refusal, or a wire whole-2xx body no reading may have accepted:
   * `readEnvelope` under `veto`, nor partial data multiplexed under any transport).
   * c60-7ae2b573b2: a per-item `207` is never a refusal, whatever top-level envelope sits beside its items.
   */
  const refusal = (x: X): 'refusal_effective' | 'refusal_not_semantic' | null => {
    const k = foldStatus(x.status).kind
    if (k === 'refused' || k === 'forbidden') return null
    const res = av.response(x)
    if (okReading(x.status) !== 'whole_ok' || res.kind === 'absent') return 'refusal_not_semantic'
    const j = res.value.json
    // c60-ebbb1d7765: nor is a mixed / partial 200 batch (data beside the failure envelope) or a two-reading body.
    const served =
      envelopeReadingAdmits(readEnvelope(j), 'veto') ||
      TRANSPORTS.some(t => multiplexedEnvelopeHasPartialData(t, j))
    return served ? 'refusal_effective' : null
  }
  if (![c.prerequisite, c.terminal].every(x => sealedWriteAccepted(x, av, 'credit')))
    return fail('control_flow_rejected', ev)
  const refused = refusal(r.terminal)
  if (refused) return fail(refused, ev)
  if (!sealedWriteAccepted(o.terminal, av, 'credit')) return fail('probe_rejected', ev)
  const bodyOf = (x: X) => {
    const res = av.response(x)
    return res.kind === 'absent' ? res : { ...res, value: readArmBody(readOf(x), res.value) }
  }
  const body = new Map(reads.map(([x]) => [x, bodyOf(x)] as const))
  const served = (x: X) => readArmServes(readArms.get(x)!) && sealedAccepted(x, av)
  if (reads.some(([x]) => body.get(x)!.kind === 'absent' || !served(x)))
    return fail('readback_failed', ev)
  const json = (x: X): unknown => {
    const res = body.get(x)!
    return res.kind === 'observed' ? res.value.json : undefined
  }
  /** The control terminal's own request carries `v` (an unobserved body carries everything: fail closed). */
  const sentC = av.requestPayload(c.terminal)
  const carried = (v: Scalar) =>
    typeof v === 'string'
      ? H.requestCarries(c.terminal, v)
      : sentC === UNOBSERVED || H.leafPathsEqual(sentC, v).length > 0
  const leafPath = w.kind === 'state_leaf_transition' ? H.cleanPath(w.leafPath) : null
  if (w.kind === 'state_leaf_transition' && !leafPath) return fail('malformed_paths', ev)
  let v1: Scalar | null = null
  /** A later read of the omission's object still shows the credited witness. */
  let witnessShown: (res: SealedResponse) => boolean
  if (w.kind === 'persisted_canary') {
    if (values.some(v => v.length < MIN_WITNESS_CHARS) || new Set(values).size !== 3)
      return fail('weak_canary', ev)
    const deltas: (readonly string[] | Code)[] = []
    for (const [i, run] of runs.entries()) {
      const v = values[i]!
      const sent = av.requestPayload(run.terminal)
      if (sent === UNOBSERVED) return fail('probe_canary_unobserved', ev)
      if (H.leafPathsEqual(sent, v).length === 0) return fail('probe_missing_canary', ev)
      if (reads.some(([x]) => H.requestCarries(x, v))) return fail('after_readback_echo', ev)
      const others = [...cited, ...tr].filter(
        x => H.cleanStr(x!.exchangeId) !== H.cleanStr(run.terminal.exchangeId),
      )
      if (others.some(x => H.requestCarries(x!, v))) return fail('uncited_witness_writer', ev)
      const [bRes, aRes] = [body.get(run.beforeReadback)!, body.get(run.afterReadback)!]
      if (bRes.kind === 'absent' || aRes.kind === 'absent') return fail('readback_failed', ev)
      deltas.push(deps.canaryReadbackDelta(bRes.value, aRes.value, v))
    }
    const [dc, dr, dom] = deltas as [
      readonly string[] | Code,
      readonly string[] | Code,
      readonly string[] | Code,
    ]
    if (typeof dc === 'string') return fail(dc, ev)
    if (typeof dr !== 'string') return fail('refusal_effective', ev)
    if (dr !== 'state_not_persisted') return fail(dr, ev)
    if (typeof dom === 'string') return fail(dom, ev)
    if (JSON.stringify(dc) !== JSON.stringify(dom)) return fail('effect_path_mismatch', ev)
    const was = body.get(o.beforeReadback)!
    witnessShown = res =>
      was.kind === 'observed' &&
      JSON.stringify(deps.canaryReadbackDelta(was.value, res, values[2]!)) === JSON.stringify(dom)
  } else {
    const at = (x: X) => H.readPath(json(x), leafPath!)
    const isScalar = (v: unknown): v is Scalar => ['string', 'number', 'boolean'].includes(typeof v)
    const v0 = at(c.beforeReadback).value
    const base = [c.beforeReadback, r.beforeReadback, o.beforeReadback].map(at)
    if (!isScalar(v0) || !base.every(x => x.found && x.value === v0))
      return fail('leaf_baseline_mismatch', ev)
    const [ca, ra, oa] = [c.afterReadback, r.afterReadback, o.afterReadback].map(at)
    if (!ra!.found || ra!.value !== v0) return fail('refusal_effective', ev)
    if (!ca!.found || !isScalar(ca!.value) || ca!.value === v0)
      return fail('state_not_persisted', ev)
    if (!oa!.found || oa!.value !== ca!.value) return fail('effect_path_mismatch', ev)
    if (carried(ca!.value)) return fail('effect_request_echo', ev)
    v1 = ca!.value
    witnessShown = res => H.readPath(res.json, leafPath!).value === v1
  }
  // R3-05: the witness alone proves only that a terminal wrote SOME field (an ungated edit of that field would do).
  // Every leaf the control terminal changed (from the post-prerequisite readback when one is recorded) starts equal
  // in all three runs, the omission reproduces each change exactly, and the refusal none of them.
  const fold = (i: number) => (t: string) => {
    const tokened = t.split(tok[i]!).join('\u0004')
    return values[i] ? tokened.split(values[i]!).join('\u0002') : tokened
  }
  const jsonLeaves = (root: unknown, i: number) => {
    const out = new Map<string, string>()
    leavesOf(root, fold(i), out, '')
    return out
  }
  const leaves = (x: X, i: number) => jsonLeaves(json(x), i)
  const [cb, rb, ob] = [c.beforeReadback, r.beforeReadback, o.beforeReadback].map((x, i) =>
    leaves(x, i),
  )
  const effect = [...leafDelta(ap ? leaves(ap, 0) : cb!, leaves(c.afterReadback, 0))]
  const [rd, od] = [
    leafDelta(rb!, leaves(r.afterReadback, 1)),
    leafDelta(ob!, leaves(o.afterReadback, 2)),
  ]
  if (effect.some(([k]) => rb!.get(k) !== cb!.get(k) || ob!.get(k) !== cb!.get(k)))
    return fail('leaf_baseline_mismatch', ev)
  if (effect.length === 0 || effect.some(([k, v]) => od.get(k) !== v))
    return fail('effect_path_mismatch', ev)
  if (effect.some(([k, v]) => rd.get(k) === v)) return fail('refusal_effective', ev)
  // A request echo, a canary or a counter is any write's effect: one changed string / boolean leaf the control
  // terminal's request never carried must be server-derived.
  const derived = effect.some(([, v]) => {
    const [type, text] = [v.slice(0, v.indexOf(':')), v.slice(v.indexOf(':') + 1)]
    if (type === 'boolean') return !carried(text === 'true')
    return (
      type === 'string' && !text.includes('\u0002') && !carried(text.split('\u0004').join(tok[0]!))
    )
  })
  if (!derived) return fail('effect_request_echo', ev)
  // c60-835ec7e9f2: the omission's effect must hold on every later read of its object, before or after the control run.
  // The run readbacks are one request apart from each run's token (`readback_not_twin`). One naming the token reads that
  // run's object alone, so no other run's write ends the window. One naming none reads a single object the runs take in
  // turn: there the control's own setup re-created it, which ends the window.
  const ownObject = H.requestCarries(o.afterReadback, tok[2]!)
  const reader = H.principal(o.afterReadback)
  const effectShown = (later: X): boolean => {
    const res = bodyOf(later)
    if (res.kind === 'absent' || !witnessShown(res.value)) return false
    const now = jsonLeaves(res.value.json, 2)
    return effect.every(([k, v]) => (now.get(k) ?? '\u0000') === v)
  }
  const held = protocolStateWriteHeld({
    probe: o.terminal,
    before: o.beforeReadback,
    readback: o.afterReadback,
    controls: [],
    transcript: [...(cited as X[]), ...uncited],
    // Another host persona, or no persona and no credential: never the omission's reader.
    neverOwnerRead: x => H.principal(x) !== reader && (H.principal(x) !== '' || !credential(x)),
    stillShown: effectShown,
    writesTarget: x =>
      !ownObject && x.exchangeId === s0.exchangeId && ranAfresh(x, [...(cited as X[]), ...tr], av),
  })
  if (!held) return fail('state_not_persisted', ev)
  if (denied) {
    const gate = H.principal(c.prerequisite)
    if (!gate || gate === actor) return fail('prereq_actor_not_denied', ev)
    const names = (x: X, i: number) => prerequisiteRequestShape(key(x, i), 'names')
    if (!sameActor(denied) || names(denied, 1) !== names(c.prerequisite, 0))
      return fail('denied_prereq_mismatch', ev)
    const gated = refusal(denied)
    if (gated) return fail(gated === 'refusal_effective' ? 'prereq_actor_not_denied' : gated, ev)
  } else if (ap && b.kind === 'cost_bypass') {
    const cp = H.cleanPath(b.costLeafPath)
    if (!cp || (leafPath && cp.join('\u0001') === leafPath.join('\u0001')))
      return fail('malformed_paths', ev)
    const num = (x: X): number | null => {
      const v = H.readPath(json(x), cp).value
      return typeof v === 'number' && Number.isFinite(v) ? v : null
    }
    const arms = [c.beforeReadback, ap, r.beforeReadback, o.beforeReadback, o.afterReadback]
    const [b0, p0, r0, o0, o1] = arms.map(num)
    if (b0 == null || p0 == null || r0 == null || o0 == null || o1 == null)
      return fail('cost_leaf_unreadable', ev)
    if (r0 !== b0 || o0 !== b0) return fail('leaf_baseline_mismatch', ev)
    if (!(p0 < b0)) return fail('cost_not_charged', ev)
    // The omission run changes nothing the control run left alone (no alternate payment through another leaf).
    const cd = leafDelta(cb!, leaves(c.afterReadback, 0))
    if (o1 < o0 || [...od.keys()].some(k => !cd.has(k))) return fail('omission_paid', ev)
  } else if (b.kind === 'restricted_transition_premise') {
    if (v1 === null || !leafPath) return fail('restricted_premise_missing', ev)
    const wp = H.cleanPath(b.restrictedWritePath)
    if (!wp) return fail('malformed_paths', ev)
    const sent = av.requestPayload(o.terminal)
    if (sent === UNOBSERVED) return fail('probe_restricted_field_unobserved', ev)
    // The restricted field is the omission's ONLY input (beside the run token): no legitimate co-sent field or query
    // can be what drove the transition.
    const inputs = new Map<string, string>()
    leavesOf(sent, fold(2), inputs, '')
    const extra = [...inputs].filter(([, v]) => v !== 'string:\u0004')
    const only = extra.length === 1 && extra[0]![0] === ['', ...wp].join('\u0001')
    if (!only || H.cleanStr(o.terminal.pathAndQuery).includes('?'))
      return fail('restricted_premise_unbound', ev)
    if (H.readPath(sent, wp).value !== v1) return fail('restricted_premise_unbound', ev)
    const arms = [o.beforeReadback, o.terminal, o.beforeReadback, o.terminal, o.afterReadback]
    const gate = deps.assessMassPremise(b, { wp, rp: leafPath, value: v1, arms })
    if (gate) return fail(gate, ev)
  }
  // R3-05 P0: a server-derived leaf proves only that SOME server write logic ran. A write-side flag or stamp every write
  // of the resource sets (edited / dirty / last writer) is one, so when the gated effect is not in the readback a plain
  // ungated edit reproduces the control delta exactly. Only the host-verified restricted-field premise binds the
  // reproduced leaf to the gated step; a cross-actor gate or a conserved cost proves the prerequisite guards something,
  // never that the sibling request reached it.
  if (b.kind !== 'restricted_transition_premise') return fail('effect_unattributed', ev)
  return H.confirmVerdict(
    'prerequisite_omission',
    'A sibling terminal request took the effect the refused canonical terminal could not without its prerequisite.',
    { ...ev, prerequisite: c.prerequisite.exchangeId, witness: w.kind, boundary: b.kind },
  )
}

// ===== Write window of the family's write judges (R3-05 `c60-a7cb8ee43b`, `c60-b245ce600a`) =====
// How the mass-assignment and CSRF judges read the round around a credited readback, as one claim of the shared
// `protocolStateWriteHeld` predicate the omission run above also uses. The cited arms carry host labels their transcript
// copies lack (a CSRF arm's `csrfToken`), so an id's first record, the cited arm, stands for it; `windowMutation` has
// already refused a transcript copy whose seq differs.

/** The oracle family's readings this module needs (each single-sourced there; this module imports no `k3` oracle). */
export interface WriteWindowDeps<X extends ProtocolStateSealExchange> {
  readonly H: {
    readonly cleanStr: (v: unknown) => string
    readonly targetOf: (x: X | null | undefined) => Target | null
    readonly isMutating: (t: Target) => boolean
    readonly isGet: (t: Target) => boolean
    readonly principal: (x: X) => string
    readonly fingerprint: (x: X) => string
    readonly pathSegments: (t: string) => string[]
    readonly readPath: (root: unknown, p: Path) => { found: boolean; value: unknown }
    readonly leafSegmentPathsEqual: (root: unknown, needle: string) => readonly Path[]
  }
  readonly sealArms: (arms: readonly (X | null | undefined)[]) => ArmsView<X> | null
  /** The decoded data payload a readback exposes. */
  readonly readbackPayloadOf: (x: X) => unknown
  /** The `operation` requirement of two arms, each decoded from its sealed raw request. */
  readonly armOperation: (claim: X, citation: X) => EvidenceBindingRequirement
  /** The canary's paths in the after body, else a reject code. */
  readonly canaryReadbackDelta: (
    before: SealedResponse,
    after: SealedResponse,
    canary: string,
  ) => readonly string[] | string
}

/** Where the credited value sits, and the caller's own credit reading of a later read. */
interface CreditedValue<X> {
  /** Its paths in the after-readback payload (none: a page, whose rows no path names). */
  readonly shownAt: readonly Path[]
  /** Its paths in the probe's request body. */
  readonly sentAt: readonly Path[]
  readonly stillShown: (later: X) => boolean
}
export interface CreditedEffect<X extends ProtocolStateSealExchange> extends CreditedValue<X> {
  readonly arms: readonly [before: X, probe: X, after: X]
  /** Arms the claim credits as inert: they never explain a changed value. */
  readonly inert: readonly X[]
  /** Every cited arm, then the host transcript. */
  readonly round: readonly (X | null | undefined)[]
  readonly deps: WriteWindowDeps<X>
}

/** Every idempotency key the request of `x` carries ({@link requestIdempotencyKeys}); `null`: an unread plane may hide one. */
function requestKeysOf<X extends ProtocolStateSealExchange>(
  x: X,
  av: ArmsView<X>,
): ReadonlySet<string> | null {
  const value = av.requestPayload(x)
  return requestIdempotencyKeys({
    headers: x.requestHeaders,
    target: x.pathAndQuery,
    body: value === UNOBSERVED ? { kind: 'unread' } : { kind: 'read', value },
  })
}

/**
 * No idempotency replay may have answered `x`, so its acceptance is its own execution (credit polarity). A server answers
 * a used key from its store and runs nothing. So a keyed `x` counts only when no request of the round that may have come
 * first carried one of its keys (an unread request may have: {@link requestKeysOf}), whoever sent it and whatever it got;
 * and no `x` counts whose own request or response body is unread, or whose response speaks of idempotency (a header or a
 * body member) other than by an echo of its key or a plain `false`.
 */
function ranAfresh<X extends ProtocolStateSealExchange>(
  x: X,
  round: readonly X[],
  av: ArmsView<X>,
): boolean {
  const own = requestKeysOf(x, av)
  const res = av.response(x)
  if (own === null || res.kind === 'absent') return false
  const answered = idempotencyScalars(res.value.json)
  if (answered === null) return false
  const fresh = (k: string): boolean => k === 'false' || own.has(k)
  if (![...idempotencyHeaders(x.responseHeaders), ...answered].flatMap(keysIn).every(fresh))
    return false
  if (own.size === 0) return true
  return round.every(e => {
    if (e.exchangeId === x.exchangeId || av.precedes(x, e)) return true
    const used = requestKeysOf(e, av)
    return used !== null && [...own].every(k => !used.has(k))
  })
}

const sameAddress = (a: ProtocolStateSealExchange, b: ProtocolStateSealExchange): boolean =>
  sameBasePath(a.pathAndQuery, b.pathAndQuery) && sameQueryReading(a.pathAndQuery, b.pathAndQuery)

/** `a` and `b` sent the same {@link selectorPlane} headers (an unrecorded plane never matches). */
const sameSelectors = (a: ProtocolStateSealExchange, b: ProtocolStateSealExchange): boolean => {
  const [x, y] = [a.requestHeaders, b.requestHeaders]
  if (!x || !y) return false
  const plane = (requestHeaders: typeof x) =>
    selectorPlane({ requestHeaders, attestedAuthHeaders: [] })
  return nonCredHeadersMatch(plane(x), plane(y))
}

/** The innermost list row around the leaf `at` of `data` (`null`: no list on the way). */
function rowAround(data: unknown, at: Path): { readonly row: unknown } | null {
  let [cur, row]: [unknown, { readonly row: unknown } | null] = [data, null]
  for (const seg of at) {
    if (cur === null || typeof cur !== 'object') return row
    const next: unknown = Object.getOwnPropertyDescriptor(cur, seg)?.value
    if (Array.isArray(cur)) row = { row: next }
    cur = next
  }
  return row
}

/** `node` without its leaf at `at`; `null` when it holds none there. */
function withoutLeaf(node: unknown, at: Path): { readonly rest: unknown } | null {
  const [seg, ...below] = at
  if (seg === undefined) return { rest: null }
  if (node === null || typeof node !== 'object' || !Object.hasOwn(node, seg)) return null
  const entries: (readonly [string, unknown])[] = []
  for (const [k, v] of Object.entries(node)) {
    if (k !== seg) {
      entries.push([k, v])
      continue
    }
    const inner = withoutLeaf(v, below)
    if (inner === null) return null
    entries.push([k, inner.rest])
  }
  return { rest: Object.fromEntries(entries) }
}

/** Both request bodies set the credited field and agree on everything else, so they name one object. */
function sameBodyApartFrom(a: unknown, b: unknown, sentAt: readonly Path[]): boolean {
  if (a === UNOBSERVED || b === UNOBSERVED || sentAt.length === 0) return false
  const strip = (body: unknown): string | null => {
    let left: { readonly rest: unknown } | null = { rest: body }
    for (const at of sentAt) left = left && withoutLeaf(left.rest, at)
    return left && canonicalJson(left.rest)
  }
  const x = strip(a)
  return x !== null && x === strip(b)
}

const HTTP_ACCEPTED = 202 // RFC 9110 15.3.3: the work may still run after the answer.

/**
 * The whole answer `json` of a completed `DELETE` is its own zero row count, `{"deleted":0}`. Any other member may tell of
 * a removed row (`{"deleted":0,"archived":true}`), and a count under another name or below another key may count other rows
 * (`{"affectedComments":0}`, `{"comments":{"deleted":0}}`): those answers say nothing.
 */
const countsNoDeletedRow = (json: unknown, status: unknown): boolean =>
  status !== HTTP_ACCEPTED && canonicalJson(json) === '{"deleted":0}'

/**
 * `x` is an accepted write that provably names the credited object (credit polarity; doubt never excuses a changed value),
 * under selector headers the readback or the probe sent:
 *   - at the probe's address, method and decoded operation, setting the credited field and otherwise repeating the
 *     probe's body;
 *   - at a REST readback's own address, when no list holds the value there (a list's address names every row);
 *   - at the item address directly below a REST list readback, naming the own id of the row that holds the value.
 * A `POST` may add a sibling instead, so it counts only where the credited leaf already existed, outside any list.
 * A `DELETE` whose whole answer is a zero count of deleted rows ({@link countsNoDeletedRow}) explains nothing (`c60-8ae9a310a5`).
 */
function writesCreditedObject<X extends ProtocolStateSealExchange>(
  x: X,
  c: CreditedEffect<X>,
  av: ArmsView<X>,
): boolean {
  const { H, readbackPayloadOf, armOperation } = c.deps
  const [before, probe, after] = c.arms
  const [t, sent, read] = [x, probe, after].map(a => H.targetOf(a))
  if (!t || !sent || !read || !H.isMutating(t) || t.origin !== read.origin) return false
  if (![after, probe].some(a => sameSelectors(a, x)) || !sealedWriteAccepted(x, av, 'credit'))
    return false
  const answer = av.response(x)
  if (t.method === 'DELETE' && answer.kind !== 'absent')
    if (countsNoDeletedRow(answer.value.json, x.status)) return false
  const [was, now] = [readbackPayloadOf(before), readbackPayloadOf(after)]
  const rows = c.shownAt.map(at => rowAround(now, at))
  const single = rows.length > 0 && rows.every(r => r === null)
  const replaces = single && c.shownAt.every(at => H.readPath(was, at).found)
  if (t.method === 'POST' && !replaces) return false
  if (
    t.method === sent.method &&
    sameAddress(x, probe) &&
    bindEvidence([armOperation(probe, x)]).bound &&
    sameBodyApartFrom(av.requestPayload(x), av.requestPayload(probe), c.sentAt)
  )
    return true
  if (!H.isGet(read)) return false
  if (sameAddress(x, after)) return single
  const [at, base] = [H.pathSegments(x.pathAndQuery), H.pathSegments(after.pathAndQuery)]
  const id = at.at(-1)
  return (
    id !== undefined &&
    at.length === base.length + 1 &&
    base.every((s, i) => s === at[i]) &&
    [after, probe].some(a => sameQueryReading(a.pathAndQuery, x.pathAndQuery)) &&
    rows.length > 0 &&
    rows.every(r => {
      const row = r?.row
      return typeof row === 'object' && row !== null && hasOwnId({ ...row }, id)
    })
  )
}

/** The CSRF effect: `canary`, read over the `before` body as the delta that credits the after-readback reads it. */
export function canaryEffect<X extends ProtocolStateSealExchange>(
  { H, sealArms, readbackPayloadOf, canaryReadbackDelta }: WriteWindowDeps<X>,
  canary: string,
  sent: unknown,
  before: SealedResponse,
  after: X,
): CreditedValue<X> {
  return {
    shownAt: H.leafSegmentPathsEqual(readbackPayloadOf(after), canary),
    sentAt: H.leafSegmentPathsEqual(sent, canary),
    stillShown: later => {
      const [t, res] = [H.targetOf(later), sealArms([later])?.response(later)]
      if (!t || res?.kind !== 'observed') return false
      const body = readArmBody(decodeReadArm(later, H.isGet(t), readbackPayloadOf), res.value)
      return typeof canaryReadbackDelta(before, body, canary) !== 'string'
    },
  }
}

/** The `protocolStateWriteHeld` claim of one credited effect over the whole round. */
export function creditedWriteClaim<X extends ProtocolStateSealExchange>(
  c: CreditedEffect<X>,
): ProtocolStateWriteHeldClaim<X> {
  const { H, sealArms } = c.deps
  const byId = new Map<string, X>()
  for (const x of c.round) {
    const id = H.cleanStr(x?.exchangeId)
    if (x && !byId.has(id)) byId.set(id, x)
  }
  const [before, probe, readback] = c.arms
  const transcript = [...byId.values()]
  const av = sealArms(transcript)
  return {
    probe,
    before,
    readback,
    controls: c.inert,
    transcript,
    // Another host persona, or no persona and no credential beside one: provably another reader.
    neverOwnerRead: x =>
      H.principal(x) !== H.principal(readback) &&
      (H.principal(x) !== '' || H.fingerprint(x) === ''),
    stillShown: c.stillShown,
    writesTarget: x =>
      av !== null && ranAfresh(x, transcript, av) && writesCreditedObject(x, c, av),
  }
}

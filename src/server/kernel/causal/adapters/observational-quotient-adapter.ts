/**
 * P2-2D-4a2 prereq: the `observational_quotient` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). It settles one host-sealed six-arm differential round on the `observational_quotient`
 * effect (`../effects/observational-quotient-effect.ts`): the round is a ledger of sealed arms (host order stamp on the
 * round's one counter, the host's single-pass `QuotientRequest` decode `decoded | contradicted | truncated`, the
 * whole-or-truncated response) plus one citation per arm name (`base_1 < base_2 < t1 < f1 < f2 < t2`, or the mirror;
 * an arm the host never recorded is `missing`) and the round's observation plane (`http_abba | db_wire_ast_diff |
 * db_snapshot_diff | stored_trigger_abba`; a stored plane cites each arm's trigger read from the same ledger).
 *
 * The adapter only resolves citations and checks custody; every ordering, request, response and plane rule is the
 * effect's. It adds:
 *  - citation custody: every arm name cites exactly one ledger arm (`arm_missing`, `arm_uncited`, `ledger_duplicate`);
 *  - clock custody: every cited arm carries a host order stamp (`arm_unstamped`: an arm the round's host never
 *    dispatched has no place on the counter, so no ordering can be read from it);
 *  - operand custody (QA-C60-D6BF58B14D): every operand word the plane credits is a host-minted canary; a
 *    model-supplied one never controls the dimension (`operand_not_host_fresh`), whatever else the round shows.
 *
 * `settleQueryDifferentialRound` is the one authoritative `query_differential` settlement (`sqli_boolean` / `nosqli`;
 * `sqli_error` never confirms on this plane): the host's six recorded `http_abba` arms are sealed through one
 * `EvidenceView` (raw wire text wins over pre-parsed records), each decoded once into its `QuotientRequest` over the
 * whole request plane (`sealedQuotientRequest`: the recorded origin rides the route, so an arm sent to another origin is
 * `route_mismatch`; every sealed query pair, body leaf and slotted header is a leaf, so no request byte outside the
 * slot escapes `slot_variance`; `unslottedHeaders`), the slot resolved as the one leaf splitting `true_1` from
 * `false_1`, then settled above. A repeated response JSON key (`response_duplicate_key`) rejects before the effect; an
 * error outcome (`foldOutcome`: also a GraphQL / JSON-RPC error under `200`) rejects only once custody, order and the
 * request plane hold, in the effect's baseline / true / false group order.
 */
import {
  evaluateObservationalQuotientEffect,
  type ObservationPlane,
  type ObservationalQuotientInput,
  type ObservationalQuotientResult,
  type OrderSpan,
  type QuotientArm,
  type QuotientArmName,
  type QuotientCanary,
  type QuotientLeaf,
  type QuotientRequest,
  type QuotientResponse,
  type RoundCanaries,
} from '../effects/observational-quotient-effect.ts'
import { parseDecodedFormUrlEncodedPlane } from '../../../core/http/decoded-param-plane.ts'
import { unicodeTokens } from '../../../core/text/unicode-tokens.ts'
import { decodeMultipartEnvelope } from '../../../protocol/codecs/multipart-envelope.ts'
import { decodeProtocolRequest } from '../../../protocol/operation-ir.ts'
import { sealLiveEvidenceView } from '../../evidence-view/seal.ts'
import type { EvidenceView } from '../../evidence-view/types.ts'
import { asJson } from '../../support/json-leaves.ts'
import { foldOutcome, outcomeIsOk, type OutcomeExchange } from '../../support/typed-outcome.ts'
import { wireTextIdentity } from '../../support/wire-text-identity.ts'
import { walkJsonLeaves } from '../../wire-leaves.ts'

/** A host exchange id of the round's sealed ledger (the adapter resolves it to the arm the host sealed). */
type ArmId = string

/** The arm's place on the round's one host order counter (`unstamped`: never dispatched by the round's host). */
export type QuotientArmStamp =
  | { readonly kind: 'stamped'; readonly span: OrderSpan }
  | { readonly kind: 'unstamped' }
export interface SealedQuotientArm {
  readonly exchangeId: ArmId
  readonly stamp: QuotientArmStamp
  readonly request: QuotientRequest
  readonly response: QuotientResponse
}
export type CitedQuotientArm =
  | { readonly kind: 'observed'; readonly arm: ArmId }
  | { readonly kind: 'missing' }
/**
 * The round's observation plane: the effect's plane, except a two-step stored plane cites each arm's trigger read
 * from the round ledger (the adapter resolves and custody-checks it like a store arm, never a caller-built arm).
 */
export type QuotientRoundPlane =
  | Exclude<ObservationPlane, { readonly kind: 'stored_trigger_abba' }>
  | {
      readonly kind: 'stored_trigger_abba'
      readonly triggers: Readonly<Record<QuotientArmName, CitedQuotientArm>>
      readonly operandCanaries: RoundCanaries
    }
/** One host-sealed six-arm differential round. */
export interface ObservationalQuotientRound {
  /** Every sealed arm the round cites, each exchange id once. */
  readonly ledger: readonly SealedQuotientArm[]
  /** The claim's probe: one injected ABBA arm. */
  readonly probe: ArmId
  /** The decoded leaf path every arm fills. */
  readonly slot: string
  readonly arms: Readonly<Record<QuotientArmName, CitedQuotientArm>>
  readonly plane: QuotientRoundPlane
}

const ARM_NAMES: readonly QuotientArmName[] = [
  'base_1',
  'base_2',
  'true_1',
  'false_1',
  'true_2',
  'false_2',
]

type Fail = Extract<ObservationalQuotientResult, { readonly ok: false }>
type Code = Fail['rejectCode']
const NEXT_MOVE: Readonly<Record<Code, Fail['unsat']['nextMove']>> = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_boundary_uncontrolled: 'witness_dimension_control',
  causal_effect_unwitnessed: 'redraw_host_entropy',
})
const fail = (rejectCode: Code, reason: string): Fail =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive: 'observational_quotient',
      reason,
      nextMove: NEXT_MOVE[rejectCode],
    }),
  })

/** Every operand canary the plane credits (the wire plane's per-arm canaries, else the two round canaries). */
function planeCanaries(p: QuotientRoundPlane): readonly QuotientCanary[] {
  switch (p.kind) {
    case 'http_abba':
    case 'db_snapshot_diff':
    case 'stored_trigger_abba':
      return [p.operandCanaries.round_1, p.operandCanaries.round_2]
    case 'db_wire_ast_diff':
      return [p.canaries.true_1, p.canaries.false_1, p.canaries.true_2, p.canaries.false_2]
    default: {
      const unknown: never = p
      return unknown
    }
  }
}

/** Resolves, custody-checks and settles one sealed six-arm round (module doc); pure. */
export function settleObservationalQuotientRound(
  round: ObservationalQuotientRound,
): ObservationalQuotientResult {
  const ledger = new Map<ArmId, SealedQuotientArm>()
  for (const arm of round.ledger) {
    if (ledger.has(arm.exchangeId))
      return fail('causal_spec_malformed', `ledger_duplicate:${arm.exchangeId}`)
    ledger.set(arm.exchangeId, arm)
  }
  const resolve = (
    cited: Readonly<Record<QuotientArmName, CitedQuotientArm>>,
    role: '' | 'trigger:',
  ): Fail | Record<QuotientArmName, QuotientArm> => {
    const arms = new Map<QuotientArmName, QuotientArm>()
    for (const name of ARM_NAMES) {
      const c = cited[name]
      if (c.kind === 'missing') return fail('causal_spec_malformed', `arm_missing:${role}${name}`)
      const sealed = ledger.get(c.arm)
      if (sealed === undefined) return fail('causal_spec_malformed', `arm_uncited:${role}${name}`)
      if (sealed.stamp.kind === 'unstamped')
        return fail('causal_boundary_uncontrolled', `arm_unstamped:${role}${name}`)
      arms.set(name, {
        exchangeId: sealed.exchangeId,
        span: sealed.stamp.span,
        request: sealed.request,
        response: sealed.response,
      })
    }
    return Object.fromEntries(arms) as Record<QuotientArmName, QuotientArm>
  }
  const arms = resolve(round.arms, '')
  if ('ok' in arms) return arms
  const rp = round.plane
  let plane: ObservationPlane
  if (rp.kind === 'stored_trigger_abba') {
    const triggers = resolve(rp.triggers, 'trigger:')
    if ('ok' in triggers) return triggers
    plane = { kind: 'stored_trigger_abba', triggers, operandCanaries: rp.operandCanaries }
  } else plane = rp
  if (planeCanaries(rp).some(c => c.kind !== 'host_minted'))
    return fail('causal_boundary_uncontrolled', 'operand_not_host_fresh')
  const input: ObservationalQuotientInput = { slot: round.slot, arms, plane }
  return evaluateObservationalQuotientEffect(round.probe, input)
}

export type QueryDiffVulnClass = 'sqli_boolean' | 'sqli_error' | 'nosqli'
/** One recorded arm: its raw wire planes plus its host order stamp. */
export interface QueryDiffExchange extends OutcomeExchange {
  readonly exchangeId: string
  readonly method: string
  readonly pathAndQuery: string
  readonly stamp: QuotientArmStamp
}
/** One host-recorded six-arm first-order `query_differential` round (`false_2` is the claim's probe). */
export interface FirstOrderQueryDiffRound {
  readonly vulnClass: QueryDiffVulnClass
  readonly arms: Readonly<Record<QuotientArmName, QueryDiffExchange>>
  /** QA-C60-D6BF58B14D: the host-minted operand words of each ABBA round (`round_1` = `true_1 / false_1`). */
  readonly roundCanaries: RoundCanaries
}
/**
 * A two-step stored round: `arms` are the six STORE requests (the slot rides them, `false_2`'s store is the probe),
 * `triggers` the one identical read the host sent right after each store (`stored_trigger_abba`).
 */
export interface StoredQueryDiffRound extends FirstOrderQueryDiffRound {
  readonly order: 'store_then_trigger'
  readonly triggers: Readonly<Record<QuotientArmName, QueryDiffExchange>>
}
export type QueryDiffRound = FirstOrderQueryDiffRound | StoredQueryDiffRound
const isStored = (r: QueryDiffRound): r is StoredQueryDiffRound =>
  'order' in r && r.order === 'store_then_trigger'
export interface QueryDiffVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'query_differential'
  readonly vulnClass: QueryDiffVulnClass
  /** `confirmed`, or the reject reason's code (`slot_unresolved`, `operand_not_host_fresh`, ...). */
  readonly reasonCode: string
  readonly reason: string
  /** The offending arm of an arm-level reject (repeated response key, envelope error), else the probe (`false_2`). */
  readonly witnessExchangeId: string
}

const headerName = (k: string): string => k.trim().toLowerCase()
const headerValues = (e: QueryDiffExchange): Map<string, string> =>
  new Map(Object.entries(e.requestHeaders ?? {}).map(([k, v]) => [headerName(k), String(v).trim()]))

/**
 * Request headers that never ride the slot plane: `content-length` (the body's framing, whose bytes are already leaves)
 * and per-request nonces. A nonce is credited only when its value is witnessed uncorrelated with polarity
 * (c60-a69af2433d), all three of:
 *  - sent on every arm, both baselines included: a header the baselines never carry rides only the injected arms, so
 *    its very presence tracks the injection;
 *  - fresh on each injected arm: four pairwise distinct values, none a baseline's, so no value repeats within or
 *    across polarities;
 *  - no word-token splits the true arms from the false arms (none rides both arms of one polarity and neither of the
 *    other): a value carrying a fresh host handle beside constant polarity-bearing text stays a leaf.
 * Every other header is a `header:` leaf, so a header that varies with polarity fails `slot_unresolved` /
 * `slot_variance`.
 */
function unslottedHeaders(arms: Readonly<Record<QuotientArmName, QueryDiffExchange>>): Set<string> {
  const maps = new Map(ARM_NAMES.map(n => [n, headerValues(arms[n])] as const))
  const names = new Set([...maps.values()].flatMap(m => [...m.keys()]))
  const out = new Set(['content-length'])
  for (const h of names) {
    const at = (n: QuotientArmName): string | undefined => maps.get(n)!.get(h)
    const base = [at('base_1'), at('base_2')]
    const injected = ARM_NAMES.slice(2).map(at)
    const fresh = injected.every(v => v !== undefined && !base.includes(v))
    if (base.includes(undefined) || !fresh || new Set(injected).size !== injected.length) continue
    const tokens = (n: QuotientArmName): ReadonlySet<string> => new Set(unicodeTokens(at(n)!))
    const [t1, t2, f1, f2] = (['true_1', 'true_2', 'false_1', 'false_2'] as const).map(tokens)
    const splits = (
      a: ReadonlySet<string>,
      b: ReadonlySet<string>,
      c: ReadonlySet<string>,
      d: ReadonlySet<string>,
    ) => [...a].some(x => b.has(x) && !c.has(x) && !d.has(x))
    if (!splits(t1!, t2!, f1!, f2!) && !splits(f1!, f2!, t1!, t2!)) out.add(h)
  }
  return out
}

/** A parsed JSON body with every scalar folded to its type: keys, nesting, array arity, `null` slots and scalar types. */
const jsonShape = (node: unknown): unknown =>
  Array.isArray(node)
    ? node.map(jsonShape)
    : node !== null && typeof node === 'object'
      ? Object.fromEntries(Object.entries(node).map(([k, v]) => [k, jsonShape(v)]))
      : node === null
        ? null
        : typeof node

/**
 * The body plane as leaves: a JSON body (any transport: a GraphQL document and its variables, a JSON-RPC method and
 * params) is every scalar leaf plus its `body#shape` (the null / empty-container structure and scalar types no
 * `String(value)` leaf carries), bound to its wire text (`wireTextIdentity`: a repeated key is `contradicted`, a number
 * lexeme the decode folds — `1.0`, an integer past 2^53 — is `truncated`); an `application/x-www-form-urlencoded` body
 * is its own lossless pairs (`form:` leaves; a repeated key or malformed escape is `contradicted`, as the query's); a
 * `multipart/*` body is `multipartLeaves`; any other body (opaque text / XML) is one whole-text `body:` leaf. `truncated`
 * past the walk bound.
 */
function bodyLeaves(
  e: QueryDiffExchange,
  body: string | undefined,
): readonly QuotientLeaf[] | 'contradicted' | 'truncated' {
  if (body === undefined || body === '') return []
  const json = asJson(body)
  if (json !== undefined) {
    const id = wireTextIdentity(body, json)
    if (id.kind === 'unbound')
      return id.reason === 'duplicate_json_key' ? 'contradicted' : 'truncated'
    const w = walkJsonLeaves(json, { onOverflow: 'fail', prefix: 'body:' })
    if (!w.ok) return 'truncated'
    return [
      ...w.leaves.map(l => ({ path: l.path, value: l.value })),
      { path: 'body#shape', value: JSON.stringify(jsonShape(json)) },
    ]
  }
  const mediaType = (headerValues(e).get('content-type') ?? '')
    .split(';', 1)[0]!
    .trim()
    .toLowerCase()
  if (mediaType === 'application/x-www-form-urlencoded') {
    // As the query string's: a repeated key has two readings, a malformed escape none.
    const form = parseDecodedFormUrlEncodedPlane(body)
    if (form.kind !== 'unique') return 'contradicted'
    return form.entries.map(([k, value]) => ({ path: `form:${k}`, value }))
  }
  if (mediaType.startsWith('multipart/')) return multipartLeaves(e, body)
  return [{ path: 'body:', value: body }]
}

/**
 * A `multipart/*` body as one leaf per part content (`multipart:<i>`, the slot a part value carries), one per raw part
 * header block (`multipart:<i>#head`: name, filename, part content-type and separator bytes) and one `multipart#frame`
 * (boundary, EOL, preamble, epilogue). The leaves bind only when they re-encode the wire text byte for byte: an
 * envelope the shared RFC 2046 decoder rejects (ambiguous boundary, disposition or delimiter) is `contradicted`, and
 * one it decodes but cannot re-encode exactly (transport padding, mixed EOLs) is `truncated` — never a byte unbound.
 */
function multipartLeaves(
  e: QueryDiffExchange,
  body: string,
): readonly QuotientLeaf[] | 'contradicted' | 'truncated' {
  const env = decodeMultipartEnvelope(headerValues(e).get('content-type'), body)
  if (env === null) return 'contradicted'
  const marker = `--${env.boundary}`
  const encoded =
    env.preamble +
    marker +
    env.parts
      .map(p => `${env.eol}${p.rawHeaders}${p.headerSeparator}${p.rawBody}${env.eol}${marker}`)
      .join('') +
    `--${env.epilogue}`
  if (encoded !== body) return 'truncated'
  return [
    {
      path: 'multipart#frame',
      value: JSON.stringify([env.boundary, env.eol, env.preamble, env.epilogue]),
    },
    ...env.parts.flatMap((p, k) => [
      { path: `multipart:${k}#head`, value: `${p.rawHeaders}${p.headerSeparator}` },
      { path: `multipart:${k}`, value: p.rawBody },
    ]),
  ]
}

/**
 * The request plane as the sealed view reads it (raw wire text; a contradiction — bad escape, second `?`, repeated
 * query or JSON key — or a lossy body never decodes). Every request byte outside the slot binds (C-BIND-2): the route
 * carries the recorded origin and the URL's own origin (an arm sent elsewhere on one path never matches), `query:`
 * leaves are the sealed query pairs themselves (never a merged decode a body key could shadow, nor a non-REST decode
 * that drops a GraphQL document), then `bodyLeaves` and every slotted `header:` leaf.
 */
function sealedQuotientRequest(
  view: EvidenceView,
  e: QueryDiffExchange,
  unslotted: ReadonlySet<string>,
): QuotientRequest {
  const ref = view.ref(e.exchangeId)
  if ('kind' in ref) return { kind: 'truncated' }
  // A repeated query key has two readings (a decoder keeps one value, the server may read another): never decoded.
  const pairs = view.queryPairs(ref)
  if (!pairs.ok || new Set(pairs.value.map(([k]) => k)).size !== pairs.value.length)
    return { kind: 'contradicted' }
  const walk = view.walkPayload(ref, 'request', null)
  if (walk.kind === 'unwalked' && walk.fact.kind === 'contradicted') return { kind: 'contradicted' }
  const raw = view.rawBodyText(ref, 'request')
  if ('kind' in raw && raw.suffix !== 'envelope_absent') return { kind: 'truncated' }
  const headers = e.requestHeaders ?? {}
  const body = 'kind' in raw ? undefined : view.read(raw)
  const url = new URL(e.pathAndQuery, 'http://round.invalid')
  const bodyPlane = bodyLeaves(e, body)
  if (typeof bodyPlane === 'string') return { kind: bodyPlane }
  const d = decodeProtocolRequest({ method: e.method, path: e.pathAndQuery, headers, body })
  return {
    kind: 'decoded',
    method: e.method.trim().toUpperCase(),
    route: JSON.stringify([e.origin ?? '', `${url.origin}${url.pathname}`]),
    operation: d.transport === 'rest' ? '' : d.opId,
    leaves: [
      ...pairs.value.map(([k, value]) => ({ path: `query:${k}`, value })),
      ...bodyPlane,
      ...[...headerValues(e)]
        .filter(([k]) => !unslotted.has(k))
        .map(([k, value]) => ({ path: `header:${k}`, value })),
    ],
  }
}

/** The sealed response plane: `whole` raw text, `truncated` when lossy / cut, `contradicted` on a repeated JSON key. */
function sealedQuotientResponse(
  view: EvidenceView,
  e: QueryDiffExchange,
): QuotientResponse | 'contradicted' {
  const ref = view.ref(e.exchangeId)
  if ('kind' in ref) return { kind: 'truncated' }
  const raw = view.rawBodyText(ref, 'response')
  if ('kind' in raw || typeof e.status !== 'number') return { kind: 'truncated' }
  const walk = view.walkPayload(ref, 'response', null)
  if (walk.kind === 'unwalked' && walk.fact.kind === 'contradicted') return 'contradicted'
  return { kind: 'whole', status: e.status, text: view.read(raw) }
}

const QD_EPOCH = Object.freeze({ id: 'query-differential-round' })
const UNREAD_RESPONSE: QuotientResponse = Object.freeze({ kind: 'truncated' })
/** The effect's response-plane groups, judged in this order (`true_arm_error` before `false_arm_error`). */
const OUTCOME_GROUPS: readonly (readonly [string, readonly QuotientArmName[]])[] = [
  ['baseline_error', ['base_1', 'base_2']],
  ['true_arm_error', ['true_1', 'true_2']],
  ['false_arm_error', ['false_1', 'false_2']],
]

/** Seals, decodes and settles one host-recorded six-arm `query_differential` round (module doc); pure. */
export function settleQueryDifferentialRound(input: QueryDiffRound): QueryDiffVerdict {
  const { vulnClass, arms } = input
  const probe = arms.false_2.exchangeId
  const verdict = (reasonCode: string, reason: string, witness = probe): QueryDiffVerdict =>
    Object.freeze({
      confirmed: reasonCode === 'confirmed',
      oracleId: 'query_differential',
      vulnClass,
      reasonCode,
      reason,
      witnessExchangeId: witness,
    })
  const reject = (r: Fail, witness = probe): QueryDiffVerdict =>
    verdict(r.unsat.reason.split(':', 1)[0]!, `${r.rejectCode}: ${r.unsat.reason}`, witness)
  const stored = isStored(input) ? input : null
  const triggerExchanges = stored === null ? [] : ARM_NAMES.map(n => stored.triggers[n])
  const exchanges = [...ARM_NAMES.map(n => arms[n]), ...triggerExchanges]
  if (new Set(exchanges.map(e => e.exchangeId)).size !== exchanges.length)
    return reject(fail('causal_spec_malformed', 'duplicate_exchange'))
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'outcome_oracle_exchanges',
      epoch: QD_EPOCH,
      custody: 'legacy_host_window',
      // `seq` is only the seal's slot: every order question reads the arms' host stamps.
      exchanges: exchanges.map((e, seq) => ({ ...e, seq })),
    })
  } catch (err) {
    if (err instanceof TypeError) return reject(fail('causal_spec_malformed', 'arm_unsealable'))
    throw err
  }
  const unslotted = unslottedHeaders(arms)
  // A trigger's per-request nonces are judged over the six triggers themselves (the same polarity-blind rule).
  const triggerUnslotted = stored === null ? unslotted : unslottedHeaders(stored.triggers)
  const ledger: SealedQuotientArm[] = []
  for (const [k, e] of exchanges.entries()) {
    const name =
      k < ARM_NAMES.length ? ARM_NAMES[k]! : `trigger:${ARM_NAMES[k - ARM_NAMES.length]!}`
    const response = sealedQuotientResponse(view, e)
    if (response === 'contradicted')
      return reject(
        fail('causal_effect_unwitnessed', `response_duplicate_key:${name}`),
        e.exchangeId,
      )
    ledger.push({
      exchangeId: e.exchangeId,
      stamp: e.stamp,
      request: sealedQuotientRequest(view, e, k < ARM_NAMES.length ? unslotted : triggerUnslotted),
      response,
    })
  }
  const [rt, rf] = [ledger[2]!.request, ledger[3]!.request]
  const valueAt = (r: Extract<QuotientRequest, { kind: 'decoded' }>, path: string) =>
    r.leaves.find(l => l.path === path)?.value
  const split =
    rt.kind === 'decoded' && rf.kind === 'decoded'
      ? [...new Set([...rt.leaves, ...rf.leaves].map(l => l.path))].filter(
          p => valueAt(rt, p) !== valueAt(rf, p),
        )
      : []
  if (rt.kind === 'decoded' && rf.kind === 'decoded' && split.length !== 1)
    return reject(fail('causal_spec_malformed', `slot_unresolved:${split.length}`))
  const cite = Object.fromEntries(
    ARM_NAMES.map(n => [n, { kind: 'observed', arm: arms[n].exchangeId }] as const),
  ) as Record<QuotientArmName, CitedQuotientArm>
  const plane: QuotientRoundPlane =
    stored === null
      ? { kind: 'http_abba', operandCanaries: input.roundCanaries }
      : {
          kind: 'stored_trigger_abba',
          operandCanaries: input.roundCanaries,
          triggers: Object.fromEntries(
            ARM_NAMES.map(
              n => [n, { kind: 'observed', arm: stored.triggers[n].exchangeId }] as const,
            ),
          ) as Record<QuotientArmName, CitedQuotientArm>,
        }
  const settle = (sealed: readonly SealedQuotientArm[]) =>
    settleObservationalQuotientRound({
      ledger: sealed,
      probe,
      slot: split[0] ?? '',
      arms: cite,
      plane,
    })
  // Custody, order and the request plane judge before any response (the effect's own precedence): the round settled
  // with every response unread stops at its first earlier miss, else at `response_truncated`. A response-plane error
  // read first would refute a round whose arms the host never stamped or whose request is lossy / contradicted.
  const unread = settle(ledger.map(arm => ({ ...arm, response: UNREAD_RESPONSE })))
  if (!unread.ok && unread.unsat.reason !== 'response_truncated') return reject(unread)
  // Then the folded outcome, in the effect's group order (baseline, true, false): an envelope-level error (`200`
  // carrying a GraphQL / JSON-RPC error) is no observable predicate result. A cut response is the effect's to judge.
  // A stored round folds its stores' outcomes, then its triggers' (the trigger read is the observation).
  if (ledger.every(arm => arm.response.kind === 'whole')) {
    const planes =
      stored === null
        ? [['', arms] as const]
        : [['', arms] as const, ['trigger:', stored.triggers] as const]
    for (const [role, read] of planes)
      for (const [code, names] of OUTCOME_GROUPS) {
        const errored = names.find(n => !outcomeIsOk(foldOutcome(read[n])))
        if (errored !== undefined)
          return reject(
            fail('causal_effect_unwitnessed', `${code}:${role}${errored}`),
            read[errored].exchangeId,
          )
      }
  }
  const result = settle(ledger)
  if (!result.ok) return reject(result)
  if (vulnClass === 'sqli_error')
    return verdict('error_only_evidence', 'sqli_error is never confirmed by a boolean quotient')
  return verdict(
    'confirmed',
    stored === null
      ? 'base ≈ true ≠ false outside repeat-drift noise across two host-fresh ABBA pairs'
      : 'stored base ≈ true ≠ false on the trigger reads outside repeat-drift noise across two host-fresh ABBA pairs',
  )
}

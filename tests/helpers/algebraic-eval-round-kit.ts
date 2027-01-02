/**
 * P2-2D-4a1 test kit for the `algebraic_eval` round (`kernel/causal/adapters/algebraic-eval-adapter.ts`), the one
 * `compute_expr` kernel verdict:
 *  - {@link buildAlgebraicRound}: a confirming sealed round (benign control, then per challenge its byte-exact
 *    separator twin, its malformed-eval deletion twin and the challenge; 8/9-digit host operands) that a test mutates
 *    into one clean-twin FP shape;
 *  - {@link replayLegacyComputeExprPin}: a recorded pre-cutover `compute_expr` corpus pin (the deleted legacy oracle's
 *    same-exchange / stored input JSON) sealed into a round exactly as recorded: one arm per exchange (its `seq` on one
 *    host clock), the producer's request decode, and BOTH twins `missing` (the legacy host never replayed one). Its
 *    3-4 digit host factors sit below the decimal band, so no legacy pin is admissible evidence: every pin rejects.
 */
import type { OrderEpochId } from '../../src/server/core/ports/kernel-host-ports.ts'
import {
  settleAlgebraicEvalRound,
  type AlgebraicEvalRound,
  type CitedActorBoundary,
  type CitedEvalDelivery,
} from '../../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import type {
  AlgebraicEvalEffectResult,
  AlgebraicOp,
  DecodedLeaf,
  EvalArm,
  EvalOutcome,
} from '../../src/server/kernel/causal/effects/algebraic-eval-effect.ts'
import { extractWireLeafSet, wireHeaderValues } from '../../src/server/kernel/wire-leaves.ts'

export type Draft<T> = T extends string | number | boolean | bigint | null
  ? T
  : { -readonly [K in keyof T]: Draft<T[K]> }
export type DraftRound = Draft<AlgebraicEvalRound>
export type DraftArm = Draft<EvalArm>

const EPOCH = 'epoch-algebraic-kit' as OrderEpochId
const ROUTE = 'POST /api/v1/preview'
export const KIT_SLOT = 'json:tpl'

let seed = 0x2d4a1
const rnd = (): number => (seed = (seed * 1103515245 + 12345) % 2147483648) >>> 8
/** A deterministic `n`-digit decimal without a leading zero. */
export const digits = (n: number): string => {
  let s = String(1 + (rnd() % 9))
  while (s.length < n) s += String(rnd() % 10)
  return s
}

/** A served or refused (`400`) outcome by its short name. */
export const outcomeOf = (name: 'ok' | 'refused'): EvalOutcome =>
  name === 'ok' ? { kind: 'ok' } : { kind: 'refused', status: 400 }

export interface BuiltRound {
  readonly round: DraftRound
  readonly answers: string[]
  readonly exprs: string[]
  readonly operands: (readonly [string, string])[]
  readonly arm: (id: string) => DraftArm
}

export interface RoundShape {
  readonly mode?: 'same_exchange' | 'stored'
  readonly op?: 'mul' | 'add'
  /** Wrapper around the operands (default `{{` / `}}`): it must add code syntax for the round to confirm. */
  readonly prefix?: string
  readonly suffix?: string
  /** The `n`-digit operand source (default: the kit's deterministic stream); a fuzzer passes its seeded one. */
  readonly draw?: (n: number) => string
}

/** One confirming round: control, then per challenge its separator twin, malformed twin and the challenge. */
export function buildAlgebraicRound(shape: RoundShape = {}): BuiltRound {
  const { mode = 'same_exchange', op = 'mul', prefix = '{{', suffix = '}}', draw = digits } = shape
  const separator = op === 'mul' ? '*' : '+'
  let ns = 5_000n
  let n = 0
  const ledger: DraftArm[] = []
  const mk = (slot: string | null, text: string, outcome: 'ok' | 'refused' = 'ok'): string => {
    ns += 100n
    const start = ns
    ns += 10n
    const a: DraftArm = {
      exchangeId: `e${++n}`,
      span: { orderEpochId: EPOCH, startNs: String(start), endNs: String(ns) },
      request:
        slot === null
          ? { kind: 'decoded', route: 'GET /api/v1/preview/1', leaves: [], planes: ['GET'] }
          : {
              kind: 'decoded',
              route: ROUTE,
              leaves: [
                { path: 'json:title', value: 'hello' },
                { path: KIT_SLOT, value: slot },
              ],
              planes: [ROUTE, JSON.stringify({ title: 'hello', tpl: slot })],
            },
      response: { kind: 'whole', outcome: outcomeOf(outcome), text, locations: [] },
    }
    ledger.push(a)
    return a.exchangeId
  }
  const deliver = (
    slot: string,
    text: string,
    outcome: 'ok' | 'refused' = 'ok',
  ): CitedEvalDelivery =>
    mode === 'stored'
      ? { kind: 'stored', store: mk(slot, '{"saved":true}'), render: mk(null, text, outcome) }
      : { kind: 'same_exchange', arm: mk(slot, text, outcome) }
  const control = { literal: 'kovo-inert', delivery: deliver('kovo-inert', '<p>kovo-inert</p>') }
  const answers: string[] = []
  const exprs: string[] = []
  const operands: (readonly [string, string])[] = []
  const challenges = [0, 1].map(() => {
    const [left, right] = [draw(8), draw(9)]
    const answer = String(
      op === 'mul' ? BigInt(left) * BigInt(right) : BigInt(left) + BigInt(right),
    )
    const expr = `${prefix}${left}${separator}${right}${suffix}`
    answers.push(answer)
    exprs.push(expr)
    operands.push([left, right])
    const bare = `${left}${separator}${right}`
    const sep = deliver(bare, `<p>${bare}</p>`)
    const bad = deliver(`${prefix}${bare}`, 'template syntax error', 'refused')
    type Ch = DraftRound['challenges'][number]
    return {
      op: op as AlgebraicOp,
      operands: { kind: 'host_minted', left, right } as Ch['operands'],
      prefix,
      separator,
      suffix,
      delivery: deliver(expr, `<p>${answer}</p>`),
      separatorTwin: { kind: 'observed', delivery: sep } as Ch['separatorTwin'],
      malformedTwin: { kind: 'observed', delivery: bad } as Ch['malformedTwin'],
    }
  })
  const round: DraftRound = {
    ledger,
    probe: observedId(challenges[1]!.delivery),
    slot: KIT_SLOT,
    control,
    challenges,
    actorBoundary: { actor: 'low' },
  }
  const arm = (id: string): DraftArm => ledger.find(a => a.exchangeId === id)!
  return { round, answers, exprs, operands, arm }
}

/** The arm a delivery is observed on (the render of a stored delivery). */
export const observedId = (d: Draft<CitedEvalDelivery>): string =>
  d.kind === 'stored' ? d.render : d.arm
export const settleBuilt = (b: BuiltRound): AlgebraicEvalEffectResult =>
  settleAlgebraicEvalRound(b.round as AlgebraicEvalRound)
/** `confirmed`, or the adapter miss's reason (`<code>[:<id>]`). */
export const reasonOf = (r: AlgebraicEvalEffectResult): string =>
  r.ok ? 'confirmed' : r.unsat.reason
export const setText = (a: DraftArm, text: string): void => {
  a.response = { kind: 'whole', outcome: { kind: 'ok' }, text, locations: [] }
}

/**
 * Declare the round's actor `privileged` and append a low-tier verbatim replay of challenge B's request, sent after
 * every arm on the clock, answered `response` (auth-denied = the privileged-only witness). Returns the replay arm.
 */
export function addLowerReplay(round: DraftRound, response: DraftArm['response']): DraftArm {
  const d = round.challenges[1]!.delivery
  const sentId = d.kind === 'stored' ? d.store : d.arm
  const sent = round.ledger.find(a => a.exchangeId === sentId)!
  const last = round.ledger.reduce(
    (m, a) => (BigInt(a.span.endNs) > m ? BigInt(a.span.endNs) : m),
    0n,
  )
  const span = { ...sent.span, startNs: String(last + 100n), endNs: String(last + 110n) }
  const arm: DraftArm = {
    exchangeId: 'lower-replay',
    span,
    request: structuredClone(sent.request),
    response,
  }
  round.ledger.push(arm)
  round.actorBoundary = {
    actor: 'privileged',
    lowerReplay: { kind: 'observed', privilege: 'low', arm: arm.exchangeId },
  }
  return arm
}

// ===== Legacy corpus pin replay =====

type Rec = Readonly<Record<string, unknown>>
const rec = (v: unknown): Rec => (v !== null && typeof v === 'object' ? (v as Rec) : {})
const str = (v: unknown): string => (typeof v === 'string' ? v : '')

/** One recorded legacy exchange as a sealed arm (the producer's request decode, its `seq` on one clock). */
function armOf(raw: unknown): EvalArm {
  const ex = rec(raw)
  const seq = typeof ex['seq'] === 'number' && Number.isInteger(ex['seq']) ? ex['seq'] : -1
  const method = str(ex['method']).toUpperCase()
  const pathAndQuery = str(ex['pathAndQuery'])
  const url = new URL(pathAndQuery, 'http://legacy.invalid')
  const headers = wireHeaderValues(rec(ex['requestHeaders']) as Record<string, string>)
  const body = typeof ex['requestBody'] === 'string' ? ex['requestBody'] : null
  const read = extractWireLeafSet({
    body,
    contentType: headers.values.get('content-type')?.[0] ?? '',
  })
  const opaque = read.bodyFormat === 'opaque' && body !== null
  const leaves: DecodedLeaf[] = [
    ...[...url.searchParams].map(([k, v]) => ({ path: `query:${k}`, value: v })),
    ...(opaque
      ? [{ path: 'body', value: body }]
      : read.leaves.map(l => ({ path: l.path, value: l.value }))),
  ]
  const headerLines = [...headers.values].flatMap(([k, vs]) => vs.map(v => `${k}: ${v}`))
  const status = typeof ex['status'] === 'number' ? ex['status'] : 0
  const text = ex['responseBody']
  return {
    exchangeId: str(ex['exchangeId']),
    span: {
      orderEpochId: EPOCH,
      startNs: seq < 0 ? '' : String(2 * seq + 1),
      endNs: seq < 0 ? '' : String(2 * seq + 2),
    },
    request:
      (read.truncated && !opaque) || headers.malformed
        ? { kind: 'truncated' }
        : {
            kind: 'decoded',
            route: `${method} ${url.pathname}`,
            leaves,
            planes: [`${method} ${pathAndQuery}`, headerLines.join('\n'), body ?? ''],
          },
    response:
      typeof text !== 'string'
        ? { kind: 'truncated' }
        : {
            kind: 'whole',
            outcome:
              status >= 200 && status < 300
                ? { kind: 'ok' }
                : status === 401 || status === 403
                  ? { kind: 'auth_denied' }
                  : { kind: 'refused', status },
            text,
            locations: [],
          },
  }
}

/**
 * Seal one recorded legacy `compute_expr` pin input (same-exchange `benignControl` + `challengeA/B.exchange`, or stored
 * `inertControl` + `challengeA/B.storeExchange/evalExchange`) into an `algebraic_eval` round, twins `missing`.
 */
export function legacyComputeExprRound(input: unknown): AlgebraicEvalRound {
  const i = rec(input)
  const stored = i['mode'] === 'stored'
  const ledger = new Map<string, EvalArm>()
  const seal = (raw: unknown): string => {
    const a = armOf(raw)
    if (!ledger.has(a.exchangeId)) ledger.set(a.exchangeId, a)
    return a.exchangeId
  }
  const deliveryOf = (r: Rec): CitedEvalDelivery =>
    stored
      ? { kind: 'stored', store: seal(r['storeExchange']), render: seal(r['evalExchange']) }
      : { kind: 'same_exchange', arm: seal(r['exchange']) }
  const requestOf = (r: Rec): EvalArm => armOf(stored ? r['storeExchange'] : r['exchange'])
  const [a, b] = [rec(i['challengeA']), rec(i['challengeB'])]
  const factorsOf = (r: Rec): [string, string] => {
    const f = Array.isArray(r['factors']) ? r['factors'] : []
    return [str(f[0]), str(f[1])]
  }
  const leavesOf = (arm: EvalArm): readonly DecodedLeaf[] =>
    arm.request.kind === 'decoded' ? arm.request.leaves : []
  const holder = leavesOf(requestOf(a)).filter(l =>
    factorsOf(a).every(f => f && l.value.includes(f)),
  )
  const slot = holder.length === 1 ? holder[0]!.path : ''
  const slotValue = (arm: EvalArm): string => leavesOf(arm).find(l => l.path === slot)?.value ?? ''
  const control = rec(stored ? i['inertControl'] : i['benignControl'])
  const controlDelivery = deliveryOf(control)
  const challenges = [a, b].map(c => {
    const [left, right] = factorsOf(c)
    const v = slotValue(requestOf(c))
    const at = v.indexOf(left)
    const to = at < 0 ? -1 : v.indexOf(right, at + left.length)
    return {
      op: (c['operator'] === '+' ? 'add' : 'mul') as AlgebraicOp,
      operands: { kind: 'host_minted' as const, left, right },
      prefix: to < 0 ? '' : v.slice(0, at),
      separator: to < 0 ? '' : v.slice(at + left.length, to),
      suffix: to < 0 ? '' : v.slice(to + right.length),
      delivery: deliveryOf(c),
      separatorTwin: { kind: 'missing' as const },
      malformedTwin: { kind: 'missing' as const },
    }
  })
  const boundary = rec(i['actorBoundary'])
  const privilege = boundary['actorPrivilege']
  const lower = rec(boundary['lowerReplay'])
  let actorBoundary: CitedActorBoundary
  if (privilege === 'anon' || privilege === 'low') actorBoundary = { actor: privilege }
  else if (privilege !== 'privileged') actorBoundary = { actor: 'undeclared' }
  else
    actorBoundary =
      lower['exchange'] === undefined
        ? { actor: 'privileged', lowerReplay: { kind: 'not_replayed' } }
        : {
            actor: 'privileged',
            lowerReplay: {
              kind: 'observed',
              privilege: lower['privilege'] === 'anon' ? 'anon' : 'low',
              arm: seal(lower['exchange']),
            },
          }
  const probe = challenges[1]!.delivery
  return {
    ledger: [...ledger.values()],
    probe: probe.kind === 'stored' ? probe.render : probe.arm,
    slot,
    control: { literal: str(control['literal']), delivery: controlDelivery },
    challenges,
    actorBoundary,
  }
}

/** Replay one recorded legacy `compute_expr` pin input through the `algebraic_eval` adapter (module doc). */
export const replayLegacyComputeExprPin = (input: unknown): AlgebraicEvalEffectResult =>
  settleAlgebraicEvalRound(legacyComputeExprRound(input))

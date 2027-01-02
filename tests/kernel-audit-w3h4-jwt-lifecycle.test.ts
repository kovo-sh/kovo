/**
 * @kernel One Tier 1 recall unlock and one refused one, each beside its twins.
 *   - U-20a: an app that answers a garbage token in a query or body slot with a redirect to its login page denied it.
 *   - U-20b: a conserved-quantity race whose runs each send their own fresh ids stays refused: a fresh id may name a
 *     locked price or expire before the later sequential request, and no wire fact tells that safe app from a race.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createKernel, type MixedOpRaceCausalRequest } from '../src/server/kernel/index.ts'
import { jwtForgeryGate } from '../src/server/kernel/causal/adapters/jwt-forgery-gate.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  foldSealedOutcome,
  projectFactEvidence,
} from '../src/server/kernel/support/typed-outcome.ts'
import { GARBAGE_TOKEN, jwtCausalVerdict } from './helpers/jwt-causal-pin.ts'
import { JSON_BODY, QUERY, slotRequestOf, type Slot } from './helpers/jwt-slot-round.ts'

const ORIGIN = 'https://app.example.test'
const JSON_TYPE = { 'content-type': 'application/json' }

// --- U-20a: jwt_oauth_bypass request-slot invalid control --------------------------------------------------------

type Exchange = Record<string, unknown> & { exchangeId: string }
type SlotRequest = { ledger: Exchange[] }

/** The slot round whose arm `id` is overwritten with `over`. */
function slotRound(s: Slot, over: Readonly<Record<string, Record<string, unknown>>>): unknown {
  const request = structuredClone(slotRequestOf(s)) as SlotRequest
  const ledger = request.ledger.map(x => ({ ...x, ...over[x.exchangeId] }))
  return { ...request, ledger }
}
const redirect = (location: string, more: Record<string, string> = {}) => ({
  status: 302,
  responseHeaders: { 'content-type': 'text/html', location, ...more },
  responseBody: '<p>Redirecting to the login page</p>',
})
const bytes = (text: unknown) => String(Buffer.byteLength(String(text ?? '')))

for (const [name, s] of [
  ['query', QUERY],
  ['JSON body', JSON_BODY],
] as const)
  describe(`U-20a ${name} slot: the garbage token is redirected to login (@kernel)`, () => {
    const control = (over: Record<string, unknown>) =>
      jwtCausalVerdict(slotRound(s, { control: over }))
    const notDenied = (over: Record<string, unknown>) =>
      assert.equal(control(over).reason, 'invalid_control_not_auth_denied')

    it('TP: a leak-free redirect to login is a denial, also when it repeats the refused request', () => {
      const back = encodeURIComponent(s.at(GARBAGE_TOKEN).target)
      for (const to of ['/login', `${ORIGIN}/login`, `/login?next=${back}`])
        assert.equal(
          control(redirect(to)).confirmed,
          true,
          `${to}: ${control(redirect(to)).reason}`,
        )
    })
    it('TP: each request states its own body length; FP: a control whose length is wrong', () => {
      const request = slotRequestOf(s) as SlotRequest
      const length = (id: string, text?: string) => {
        const x = request.ledger.find(e => e.exchangeId === id)!
        const headers = x['requestHeaders'] as Record<string, string>
        const value = text ?? bytes(x['requestBody'])
        return { requestHeaders: { ...headers, 'content-length': value } }
      }
      const probe = length('probe')
      const sent = { ...redirect('/login'), ...length('control') }
      const v = jwtCausalVerdict(slotRound(s, { probe, control: sent }))
      assert.equal(v.confirmed, true, v.reason)
      const cut = { ...redirect('/login'), ...length('control', '3') }
      assert.equal(jwtCausalVerdict(slotRound(s, { probe, control: cut })).confirmed, false)
      // The probe's length on the garbage body is a framing fault too, though it matches the probe's own body.
      const probeLength = bytes(request.ledger.find(e => e.exchangeId === 'probe')!['requestBody'])
      const copied = { ...redirect('/login'), ...length('control', probeLength) }
      const isSameLength = probeLength === bytes(s.at(GARBAGE_TOKEN).body)
      assert.equal(
        jwtCausalVerdict(slotRound(s, { probe, control: copied })).confirmed,
        isSameLength,
      )
    })
    it('FP: a bare 400, a 404, a 500, or a redirect that is no login challenge', () => {
      for (const status of [400, 404, 422, 500]) notDenied({ status })
      for (const to of ['/welcome', '/me/done']) notDenied(redirect(to))
    })
    it('FP: a redirect that hands out the private answer or a session', () => {
      notDenied(redirect('/login?plan=team-private-plan'))
      notDenied(redirect('/login?plan=team%2Dprivate%2Dplan'))
      notDenied(redirect('/login', { 'set-cookie': 'sid=minted-by-the-control' }))
      notDenied({ ...redirect('/login'), responseBody: '<p>team-private-plan</p>' })
    })
    it('FP: the redirected control is another request outside the slot', () => {
      const { target } = s.at(GARBAGE_TOKEN)
      const pathAndQuery = `${target}${target.includes('?') ? '&' : '?'}lang=en`
      assert.equal(
        control({ ...redirect('/login'), pathAndQuery }).reason,
        'invalid_control_unbound',
      )
    })
  })

describe('U-20a: a served anonymous control without a registered canary (@kernel)', () => {
  it('FP: a write round has no canary, so an anonymous 200 never stands in for a denial', () => {
    const gate = (status: number, canary: string | null) => {
      const guest = { user: { id: 'guest', plan: 'free' } }
      const unauth = status === 200 ? { status, responseBody: JSON.stringify(guest) } : {}
      const request = slotRound(QUERY, { unauth }) as SlotRequest & {
        forgery: Parameters<typeof jwtForgeryGate>[1]['forgery']
      }
      const { p, arm } = project(request.ledger)
      return jwtForgeryGate(p, {
        probe: arm('probe'),
        carrier: QUERY.carrier,
        forgery: request.forgery,
        anon: arm('unauth'),
        baseline: arm('baseline'),
        withheld: [arm('unauth'), arm('control')],
        canary,
      })
    }
    const refused = gate(200, null)
    assert.ok(refused !== null && 'reason' in refused.unsat)
    assert.equal(refused.unsat.reason, 'anon_control_not_auth_denied')
    assert.equal(gate(401, null), null)
    assert.equal(gate(200, 'kovo_canary_8f3c1d9e7b2a4650c1d2e3f4a5b6c7d8'), null)
  })
})

// --- U-20b: conserved_quantity runs with their own request ids ----------------------------------------------------

const kernel = createKernel()

function project(exchanges: readonly Exchange[]) {
  const graph = buildEvidenceFactGraph({ exchanges } as unknown as Parameters<
    typeof buildEvidenceFactGraph
  >[0])
  const p = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
  assert.ok(p)
  const arm = (id: string) => {
    const fact = graph.exchangesById.get(id)
    const found = fact === undefined ? null : p.arm(fact)
    assert.ok(found, id)
    return found
  }
  return { p, arm }
}

type Op = 'withdraw' | 'transfer'
/** One run: the ids its setup minted, what each operation sends, and the operation sent first. */
interface Run {
  readonly ids: Readonly<Record<Op, string | number>>
  readonly first?: Op
  /** The run sends its ids without a setup that mints them, on state no fork reset. */
  readonly unminted?: true
  /** The raw body of one operation (default: its amount and its minted id). */
  readonly body?: (op: Op, id: string | number) => string
  /** What each operation's target ends in, by its place in send order (default: nothing). */
  readonly target?: (place: number) => string
}
const hex = (n: number) => `${'3f9a1c7e5b2d4860a1c3e5f708192a'}${n.toString(16).padStart(2, '0')}`
const ids = (n: number): Run['ids'] => ({ withdraw: hex(2 * n), transfer: hex(2 * n + 1) })
const send = (amount: string) => (_: Op, requestId: string | number) =>
  JSON.stringify({ amount, requestId })

/** Each run on its own equal fork: two ids minted, a balance of 100 read, two debits of 50, the balance read. */
function raceOf(...runs: readonly Run[]): MixedOpRaceCausalRequest {
  let tick = 0
  const ledger: Exchange[] = []
  const add = (
    exchangeId: string,
    request: readonly [method: string, path: string, body: string | null],
    answer: readonly [status: number, body: unknown, location?: string],
    [sentOrder, doneOrder]: readonly [number, number] = [++tick, ++tick],
  ) => {
    ledger.push({
      exchangeId,
      seq: ledger.length + 1,
      origin: ORIGIN,
      method: request[0],
      pathAndQuery: request[1],
      actorPersona: 'customer',
      status: answer[0],
      requestHeaders: { accept: 'application/json', ...(request[2] === null ? {} : JSON_TYPE) },
      requestBody: request[2],
      responseHeaders: {
        ...JSON_TYPE,
        ...(answer[2] === undefined ? {} : { location: answer[2] }),
      },
      responseBody: JSON.stringify(answer[1]),
      sentOrder,
      doneOrder,
    })
    return exchangeId
  }
  let releaseTick = 0
  const built = runs.map(
    ({ ids: minted, first = 'withdraw', body = send('50'), unminted, target }, r) => {
      const isBurst = r === 0
      const ops: readonly Op[] = first === 'withdraw' ? [first, 'transfer'] : [first, 'withdraw']
      for (const op of unminted ? [] : (['withdraw', 'transfer'] as const))
        add(
          `r${r}-id-${op}`,
          ['POST', '/requests', `{"for":"${op}"}`],
          [201, { id: minted[op] }, `/requests/${minted[op]}`],
        )
      const read = (edge: string, balance: number) =>
        add(`r${r}-${edge}`, ['GET', '/wallet', null], [200, { balance }])
      read('before', 100)
      if (isBurst) releaseTick = ++tick
      const t = tick
      const spans = isBurst ? [[t + 1, t + 3] as const, [t + 2, t + 4] as const] : []
      if (isBurst) tick += 4
      const slots = ops.map((op, i) => {
        const answer = isBurst || i === 0 ? ([200, { ok: true }] as const) : REFUSED
        const path = `/wallet/${op}${target?.(i) ?? ''}`
        return add(`r${r}-${op}`, ['POST', path, body(op, minted[op])], answer, spans[i])
      })
      read('after', isBurst ? 0 : 50)
      return { slots, ops }
    },
  )
  const { p, arm } = project(ledger)
  const readback = (id: string, edge: 'sent' | 'done') => ({
    kind: 'whole',
    id,
    tick: arm(id).fact.hostOrder![edge],
    requestText: 'GET /wallet',
    document: {
      kind: 'json',
      root: JSON.parse(String(ledger.find(x => x.exchangeId === id)!['responseBody'])),
    },
  })
  const leaf = built.map(({ slots, ops }, r) => ({
    runId: `run-${r}`,
    freshStateId: `${runs.some(x => x.unminted) ? 'served' : 'fork'}:${r}`,
    baseline: readback(`r${r}-before`, 'done'),
    settled: readback(`r${r}-after`, 'sent'),
    slots: slots.map((id, i) => {
      const sealed = foldSealedOutcome(p.view, arm(id).ref)
      assert.ok(sealed.kind !== 'unsealed')
      return {
        id,
        operationKey: ops[i]!,
        sentTick: arm(id).fact.hostOrder!.sent,
        doneTick: arm(id).fact.hostOrder!.done,
        outcome: sealed.outcome,
        requestText: ledger.find(x => x.exchangeId === id)!['requestBody'],
      }
    }),
  }))
  const [burst, ...sequential] = leaf
  return {
    family: 'mixed_op_race',
    ledger,
    racers: built[0]!.slots,
    twins: built.slice(1).map(x => x.slots),
    race: {
      stateCustody: { kind: 'forked_equal' },
      barrierOverlap: { kind: 'host_barrier', releaseTick },
      otherWrites: [],
      invariant: {
        kind: 'conserved_quantity',
        path: [{ kind: 'key', key: 'balance' }],
        burst,
        sequential,
      },
    },
    premises: [],
  } as unknown as MixedOpRaceCausalRequest
}
const REFUSED = [409, { error: 'insufficient_funds' }] as const

const confirmed = (...runs: readonly Run[]) => {
  const v = kernel.evaluateCausalProof(raceOf(...runs))
  assert.ok(v.ok, JSON.stringify(v))
}
const unbound = (...runs: readonly Run[]) => {
  const v = kernel.evaluateCausalProof(raceOf(...runs))
  assert.ok(!v.ok, 'confirmed')
  assert.equal('reason' in v.unsat ? v.unsat.reason : '', 'race_unbound', JSON.stringify(v))
}

describe('U-20b conserved quantity with fresh request ids (@kernel)', () => {
  const [A, B, C] = [ids(1), ids(2), ids(3)]
  const last = { first: 'transfer' } as const

  it('TP: every run sends the same bodies', () => {
    confirmed({ ids: A }, { ids: A }, { ids: A, ...last })
  })
  it('TP: a client that numbers its requests in send order sends the same two bodies in every run', () => {
    const numbered = (order: readonly Op[]) => (op: Op) =>
      JSON.stringify({ amount: '50', requestId: `order-${'ab'[order.indexOf(op)]}` })
    const body = numbered(['withdraw', 'transfer'])
    confirmed(
      { ids: A, body },
      { ids: A, body },
      { ids: A, body: numbered(['transfer', 'withdraw']), ...last },
    )
  })
  const targets = [
    (n: number) => `/a1b2c3d${n}`,
    (n: number) => `/730${n}`,
    (n: number) => `?target=t${n}`,
  ]
  const unminted = { ids: A, unminted: true } as const
  it('FP: a twin trades the targets of the two operations, so one of them never went first', () => {
    for (const target of targets) {
      const run = { ...unminted, target }
      const v = kernel.evaluateCausalProof(raceOf(run, run, { ...run, ...last }))
      assert.ok(!v.ok, `confirmed ${target(0)}`)
      assert.equal('reason' in v.unsat ? v.unsat.reason : '', 'sequential_order_uncovered')
    }
  })
  it('TP twin: each operation keeps its own target in every run', () => {
    for (const target of targets) {
      const run = { ...unminted, target }
      confirmed(run, run, { ...run, ...last, target: n => target(1 - n) })
    }
  })
  it('TP twin: each run on its own shift, its team taking the id of the shift in the run before', () => {
    const nested = (team: number) => ({
      ...unminted,
      target: () => `/teams/${team}/shifts/${team + 1}`,
    })
    confirmed(nested(1), nested(2), { ...nested(3), ...last })
  })
  it('FP: every run sends its own minted id, which may be a price quote or may have expired', () => {
    unbound({ ids: A }, { ids: B }, { ids: C, ...last })
    const quoted = (_: Op, quoteId: string | number) => JSON.stringify({ quoteId })
    unbound({ ids: A, body: quoted }, { ids: B, body: quoted }, { ids: C, body: quoted, ...last })
  })
  it('FP: a twin that sends another amount, with or without fresh ids', () => {
    const small = send('1')
    unbound({ ids: A }, { ids: A, body: small }, { ids: A, body: small, ...last })
    unbound({ ids: A }, { ids: B, body: small }, { ids: C, body: small, ...last })
  })
  it('FP: an amount that equals the fresh numeric id of its run is still another amount', () => {
    const own = (_: Op, id: string | number) => JSON.stringify({ amount: id })
    for (const wrap of [(n: number) => n, String]) {
      const of = (x: number, y: number) => ({
        ids: { withdraw: wrap(x), transfer: wrap(y) },
        body: own,
      })
      unbound(of(50, 49), of(1, 2), { ...of(3, 4), ...last })
    }
  })
  it('FP: an id the setup never minted', () => {
    const invented = (n: number) => (op: Op) =>
      JSON.stringify({ amount: '50', requestId: `${op}-${hex(n)}` })
    unbound(
      { ids: A, body: invented(7) },
      { ids: B, body: invented(8) },
      { ids: C, body: invented(9), ...last },
    )
  })
  it('FP: a twin that sends an id another run already used', () => {
    unbound({ ids: A }, { ids: B }, { ids: B, ...last })
    unbound({ ids: A }, { ids: B }, { ids: A, ...last })
    unbound({ ids: A }, { ids: B }, { ids: A, unminted: true, ...last })
  })
  it('FP: a body that differs in more than its id', () => {
    const spaced = (_: Op, id: string | number) => `{"amount": "50","requestId":"${id}"}`
    unbound({ ids: A }, { ids: B, body: spaced }, { ids: C, body: spaced, ...last })
  })
  it('FP: two operations that swap their ids between the runs', () => {
    const swapped = { withdraw: A.transfer, transfer: A.withdraw }
    const v = kernel.evaluateCausalProof(raceOf({ ids: A }, { ids: swapped }, { ids: A, ...last }))
    assert.equal(v.ok, false)
  })
})

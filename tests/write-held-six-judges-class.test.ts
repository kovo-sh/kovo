// @kernel
/**
 * R3-05 six-judge class: a judge that credits an effect from one readback must also ask whether a later answer to the
 * same read still shows it (`confirmReadbackEffect`, `src/server/kernel/support/write-held.ts`). A clean app may show a
 * pending change once and then drop it. The three judges with held proofs of their own (auth bypass, count dose, repeated
 * transition) are pinned in their files; this one pins the webhook (`c60-ab01e7c82d`), the anonymous persistence
 * (`c60-0a7e94ea7d`) and the mixed race (`c60-b6c7994e25`), the shared function, its type and its static guard.
 */
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { describe, test } from 'node:test'
import ts from 'typescript-v6'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/write-held-one-predicate.mts'
import {
  prgPersistenceWitness,
  type AnonReadbackEntry,
} from '../src/server/kernel/causal/anon-read-entitlement.ts'
import {
  evaluateMixedOpRace,
  type ProtocolExchange,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { webhookReadbackBound } from '../src/server/kernel/receipts/proof-receipt-2.ts'
import {
  confirmReadbackEffect,
  type ConfirmedReadbackEffect,
  recordedFact,
  statesMove,
  writesCreditedTarget,
} from '../src/server/kernel/support/write-held.ts'
import { assessBusinessLogicImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'
import { citedSteps } from './helpers/webhook-delivery-readback.ts'

const ORIGIN = 'https://app-a.example.test'
const JSON_TYPE = { 'content-type': 'application/json' }

/** One recorded step in the 10 ms host-clock slot `at`. */
function step(id: string, at: number, over: Partial<ImpactStep>): ImpactStep {
  const { json } = over
  return {
    ...{ id, arm: 'setup', method: 'GET', status: 200, origin: ORIGIN },
    actor: {
      handle: 'owner-a',
      role: 'member',
      tenant: 'tenant-a',
      auth: 'bearer',
      sameSite: null,
    },
    ...{ requestHeaders: {}, responseHeaders: JSON_TYPE },
    ...{ startedAt: 1000 + at * 100, endedAt: 1010 + at * 100 },
    ...(json === undefined ? {} : { body: JSON.stringify(json) }),
    route: over.pathAndQuery ?? '/',
    ...over,
  }
}

describe('webhook delivery readback (c60-ab01e7c82d)', () => {
  const LIST = '/api/deliveries'
  const HOOK = '/webhooks/settlement'
  const delivery = { event_id: 'evt_7Qm2xK9p', reference: 'invoice-77-settled' }
  const row = { id: delivery.event_id, reference: delivery.reference }
  const list = (id: string, at: number, data: readonly unknown[], over: Partial<ImpactStep> = {}) =>
    step(id, at, { pathAndQuery: LIST, json: { data }, ...over })
  const deliver = (id: string, at: number, arm: ImpactStep['arm'], status: number) =>
    step(id, at, {
      ...{ arm, status, method: 'POST', pathAndQuery: HOOK },
      ...{ requestJson: delivery, json: { received: status === 200 } },
    })
  const round = [
    deliver('ctl', 0, 'control', 401),
    list('base', 1, []),
    deliver('prb', 2, 'probe', 200),
    list('rb', 3, [row]),
  ]
  const binds = (later: readonly ImpactStep[]): boolean =>
    webhookReadbackBound(citedSteps([...round, ...later]), 0, 2, delivery)

  test('REJECT: the receiver listed the delivery once and then dropped it', () => {
    assert.equal(binds([list('later', 5, [])]), false)
  })
  test('REJECT: an uncited later read refutes it too', () => {
    const steps = citedSteps([...round, list('later', 5, [])])
    const uncited = steps.map((s, i) => (i === 4 ? { ...s, cited: false } : s))
    assert.equal(webhookReadbackBound(uncited, 0, 2, delivery), false)
  })
  test('TP: no later read, or one that still lists the delivery', () => {
    assert.equal(binds([]), true)
    assert.equal(binds([list('later', 5, [{ ...row, seen: true }])]), true)
  })
  test('TP: an accepted delete of that delivery explains its absence; a refused or unrelated one does not', () => {
    const remove = (path: string, status: number) =>
      step('rm', 4, { method: 'DELETE', pathAndQuery: path, status })
    const gone = list('later', 5, [])
    assert.equal(binds([remove(`${LIST}/${row.id}`, 204), gone]), true)
    assert.equal(binds([remove(`${LIST}/${row.id}`, 403), gone]), false)
    assert.equal(binds([remove(`${LIST}/evt_other001`, 204), gone]), false)
  })
  test('TP: a later refused, failed or unparsed answer says nothing (recall-c631b296e1)', () => {
    for (const status of [401, 404, 429, 503])
      assert.equal(binds([list('later', 5, [], { status, json: { error: 'no' } })]), true)
    const cut = { json: undefined, body: '{"data":[' }
    assert.equal(binds([list('later', 5, [], cut)]), true)
  })
  test('TP: another reader or another page says nothing', () => {
    const peer = {
      handle: 'peer-b',
      role: null,
      tenant: null,
      auth: 'bearer',
      sameSite: null,
    } as const
    assert.equal(binds([list('later', 5, [], { actor: peer })]), true)
    assert.equal(binds([list('later', 5, [], { pathAndQuery: `${LIST}?page=2` })]), true)
  })
})

describe('anonymous persistence (c60-0a7e94ea7d)', () => {
  const PAGE = '/app/contacts'
  const CANARY = 'kovo_tc_5b8e1d358474173qzk7wvx'
  const target = { origin: ORIGIN, pathname: PAGE, search: '' }
  const entry = (s: ImpactStep): AnonReadbackEntry => ({
    ...{ exchangeId: s.id, origin: ORIGIN, step: s },
    ...{ startedAt: s.startedAt!, endedAt: s.endedAt! },
  })
  const rows = (
    id: string,
    at: number,
    notes: readonly string[],
    over: Partial<ImpactStep> = {},
  ) => {
    const items = notes.map((note, i) => ({ id: 40 + i, note }))
    return entry(step(id, at, { pathAndQuery: PAGE, json: { items }, ...over }))
  }
  const anon = { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null } as const
  const probe = entry(
    step('prb', 1, {
      ...{ arm: 'probe', method: 'POST', pathAndQuery: `${PAGE}/new`, status: 302, actor: anon },
      ...{ requestBody: `name=Ada&note=${CANARY}`, responseHeaders: { location: PAGE } },
    }),
  )
  const round = [rows('before', 0, ['hello']), probe, rows('after', 2, ['hello', CANARY])]
  const persists = (later: readonly AnonReadbackEntry[]): boolean => {
    const isRead = (e: AnonReadbackEntry) => e.step.status === 200 && e.step.actor.handle !== null
    return (
      prgPersistenceWitness([...round, ...later], probe, target, isRead, []).kind === 'persisted'
    )
  }
  const dropped = rows('later', 5, ['hello'])

  test('REJECT: the page showed the pending submission once and then dropped it', () => {
    assert.equal(persists([dropped]), false)
  })
  test('REJECT: the same on a server-rendered page', () => {
    const page = {
      json: undefined,
      body: '<ul><li>hello</li></ul>',
      responseHeaders: { 'content-type': 'text/html' },
    }
    assert.equal(persists([rows('later', 5, [], page)]), false)
  })
  test('TP: no later read, or one that still shows the submission', () => {
    assert.equal(persists([]), true)
    assert.equal(persists([rows('later', 5, ['hello', CANARY])]), true)
  })
  test('TP: an accepted delete of the row that shows it explains the change; one of another row does not', () => {
    const remove = (id: number) =>
      entry(step('rm', 4, { method: 'DELETE', pathAndQuery: `${PAGE}/${id}`, status: 204 }))
    assert.equal(persists([remove(41), dropped]), true)
    assert.equal(persists([remove(40), dropped]), false)
  })
  /** The page shows `first` and later no canary, after an accepted delete of row `id`. */
  const pageCleaned = (first: string, id: number): boolean => {
    const page = (name: string, at: number, body: string) =>
      rows(name, at, [], {
        json: undefined,
        body,
        responseHeaders: { 'content-type': 'text/html' },
      })
    const rm = step('rm', 4, { method: 'DELETE', pathAndQuery: `${PAGE}/${id}`, status: 204 })
    const reads = [page('before', 0, '<p>none</p>'), probe, page('after', 2, first)]
    const isRead = (e: AnonReadbackEntry) => e.step.status === 200 && e.step.actor.handle !== null
    const all = [...reads, entry(rm), page('later', 5, '<p>none</p>')]
    return prgPersistenceWitness(all, probe, target, isRead, []).kind === 'persisted'
  }
  const link = (id: number, text: string) => `<a href="${PAGE}/${id}">${text}</a>`
  test('TP: a server-rendered row names its record by the item link that shows the value (recall-e53bf073c9)', () => {
    const row = `<table><tr><td>${link(41, CANARY)}</td><td>${link(41, 'Open')}</td></tr></table>`
    assert.equal(pageCleaned(row, 41), true)
    assert.equal(pageCleaned(row, 40), false)
  })
  test('REJECT: a page that ties the submission to no one row names none', () => {
    const other = `<ul><li>${link(40, 'Ada')}</li></ul>`
    const pages = {
      // The link may lead to a related record that no page of the round listed.
      'link that shows another text': `<ul><li>${CANARY} ${link(40, 'Lin')}</li></ul>`,
      flash: `<p>Pending: ${CANARY}</p>${other}`,
      'flash and row': `<p>${CANARY}</p><ul><li>${link(40, CANARY)}</li></ul>`,
      'layout row around the list': `<table><tr><td>${CANARY}${other}</td></tr></table>`,
      'two records in one row': `<ul><li>${CANARY} ${link(40, 'a')} ${link(41, 'b')}</li></ul>`,
      'unbalanced markup': `<ul><li>${link(40, CANARY)}</ul>`,
      'link of another origin': `<ul><li><a href="https://b.example.test${PAGE}/40">${CANARY}</a></li></ul>`,
    }
    for (const [name, body] of Object.entries(pages))
      assert.equal(pageCleaned(body, 40), false, name)
  })
  test('TP: a later refused or unparsed answer says nothing (recall-c631b296e1)', () => {
    assert.equal(persists([rows('later', 5, [], { status: 503 })]), true)
    assert.equal(persists([rows('later', 5, [], { json: undefined, body: '{"items":[' })]), true)
  })
})

describe('mixed race (c60-b6c7994e25)', () => {
  type Ex = ProtocolExchange
  const ex = (
    exchangeId: string,
    seq: number,
    [method, pathAndQuery, status]: readonly [string, string, number],
    requestJson: unknown,
    responseJson: unknown,
    [startedAtMs, endedAtMs]: readonly [number, number],
  ): Ex => ({
    ...{ exchangeId, seq, origin: ORIGIN, method, pathAndQuery, status, requestJson, responseJson },
    ...{ principalId: 'owner-a', credentialFingerprint: 'fp-owner-a', startedAtMs, endedAtMs },
  })
  const PROFILE = '/api/v1/profile'
  const claim = (
    id: string,
    seq: number,
    value: string,
    ok: boolean,
    at: readonly [number, number],
  ) => ({
    exchange: ex(
      ...([id, seq, ['POST', `${PROFILE}/claims`, ok ? 200 : 409], { value }] as const),
      ok ? { ok: true } : { error: 'set' },
      at,
    ),
    ...{ witnessValue: value, redemption: null },
  })
  const profile = (id: string, seq: number, claims: readonly string[], at: number, status = 200) =>
    ex(
      id,
      seq,
      ['GET', PROFILE, status],
      undefined,
      status === 200 ? { claims } : { error: 'no' },
      [at, at + 10],
    )
  const run = (
    batchId: string,
    seq: number,
    arms: readonly ReturnType<typeof claim>[],
    afterReadback: Ex,
    at: number,
  ) => {
    const token = `fresh-${batchId}-state-token`
    const setup = ['POST', '/api/v1/fresh-state', 201] as const
    const exchange = ex(`${batchId}-fresh`, seq, setup, {}, { token }, [at, at + 50])
    return { batchId, freshStateId: token, freshSetup: { exchange, token }, arms, afterReadback }
  }
  const [P1, P2] = ['kc-m8-par-canary-01', 'kc-m8-par-canary-02']
  const [S1, S2] = ['kc-m8-ser-canary-01', 'kc-m8-ser-canary-02']

  /** Both parallel claims persist and the serial twin refuses the second; `later` is recorded beside the round. */
  function verdict(later: readonly Ex[]) {
    const parallel = run(
      'par',
      1,
      [claim('p1', 2, P1, true, [1000, 1100]), claim('p2', 3, P2, true, [1001, 1101])],
      profile('p-rb', 4, [P1, P2], 1200),
      900,
    )
    const serial = run(
      'ser',
      20,
      [claim('s1', 21, S1, true, [2000, 2050]), claim('s2', 22, S2, false, [2100, 2150])],
      profile('s-rb', 23, [S1], 2200),
      1900,
    )
    const cited = [parallel, serial].flatMap(r => [
      r.freshSetup.exchange,
      ...r.arms.map(a => a.exchange),
      r.afterReadback,
    ])
    return evaluateMixedOpRace({
      ...{
        invariant: 'count_exceeds_serial',
        allowedLimit: 1,
        witness: { kind: 'persisted_canary' },
      },
      ...{ parallel, serial },
      transcript: [...cited, ...later].sort((a, b) => a.seq - b.seq),
    })
  }

  test('REJECT: a later read of the parallel state lost one of the two effects', () => {
    const v = verdict([profile('later', 5, [P1], 1300)])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'mixed_op_race_parallel_effect_unattested')
  })
  test('REJECT: the serial winner was dropped, so the serial twin attests no effect', () => {
    const v = verdict([profile('later', 24, [], 2300)])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'mixed_op_race_serial_effect_unattested')
  })
  test('TP: no later read, or one that still shows both effects', () => {
    assert.equal(
      verdict([]).confirmed,
      true,
      'the serial run reads its own state on the same request',
    )
    assert.equal(verdict([profile('later', 5, [P1, P2], 1300)]).confirmed, true)
  })
  test('TP: an accepted write to the profile explains the change', () => {
    const reset = ex(
      'reset',
      5,
      ['PUT', PROFILE, 200],
      { claims: [] },
      { claims: [P1] },
      [1300, 1310],
    )
    assert.equal(verdict([reset, profile('later', 6, [P1], 1400)]).confirmed, true)
  })
  test('TP: a later refused answer says nothing (recall-c631b296e1)', () => {
    assert.equal(verdict([profile('later', 5, [], 1300, 503)]).confirmed, true)
  })
})

describe('repeated transition (c60-6da250952a): what explains a reversed double effect', () => {
  const WALLET = '/api/wallets/w-1'
  const read = (id: string, at: number, body: object, status = 200) =>
    step(id, at, { arm: 'control', pathAndQuery: WALLET, status, json: body })
  const act = (id: string, at: number, action: string, requestJson: object, over = {}) =>
    step(id, at, {
      ...{ arm: 'control', method: 'POST', pathAndQuery: `${WALLET}/${action}`, requestJson },
      ...{ json: { ok: true }, ...over },
    })
  const debit = (id: string, at: number) => act(id, at, 'debit', { amount: 10 }, { arm: 'probe' })
  const wallet = (balance: number) => ({ id: 'w-1', balance })
  const confirms = (later: readonly ImpactStep[]): boolean => {
    const steps = [
      ...[read('baseline', 0, wallet(100)), debit('first', 1), read('mid', 2, wallet(90))],
      ...[debit('second', 3), read('after', 4, wallet(80)), ...later],
    ].map((s, i) => ({ ...s, seq: i + 1 }))
    return assessBusinessLogicImpact({
      impactClass: 'business_logic',
      invariantBounds: [{ field: 'balance', kind: 'single_use' }],
      steps,
      allTranscriptSteps: steps,
    }).evidence.repeatedTransition
  }
  const reversed = read('later', 8, wallet(90))

  test('TP: a credit of the very amount, or a write to the wallet itself', () => {
    assert.equal(confirms([act('credit', 6, 'credit', { amount: 10 }), reversed]), true)
    const put = { method: 'PUT', pathAndQuery: WALLET }
    assert.equal(confirms([act('edit', 6, '', { balance: 90 }, put), reversed]), true)
  })
  test('REJECT: an action that states no such amount, or was refused', () => {
    assert.equal(confirms([act('note', 6, 'notes', { text: 'checked' }), reversed]), false)
    assert.equal(confirms([act('credit', 6, 'credit', { amount: 3 }), reversed]), false)
    const refused = { status: 409, json: { error: 'no' } }
    assert.equal(confirms([act('credit', 6, 'credit', { amount: 10 }, refused), reversed]), false)
  })
  test('split credits explain the move only when all accepted ones add up to it (recall-b30c5e1e01)', () => {
    const credit = (at: number, amount: unknown, over = {}) =>
      act(`credit-${at}`, at, 'credit', { amount }, over)
    assert.equal(confirms([credit(5, '4.5'), credit(6, 5.5), reversed]), true)
    assert.equal(confirms([credit(5, 4), credit(6, 5), reversed]), false)
    const refused = { status: 409, json: { error: 'no' } }
    assert.equal(confirms([credit(5, 5), credit(6, 5, refused), reversed]), false)
    assert.equal(confirms([credit(5, 5), credit(9, 5), reversed]), false, 'sent after the read')
    assert.equal(confirms([credit(5, 5), credit(6, 'five'), reversed]), false)
  })
  test('statesMove: further debits never compensate a balance that rose', () => {
    const fact = (s: ImpactStep) => {
      const built = recordedFact(s)
      assert.ok(built)
      return built
    }
    const headers = { requestHeaders: JSON_TYPE }
    const more = (at: number, amount: number) =>
      fact(act(`more-${at}`, at, 'debit', { amount, note: `n${at}` }, headers))
    const round = {
      probe: fact(act('second', 3, 'debit', { amount: 10 }, headers)),
      ...{ before: fact(read('mid', 2, wallet(90))), readback: fact(read('after', 4, wallet(80))) },
      ...{ targetId: 'w-1', leakedRowId: null },
    }
    const explains = (...amounts: readonly number[]): boolean => {
      const between = amounts.map((amount, i) => more(5 + i, amount))
      return between.some(w => statesMove(w, between, round, 10))
    }
    assert.equal(explains(5, 5), false)
    assert.equal(explains(10), false)
    assert.equal(explains(-10), true, 'a negative debit gives it back')
  })
  test('REJECT: a numeral in a field that is not the amount, or an action on another wallet', () => {
    assert.equal(confirms([act('note', 6, 'notes', { text: '10' }), reversed]), false)
    const sibling = { pathAndQuery: '/api/wallets/w-2/credit' }
    assert.equal(confirms([act('credit', 6, 'credit', { amount: 10 }, sibling), reversed]), false)
  })
  test('a deleted row explains only its own loss (recall-259727434d)', () => {
    const COUPON = '/api/coupons/c-1'
    const list = (id: string, at: number, ids: readonly string[]) => {
      const json = { id: 'c-1', redemptions: ids.map(row => ({ id: row, amount: 10 })) }
      return step(id, at, { arm: 'control', pathAndQuery: COUPON, json })
    }
    const redeem = (id: string, at: number, row: string) =>
      step(id, at, {
        ...{ arm: 'probe', method: 'POST', pathAndQuery: `${COUPON}/redemptions`, status: 201 },
        ...{ requestJson: { amount: 10 }, json: { id: row } },
      })
    const remove = (row: string, at: number) =>
      step(`rm-${row}`, at, {
        ...{ arm: 'control', method: 'DELETE', status: 204 },
        pathAndQuery: `${COUPON}/redemptions/${row}`,
      })
    const holds = (deleted: readonly string[], left: readonly string[]): boolean => {
      const steps = [
        ...[list('baseline', 0, ['r0']), redeem('first', 1, 'r1'), list('mid', 2, ['r0', 'r1'])],
        ...[redeem('second', 3, 'r2'), list('after', 4, ['r0', 'r1', 'r2'])],
        ...[...deleted.map((row, i) => remove(row, 5 + i)), list('later', 8, left)],
      ].map((s, i) => ({ ...s, seq: i + 1 }))
      return assessBusinessLogicImpact({
        impactClass: 'business_logic',
        invariantBounds: [{ field: 'amount', kind: 'single_use' }],
        steps,
        allTranscriptSteps: steps,
      }).evidence.repeatedTransition
    }
    assert.equal(holds(['r2'], ['r0', 'r1']), true)
    assert.equal(holds(['r1', 'r2'], ['r0']), true)
    assert.equal(holds(['r1'], ['r0']), false, 'the app dropped r2 itself')
    assert.equal(holds(['r1'], ['r0', 'r1']), false, 'r1 is still there and r2 is not')
    assert.equal(holds(['r0'], ['r0', 'r1']), false, 'the delete names a sibling')
  })
  test('TP: a further debit, or a later refused read, leaves the double effect standing', () => {
    assert.equal(confirms([read('later', 8, wallet(70))]), true)
    assert.equal(confirms([read('later', 8, { error: 'busy' }, 503)]), true)
  })
})

describe('a write to the record the probe wrote and the readback shows (recall-3cb592a9af)', () => {
  const fact = (over: Partial<ImpactStep>) => {
    const built = recordedFact(step('x', 0, over))
    assert.ok(built)
    return built
  }
  const readback = fact({ pathAndQuery: '/api/me', json: { id: 7, name: 'new' } })
  const send = (pathAndQuery: string, requestJson: object, status = 200) =>
    fact({
      ...{ method: 'POST', pathAndQuery, requestJson, status },
      ...{ requestHeaders: JSON_TYPE, json: { ok: status === 200 } },
    })
  const explains = (probe: ReturnType<typeof send>, w: ReturnType<typeof send>): boolean =>
    writesCreditedTarget(w, {
      ...{ probe, readback, before: readback, targetId: null, leakedRowId: '7' },
    })

  test('by the path both wrote', () => {
    const probe = send('/api/users/7', { name: 'new' })
    assert.equal(explains(probe, send('/api/users/7', { name: 'old' })), true)
    assert.equal(explains(probe, send('/api/users/8', { name: 'old' })), false)
    assert.equal(explains(probe, send('/api/users/7?dryRun=true', { name: 'old' })), false)
    assert.equal(explains(probe, send('/api/users/7', { name: 'old' }, 403)), false)
    assert.equal(explains(probe, probe), false, 'the probe again')
  })
  test('by the own-id argument both sent', () => {
    const probe = send('/api/users/update', { id: 7, name: 'new' })
    assert.equal(explains(probe, send('/api/users/update', { id: 7, name: 'old' })), true)
    assert.equal(explains(probe, send('/api/users/update', { id: 8, name: 'old' })), false)
    assert.equal(explains(probe, send('/api/users/update', { id: 8, age: 7 })), false)
  })
})

interface Seen {
  readonly at: number
  readonly value: string | null
}
const READ: Seen = { at: 1, value: 'new' }
/** `later` reads (`null`: unreadable) after {@link READ}, with an explaining write at `writeAt`. */
const confirm = (later: readonly Seen[], writeAt: number | null = null, read = READ) => {
  const write: Seen = { at: writeAt ?? 0, value: 'write' }
  return confirmReadbackEffect<Seen>({
    read,
    shows: x => x.value === 'new',
    window: {
      round: [{ at: 0, value: 'old' }, read, write, ...later],
      precedes: (a, b) => a.at < b.at,
      mayReread: x => x !== write,
      readable: x => x.value !== null,
      explains: w => w === write,
    },
  })
}

describe('confirmReadbackEffect', () => {
  test('the window end decides', () => {
    assert.equal(confirm([])?.read, READ)
    assert.ok(confirm([{ at: 2, value: 'new' }]))
    assert.ok(confirm([{ at: 2, value: null }]))
    assert.equal(confirm([{ at: 2, value: 'old' }]), null)
    assert.equal(confirm([{ at: 1, value: 'old' }]), null, 'a concurrent read counts as later')
  })
  test('only a write between the two reads explains the change', () => {
    assert.ok(confirm([{ at: 3, value: 'old' }], 2))
    assert.equal(confirm([{ at: 3, value: 'old' }], 4), null)
    assert.equal(confirm([{ at: 3, value: 'old' }], 3), null)
  })
  test('a read that never showed the effect confirms nothing', () => {
    assert.equal(confirm([], null, { at: 1, value: 'old' }), null)
  })
  test('a bare read is no confirmed effect at compile time', () => {
    const credit = (held: ConfirmedReadbackEffect<Seen>): Seen => held.read
    // @ts-expect-error a bare read exchange is not a confirmed effect
    const bare = (): Seen => credit(READ)
    // @ts-expect-error nor is an object of the same visible shape
    const shaped = (): ConfirmedReadbackEffect<Seen> => ({ read: READ })
    // @ts-expect-error nor is the unchecked result, which may be `null`
    const unchecked = (): Seen => credit(confirm([]))
    assert.equal([bare, shaped, unchecked].length, 3)
  })
})

test('the static guard finds each of the six judges without its call', () => {
  const ctx = createRepoContext(fileURLToPath(new URL('..', import.meta.url)))
  const judges = [
    'causal/adapters/auth-bypass-content-witness.ts',
    'causal/count-dose.ts',
    'invariants/repeated-transition.ts',
    'causal/adapters/webhook-readback-bound.ts',
    'causal/anon-read-entitlement.ts',
    'oracles/protocol-state-mixed-race.ts',
  ].map(rel => `src/server/kernel/${rel}`)
  const mutants = new Map(
    judges.map(rel => {
      const text = ctx.read(rel)
      assert.ok(text.includes('confirmReadbackEffect('), `${rel} calls the shared function`)
      const bare = text.replaceAll('confirmReadbackEffect(', 'Object(')
      return [rel, ts.createSourceFile(rel, bare, ts.ScriptTarget.Latest, true)] as const
    }),
  )
  const found = invariant.check({
    ...ctx,
    sourceFile: rel => mutants.get(rel) ?? ctx.sourceFile(rel),
  })
  const flagged = (rel: string) =>
    found.some(v => v.startsWith(`${rel}: `) && v.includes('credits a write readback'))
  assert.deepEqual(
    judges.filter(rel => !flagged(rel)),
    [],
    found.join('\n'),
  )
})

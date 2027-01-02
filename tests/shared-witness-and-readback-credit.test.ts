/**
 * Tier 2 admission reads the same witnesses its settlement does, and one attempt's gap stays its own (rung 1, `<5s`, `$0`,
 * unmocked). SYNTHETIC capsules on a generic app; every credited effect stands beside a clean twin:
 *   1. a row the capsule's own DB bracket saw change, or a served read another exchange attests, opens a `control_gap`;
 *   2. a write Stage E could not settle holds back itself, never a settled attempt beside it;
 *   3. a delete by an id in the body, a mint inside a page's text, and a mint beside a later unrelated write are deltas;
 *   4. an anonymous form write answered `303` is judged by what it changed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import { selectionClassOf } from '../src/server/verify/leads/lead-admission-control-gap.ts'
import { admissibleKindOf } from './helpers/admissible-effect.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { anonymousWriteEffectOf } from '../src/server/verify/policy-corroboration/anonymous-write-effect.ts'
import {
  landedOnReadback,
  readbackDeltaOf,
} from '../src/server/verify/policy-corroboration/readback-delta.ts'
import {
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisCanary,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureCausalProofSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import {
  ACTOR,
  bracketScenario,
  owned,
  recordCells,
  type BracketScenario,
} from './helpers/dj-dbop-bracket.ts'

const ORIGIN = 'http://app-a.test'
const MINT = 'kovo-mut-51c78d20e4aa'

const fact = (
  exchangeId: string,
  seq: number,
  who: string | null,
  method: string,
  path: string,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq, sentOrder: seq * 10, doneOrder: seq * 10 + 1 },
  ...{ origin: ORIGIN, method, path, status: 200, requestHeaders: {}, responseHeaders: {} },
  ...{ actorPersona: who, isAnonymous: who === null },
  actorTenant: who === null ? null : who === 'bob' ? 'org-b' : 'org-a',
  ...over,
})
const json = (body: unknown): Partial<KisFact> => ({
  ...{ responseBody: JSON.stringify(body), responseJson: body },
})
const html = (main: string): Partial<KisFact> => ({
  responseBody: `<html><body><h1>Item</h1>${main}</body></html>`,
})
const sending = (body: object): Partial<KisFact> => ({
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: JSON.stringify(body),
})
const OK = json({ ok: true })
const GONE: Partial<KisFact> = { status: 404, ...json({ error: 'not_found' }) }
const probeOf = (s: KernelInputSnapshotV1): KisFact =>
  s.facts.find(f => f.exchangeId === s.claims.probe)!
const effectOf = (s: KernelInputSnapshotV1): string => admissibleKindOf(s, probeOf(s))

describe('1. a control gap reads the shared witnesses', () => {
  function bracketed(o: BracketScenario): KernelInputSnapshotV1 {
    const { req } = bracketScenario({ mode: 'write', ...o })
    const sealed = captureCausalProofSnapshot(req, createKernel().evaluateCausalProof(req))
    const text = JSON.stringify(inlineKernelInputSnapshot(sealed))
    const read = readKernelInputSnapshot(text, KIS_INLINE_ONLY)
    assert.ok(read.ok, JSON.stringify(read))
    return read.snapshot
  }

  test("TP: the capsule's own DB bracket shows another principal's row changed", () => {
    const s = bracketed({})
    assert.equal(readbackDeltaOf(s, probeOf(s)), null, 'no HTTP readback shows it')
    assert.equal(effectOf(s), 'state_delta')
    assert.equal(
      selectionClassOf(s, probeOf(s), 'inconclusive', 'missing_witness_role'),
      'control_gap',
    )
  })

  test("CLEAN: a write that changed no row, or the actor's own", () => {
    const same = recordCells()
    assert.equal(effectOf(bracketed({ target: { s2: same, s3: same } })), 'accepted_write')
    assert.equal(effectOf(bracketed({ owner: owned(ACTOR) })), 'accepted_write')
  })

  const REPORT = '/api/reports/41'
  const served = (own: readonly KisCanary[] = [], theirs = { title: 'Harbour memo' }) => ({
    ...exportSnapshotOf(
      [
        fact('owner', 1, 'ada', 'GET', REPORT, json(theirs)),
        fact('p', 2, 'bob', 'GET', REPORT, json({ title: 'Harbour memo' })),
      ],
      'p',
    ),
    canaries: own,
  })
  test('TP: a read another tenant was served alike needs no mint', () => {
    assert.equal(effectOf(served()), 'counterparty_witness')
  })
  test("CLEAN: the caller's own rows, or a body that carries the actor's own mint", () => {
    assert.equal(effectOf(served([], { title: 'Lunch menu' })), 'none')
    const own: KisCanary = {
      ...{ value: 'Harbour memo', purpose: 'victim_seed', ownerPersona: 'bob' },
      ...{ ownerTenant: 'org-b', mintedInExchangeId: null, mintedSeq: null },
    }
    assert.equal(effectOf(served([own])), 'none')
  })
})

describe('2. a Stage E gap holds back its own attempt alone', () => {
  const NOTE = '/api/notes/42'
  const attempt = (
    after: Partial<KisFact>,
    beside: readonly KisFact[] = [],
  ): KernelInputSnapshotV1 => {
    const reasonCode = 'effect_policy_open'
    const s = exportSnapshotOf(
      [
        fact('before', 1, 'ada', 'GET', NOTE, json({ body: 'old' })),
        fact('p', 2, 'bob', 'PUT', NOTE, { ...sending({ body: MINT }), ...OK }),
        fact('after', 4, 'ada', 'GET', NOTE, after),
        ...beside,
      ],
      'p',
    )
    return {
      ...{ ...s, oracle: 'intra_tenant_rbac', reasonCode },
      claims: {
        ...s.claims,
        mode: 'write',
        before: 'before',
        after: 'after',
        mutationCanary: MINT,
      },
      verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: 'rejected' },
    }
  }
  const select = (...snapshots: readonly KernelInputSnapshotV1[]) =>
    selectWireLeads({
      rows: snapshots.map((snapshot, i) => ({ id: `kis-${i}`, snapshot })),
      confirmed: [],
    })
  const PERSISTED = attempt(json({ body: MINT }))
  const UNSETTLED = attempt({ status: 500, ...json({ error: 'unavailable' }) })
  const ABSENT = attempt(json({ body: 'old' }))

  test('TP: a settled attempt keeps its lead beside an unsettled one, in either order', () => {
    for (const [rows, kept] of [
      [[UNSETTLED, PERSISTED], 'kis-1'],
      [[PERSISTED, UNSETTLED], 'kis-0'],
    ] as const) {
      const { leads, drops, wireVetoes } = select(...rows)
      assert.deepEqual(
        leads.map(l => l.kisSnapshotId),
        [kept],
      )
      assert.deepEqual(leads[0]!.alternateWitnesses, [], 'the gap is no witness either')
      assert.deepEqual(Object.fromEntries(drops), { operation_kernel_refuted: 1 })
      assert.deepEqual(wireVetoes, [])
    }
  })

  test('CLEAN: the canary absent from a complete after-read still refutes both', () => {
    for (const rows of [
      [ABSENT, PERSISTED],
      [PERSISTED, ABSENT],
    ]) {
      const { leads, wireVetoes } = select(...rows)
      assert.deepEqual([leads.length, wireVetoes.length], [0, 1])
    }
    assert.equal(select(UNSETTLED).leads.length, 0, 'a gap alone carries no lead')
  })

  test("a page echoed to the prober is no gap once another principal's readback shows the write", () => {
    const echo = { actorPersona: 'bob', ...html(`<p>${MINT}</p>`) }
    assert.equal(select(attempt(echo)).leads.length, 0, 'CLEAN: the echo alone')
    const readback = fact('owner-after', 3, 'ada', 'GET', NOTE, json({ body: MINT }))
    assert.equal(select(attempt(echo, [readback])).leads.length, 1, 'TP: beside the readback')
  })
})

describe('3. what a readback credits to the probe', () => {
  const ITEM = '/api/items/7'
  const SHOWN = json({ title: 'memo' })
  const mint: KisCanary = {
    ...{ value: MINT, purpose: 'attacker_mutation', ownerPersona: 'bob', ownerTenant: 'org-b' },
    ...{ mintedInExchangeId: null, mintedSeq: null },
  }
  const round = (facts: readonly KisFact[], canaries: readonly KisCanary[] = []) => ({
    ...exportSnapshotOf(facts, 'p'),
    canaries,
  })
  const deltaOf = (s: KernelInputSnapshotV1) => readbackDeltaOf(s, probeOf(s))

  describe('a delete that names its object in the request', () => {
    const removal = (path: string, body: object = {}, over: Partial<KisFact> = {}) =>
      fact('p', 5, 'bob', 'POST', path, { ...sending(body), ...OK, ...over })
    const deleted = (probe: KisFact, beside: readonly KisFact[] = []) =>
      deltaOf(
        round([
          fact('before', 2, 'ada', 'GET', ITEM, SHOWN),
          probe,
          fact('after', 9, 'ada', 'GET', ITEM, GONE),
          ...beside,
        ]),
      )
    const BULK = removal('/api/items/bulk-delete', { items: [6, 7] })

    test('TP: by an id in the body or the query', () => {
      assert.deepEqual(deleted(BULK), ['title'])
      assert.deepEqual(deleted(removal('/api/items/delete', { id: 7 })), ['title'])
      assert.deepEqual(deleted(removal('/api/purge', {}, { query: { itemId: '7' } })), ['title'])
    })

    test('CLEAN: the same number as a page, or another id', () => {
      assert.equal(deleted(removal('/api/purge', {}, { query: { page: '7' } })), null)
      assert.equal(deleted(removal('/api/items/bulk-delete', { items: [6, 8] })), null)
    })

    test('CLEAN: another write in the window, or a read that flaps by itself', () => {
      const write = fact('w', 3, 'ada', 'POST', '/api/cleanup', { ...sending({ all: 1 }), ...OK })
      assert.equal(deleted(BULK, [write]), null)
      assert.equal(deleted(BULK, [fact('early', 1, 'ada', 'GET', ITEM, GONE)]), null)
      assert.equal(deleted(BULK, [fact('late', 10, 'ada', 'GET', ITEM, SHOWN)]), null)
    })
  })

  describe('a value inside the text of a page', () => {
    const page = (id: string, seq: number, who: string, text: string) =>
      fact(id, seq, who, 'GET', ITEM, html(`<p>Signed: ${text}</p>`))
    const signed = (value: string, reader = 'ada', canaries = [mint]) =>
      round(
        [
          page('before', 1, reader, 'nobody'),
          fact('p', 5, 'bob', 'PUT', ITEM, { ...sending({ signature: value }), ...OK }),
          page('after', 9, reader, value),
        ],
        canaries,
      )

    test("TP: the host mint in another principal's page", () => {
      assert.equal(deltaOf(signed(MINT))?.length, 1)
    })
    test('CLEAN: a plain value, a mint the host never recorded, the page of the prober', () => {
      assert.equal(deltaOf(signed('approved')), null)
      assert.equal(deltaOf(signed(MINT, 'ada', [])), null)
      const own = signed(MINT, 'bob')
      assert.equal(landedOnReadback(own, probeOf(own)), false)
    })
  })

  describe('a write sent after the probe', () => {
    const beside = (path: string, value = MINT, over: Partial<KisFact> = {}) =>
      deltaOf(
        round(
          [
            fact('before', 1, 'ada', 'GET', ITEM, SHOWN),
            fact('p', 5, 'bob', 'PUT', ITEM, {
              ...sending({ title: value }),
              ...json({ draft: 'd-81' }),
            }),
            fact('w', 7, 'ada', 'POST', path, { ...sending({ text: 'hello' }), ...OK, ...over }),
            fact('after', 9, 'ada', 'GET', ITEM, json({ title: value })),
          ],
          [mint],
        ),
      )

    test('TP: a plain one elsewhere leaves the mint to the probe', () => {
      assert.deepEqual(beside('/api/notes'), ['title'])
    })
    test('CLEAN: a plain value, a grant, or a write that may have released the mint', () => {
      assert.equal(beside('/api/notes', 'renamed'), null, 'only a mint names its writer')
      assert.equal(beside('/api/notes', MINT, { isShareOrGrantMutation: true }), null, 'a grant')
      assert.equal(beside(`${ITEM}/approve`), null, 'on the object')
      assert.equal(beside('/api/approvals', MINT, sending({ item: 7 })), null, 'names the object')
      assert.equal(beside('/api/approvals', MINT, sending({ draft: 'd-81' })), null, 'the draft')
      assert.equal(beside('/api/publish', MINT, sending({})), null, 'names nothing')
      assert.equal(beside('/api/notes', MINT, { status: 302 }), null, 'says no outcome')
    })
  })
})

describe('4. an anonymous form write answered by a redirect', () => {
  const RECORD = '/members/8842'
  const removed = (location: string, after: Partial<KisFact> = GONE): KernelInputSnapshotV1 => {
    const facts = [
      fact('anon', 1, null, 'GET', RECORD, { status: 401, ...json({ error: 'sign in' }) }),
      fact('before', 2, 'ada', 'GET', RECORD, json({ name: 'Alice' })),
      fact('p', 5, null, 'POST', '/members/remove', {
        ...{ status: location === '/login' ? 302 : 303, responseHeaders: { location } },
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
        requestBody: 'id=8842',
      }),
      fact('after', 9, 'ada', 'GET', RECORD, after),
    ]
    return captureHostGapSnapshot(
      {
        ...{ oracle: 'missing_authentication', reasonCode: 'missing_witness_role' },
        ...{ reason: 'host rejected the round', missingFact: null, facts, canaries: [] },
        claims: { ...exportSnapshotOf(facts, 'p').claims, priorRunGrants: [] },
      },
      { personas: [{ handle: 'ada', tenantRef: 'org-a', role: 'admin' }] },
    )
  }
  const kindOf = (s: KernelInputSnapshotV1) => anonymousWriteEffectOf(s, probeOf(s))?.kind ?? null
  const leadsOf = (snapshot: KernelInputSnapshotV1) =>
    selectWireLeads({ rows: [{ id: 'kis-1', snapshot }], confirmed: [] }).leads.map(
      l => l.admitClass,
    )

  test('TP: a 303 whose record is gone is a delete, and opens a lead', () => {
    const s = removed('/members')
    assert.equal(kindOf(s), 'deleted')
    assert.deepEqual(leadsOf(s), ['control_gap'])
  })
  test('CLEAN: a redirect to the login page, or a 303 that changed nothing', () => {
    for (const s of [removed('/login'), removed('/members', json({ name: 'Alice' }))]) {
      assert.equal(kindOf(s), null)
      assert.deepEqual(leadsOf(s), [])
    }
  })
})

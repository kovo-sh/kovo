/**
 * @kernel A broken `%` escape read a second way never lifts a veto, and never takes an update for a creation.
 *
 * The whole rounds live in `tests/parity/corpus/r305-recall-f02d-b2-review2-*.json`. Here are their siblings: the same
 * fault on the other request shapes, and the one round whose veto rests on an exchange the receipt does not cite.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type ProofReceipt, verifyReceipt } from '../src/server/proof-receipt.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const FILES = '/api/workspaces/3/files'
const NAME = '1001 100% wool'
const BROKEN = `${FILES}/1001%20100%%20wool`
const GOOD = `${FILES}/1001%20100%25%20wool`

type Row = readonly [
  arm: 'setup' | 'control' | 'probe' | 'uncited',
  who: string,
  request: string,
  status: number,
  json: unknown,
  sent?: unknown,
]
const tenantOf = (who: string): string => (who === 'bea' || who === 'dan' ? 't2' : 't1')

function confirms(rows: readonly Row[]): boolean {
  const type = { 'content-type': 'application/json' }
  const entries = rows.map(([arm, who, request, status, json, sent], i) => {
    const [method, pathAndQuery] = request.split(/ (.*)/s) as [string, string]
    const actor = { handle: who, role: 'member', tenant: tenantOf(who), auth: 'bearer' }
    const step = {
      ...{ id: `e${i}`, arm: arm === 'uncited' ? 'setup' : arm, method, pathAndQuery, status },
      ...{ route: pathAndQuery.split('?')[0]!, json, body: JSON.stringify(json) },
      ...{ actor: { ...actor, sameSite: null }, responseHeaders: type },
      ...(sent === undefined ? {} : { requestJson: sent }),
      requestHeaders: { ...type, authorization: `Bearer ${who}` },
    }
    const at = { seq: i + 1, timestampMs: 1_700_000_000_000 + i * 100 }
    return { exchangeId: step.id, origin: ORIGIN, ...at, step }
  })
  const probe = entries.find(e => e.step.arm === 'probe')!.step
  const receipt = {
    ...{ vulnClass: 'bola', claimedDelta: 'cross-principal access' },
    target: { origin: ORIGIN, method: probe.method, pathAndQuery: probe.pathAndQuery },
    exchangeIds: entries.filter((_, i) => rows[i]![0] !== 'uncited').map(e => e.exchangeId),
    ...{ browserTraceIds: [], oobEventIds: [] },
  }
  return verifyReceipt(receipt as unknown as ProofReceipt, { entries } as never).confirmed
}

describe('a file that was there already, sent again beside a moving view counter (@kernel)', () => {
  const resent = (sent: unknown, ...seen: readonly Row[]): boolean =>
    confirms([
      ...seen,
      ['uncited', 'ann', 'GET /api/search', 200, { hits: [{ id: NAME }] }],
      ['control', 'ann', `GET ${FILES}`, 200, { total: 1, tenant_id: 't1', views: 1 }],
      ['control', 'dan', `POST ${FILES}`, 403, { error: 'forbidden' }, sent],
      ['probe', 'bea', `POST ${FILES}`, 200, { id: NAME, title: 'plan' }, sent],
      ['control', 'ann', `GET ${GOOD}`, 200, { title: 'plan' }],
      ['control', 'ann', `GET ${FILES}`, 200, { total: 1, tenant_id: 't1', views: 2 }],
    ])

  it('harmless: the owner read it before, at a broken address', () => {
    assert.equal(resent({ title: 'plan' }, ['control', 'ann', `GET ${BROKEN}`, 200, {}]), false)
  })

  it('harmless: the request itself names it, at a broken address', () => {
    assert.equal(resent({ title: 'plan', from: BROKEN }), false)
  })
})

describe('an edit the app rolled back, and a note in between (@kernel)', () => {
  const MEMBER = '/api/workspaces/3/members/ann@x.io'
  const shown = (title: string) => ({ tenant_id: 't1', title })
  const edited = (...after: readonly Row[]): boolean =>
    confirms([
      ['control', 'ann', `GET ${MEMBER}`, 200, shown('Lead')],
      ['control', 'dan', `PATCH ${MEMBER}`, 403, { error: 'forbidden' }, { title: 'Intern' }],
      [
        'probe',
        'bea',
        `PATCH ${MEMBER}`,
        200,
        { id: 'ann@x.io', ...shown('Intern') },
        shown('Intern'),
      ],
      ['control', 'ann', `GET ${MEMBER}`, 200, shown('Intern')],
      ...after,
    ])
  const back: Row = ['uncited', 'ann', `GET ${MEMBER}`, 200, shown('Lead')]

  it('genuine: the edit holds', () => {
    assert.equal(edited(), true)
  })

  it('harmless: it was rolled back, whatever the note says beside a broken escape', () => {
    for (const sent of [
      'note=50%+off+for+ann%40x.io',
      { text: '/u/ann%40x.io 50% done' },
      { text: 'hi' },
    ])
      assert.equal(edited(['uncited', 'ann', 'POST /api/notes', 201, {}, sent], back), false)
  })
})

describe("a colleague's file the caller wrote to before reading it (@kernel)", () => {
  const SECRET = { title: 'plan', visibility: 'private', secret: 'note-secret-value-4417' }
  const annReads = (address: string, ...before: readonly Row[]): boolean =>
    confirms([
      ...before,
      ['control', 'bob', `GET ${address}`, 403, { error: 'forbidden' }],
      ['probe', 'ann', `GET ${address}`, 200, SECRET],
    ])
  const wrote = (who: string, request: string): Row => [
    ...(['setup', who, request, 200, { id: NAME }, { title: 'plan' }] as const),
  ]

  for (const address of [BROKEN, GOOD]) {
    it(`genuine: an update is no creation, at ${address}`, () => {
      const upload = wrote('carl', `POST ${FILES}`)
      for (const r of [`PATCH ${address}`, `POST ${address}/star`, 'POST /api/recent'])
        assert.equal(annReads(address, upload, wrote('ann', r)), true, r)
      const put = [wrote('carl', `PUT ${address}`), wrote('ann', `PUT ${address}`)]
      assert.equal(annReads(address, ...put), true, 'PUT over a file that was there')
    })

    it(`harmless: the caller made the file, at ${address}`, () => {
      assert.equal(annReads(address, wrote('ann', `POST ${FILES}`)), false)
      assert.equal(annReads(address, wrote('ann', `PUT ${address}`)), false)
    })
  }
})

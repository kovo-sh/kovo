/**
 * @kernel `writeRecordOwnership.removedRecordOwnedByPeer`: a peer's search POST that merely lists a pre-existing record is
 * not host proof that the peer created it.
 *
 * All personas share one tenant and role. Note n_a1 is seeded, belongs to member A and names its owner only by an opaque
 * id. Member B lists it through `POST /api/notes/search` (200), peer D's DELETE gets 403, A deletes its own note (204) and
 * B then reads 404. The owner deleting its own record must not confirm. Clean twin: the same chain on a note member B
 * created in-run (`POST /api/notes` -> 201) confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  type ProofReceipt,
  type ReceiptTranscriptEntry,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'

const ORIGIN = 'http://127.0.0.1:4413'
const NOTE = '/api/notes/n_a1'
type Actor = ImpactStep['actor']
const persona = (handle: string): Actor =>
  ({ handle, role: 'member', tenant: 'tenant-one', auth: 'bearer', sameSite: null }) as Actor
const [A, B, D] = [persona('member_a'), persona('member_b'), persona('member_d')]
const record = {
  id: 'n_a1',
  title: 'Shared plan',
  owner_id: 'u_8f21c0',
  shared_with: 'member_b',
}

function step(
  id: string,
  arm: ImpactStep['arm'],
  actor: Actor,
  method: string,
  path: string,
  status: number,
  json?: unknown,
  requestBody?: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: path,
    pathAndQuery: path,
    status,
    ...(json !== undefined ? { json, body: JSON.stringify(json) } : { body: '' }),
    ...(requestBody !== undefined ? { requestBody: JSON.stringify(requestBody) } : {}),
    actor,
    requestHeaders: {
      authorization: `Bearer listing-post-${actor.handle}`,
      ...(requestBody !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    responseHeaders: { 'content-type': 'application/json' },
  } as ImpactStep
}

const removal = [
  step('ctl_peer', 'control', D, 'DELETE', NOTE, 403, { error: 'forbidden' }),
  step('ctl_b_before', 'control', B, 'GET', NOTE, 200, record),
  step('prb', 'probe', A, 'DELETE', NOTE, 204),
  step('ctl_b_after', 'control', B, 'GET', NOTE, 404, { error: 'not found' }),
]
const search = step(
  'ctl_search',
  'control',
  B,
  'POST',
  '/api/notes/search',
  200,
  { items: [record] },
  { query: 'plan' },
)
const create = step('ctl_mk', 'control', B, 'POST', '/api/notes', 201, record, {
  title: 'Shared plan',
})
const earlierRead = step('tx_b_seen', 'control', B, 'GET', NOTE, 200, record)

/** Both verdicts over `transcript` (host order), citing every step except those in `uncited`. */
function verdicts(transcript: readonly ImpactStep[], uncited: readonly ImpactStep[] = []) {
  const steps = transcript.filter(s => !uncited.includes(s))
  const impact = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps,
    allTranscriptSteps: transcript,
  })
  const entries: ReceiptTranscriptEntry[] = transcript.map((s, i) => ({
    exchangeId: s.id,
    seq: i + 1,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + i * 100,
    step: s,
  }))
  const receipt = {
    vulnClass: 'bola',
    target: { origin: ORIGIN, method: 'DELETE', pathAndQuery: NOTE },
    exchangeIds: steps.map(s => s.id),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'A member deleted a same-tenant peer note.',
  } as unknown as ProofReceipt
  return { impact, receipt: verifyReceipt(receipt, { entries }) }
}

function assertRejected(v: ReturnType<typeof verdicts>): void {
  assert.deepEqual(
    { impactSatisfied: v.impact.satisfied, receiptConfirmed: v.receipt.confirmed },
    { impactSatisfied: false, receiptConfirmed: false },
    `owner's own delete credited: ${v.impact.reason}`,
  )
}

describe('a same-tenant removal credits a peer creation, never a peer listing POST', () => {
  it('baseline: the owner deleting its own record rejects without any POST', () => {
    assertRejected(verdicts(removal))
  })

  it("rejects when a peer's search POST merely listed the pre-existing record", () => {
    assertRejected(verdicts([search, ...removal]))
  })

  it('rejects when an uncited transcript read served the record before the search POST', () => {
    assertRejected(verdicts([earlierRead, search, ...removal], [earlierRead]))
  })

  it('clean twin: the same chain on a note the peer created in-run confirms', () => {
    const v = verdicts([create, ...removal])
    assert.equal(v.impact.satisfied, true, v.impact.reason)
    assert.equal(v.receipt.confirmed, true)
  })

  const mk = (status: number, path: string, json: unknown, sent: unknown) =>
    step('ctl_mk', 'control', B, 'POST', path, status, json, sent)
  const title = { title: 'Shared plan' }

  const rejected: [string, readonly ImpactStep[], readonly ImpactStep[]][] = [
    ['a search on the collection itself', [mk(200, '/api/notes', [record], title)], []],
    ['a 200 lookup that returns the one record', [mk(200, '/api/notes/lookup', record, title)], []],
    [
      'a 200 POST whose sent value the record lacks',
      [mk(200, '/api/notes', record, { q: 'x' })],
      [],
    ],
    [
      'a 201 for another object that lists the record',
      [mk(201, '/api/exports', { id: 'e_1', items: [record] }, { format: 'csv' })],
      [],
    ],
    [
      'a 201 that serves the record beside another one',
      [mk(201, '/api/comments', { comment: { id: 'c_1' }, note: record }, { text: 'hi' })],
      [],
    ],
    ['a 201 for a record an uncited read already served', [earlierRead, create], [earlierRead]],
  ]
  for (const [name, before, uncited] of rejected)
    it(`FP pin: rejects ${name}`, () => {
      assertRejected(verdicts([...before, ...removal], uncited))
    })

  it('FP pin: rejects a peer creation the host places after the baseline read', () => {
    const [peer, before, ...rest] = removal
    assertRejected(verdicts([peer!, before!, create, ...rest]))
  })

  const confirming: [string, ImpactStep][] = [
    ['a 200 create on the collection', mk(200, '/api/notes', record, title)],
    [
      'a 200 create that returns only the id',
      mk(200, '/api/notes', { ok: true, id: 'n_a1' }, title),
    ],
    [
      'a 200 create in a nested collection',
      mk(200, '/api/teams/t_1/notes', { note: record }, title),
    ],
    [
      'a 200 form create',
      {
        ...mk(200, '/api/notes', record, undefined),
        requestBody: 'title=Shared+plan',
        requestHeaders: {
          authorization: 'Bearer listing-post-member_b',
          'content-type': 'application/x-www-form-urlencoded',
        },
      },
    ],
    ['an enveloped 201', mk(201, '/api/notes/new', { data: record, meta: { took: 3 } }, title)],
    ['a one-row 201 insert', mk(201, '/api/notes', [record], title)],
  ]
  for (const [name, made] of confirming)
    it(`TP twin: ${name} confirms`, () => {
      // An uncited login and an empty listing before the create are ordinary traffic and veto nothing.
      const login = step('tx_login', 'control', B, 'POST', '/api/login', 200, {
        user: { id: 'u_b' },
      })
      const empty = step('tx_list', 'control', B, 'GET', '/api/notes', 200, [])
      const v = verdicts([login, empty, made, ...removal], [login, empty])
      assert.equal(v.impact.satisfied, true, v.impact.reason)
      assert.equal(v.receipt.confirmed, true)
    })

  it('TP twin: a numeric id another collection served earlier is another object', () => {
    const numbered = { ...record, id: 7 }
    const at7 = (s: ImpactStep): ImpactStep => {
      const json = s.json === record ? numbered : s.json
      const path = s.route === NOTE ? '/api/notes/7' : s.route
      return { ...s, route: path, pathAndQuery: path, json, body: json ? JSON.stringify(json) : '' }
    }
    const users = step('tx_users', 'control', B, 'GET', '/api/users', 200, [{ id: 7 }])
    const chain = [users, create, ...removal].map(at7)
    const v = verdicts(chain, [chain[0]!])
    assert.equal(v.impact.satisfied, true, v.impact.reason)
  })
})

/**
 * Distilled v8 Gate-2: a fresh same-shape re-witness extends the live role-denial ledger (and leads premise
 * resolution) instead of the first recon observation freezing the witness window forever: a write after the stale recon
 * pair no longer pins every later prove to `intervening_role_mutation`. Refutation stays fail-closed: a refuting
 * observation is its own ledger entry and is never overwritten by a newer exchange. The prove hint names the
 * witness->probe re-witness for the kernel's id-free `window mutation` reason.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import {
  LIVE_DENIAL_LEDGER_PAIRS_RECORDED,
  LiveRoleDenialLedger,
} from '../src/server/engine/live-role-denial-ledger.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { interveningExchangeNote } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const ORIGIN = 'http://127.0.0.1:4310'
const TENANT = 'org-a'
const JSON_HDR = { 'content-type': 'application/json' }
const COOKIE = { owner: 'sid=fresh-owner', member: 'sid=fresh-member' } as const
type Who = keyof typeof COOKIE

let n = 0
const hop = (
  who: Who,
  status: number,
  seq: number,
  over: Partial<SequentialDenialExchange> = {},
): SequentialDenialExchange => ({
  exchangeId: `fresh_${who}_${seq}_${(n += 1)}`,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/orgs/org-a/settings',
  status,
  credKey: who,
  tenant: TENANT,
  requestHeaders: { accept: 'application/json', cookie: COOKIE[who] },
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(status === 200 ? { name: 'settings', plan: 'pro' } : { error: 'x' }),
  factLogSeq: seq,
  ...over,
})
const ledgerOf = (counts?: Map<string, number>) =>
  new LiveRoleDenialLedger({
    custodyOf: () => [],
    count: c => counts?.set(c, (counts.get(c) ?? 0) + 1),
  })

test('stale recon pair (seq 10/12) + write (seq 20) + fresh re-witness (seq 30/32) records the fresher window', () => {
  const counts = new Map<string, number>()
  const ledger = ledgerOf(counts)
  const [o10, m12] = [hop('owner', 200, 10), hop('member', 403, 12)]
  for (const h of [o10, m12]) recordSequential(ledger, h)
  // The intervening write (another request entirely) lands between the recon pair and the re-witness.
  recordSequential(
    ledger,
    hop('owner', 200, 20, { method: 'POST', pathAndQuery: '/api/orgs/org-a/roles' }),
  )
  const [o30, m32] = [hop('owner', 200, 30), hop('member', 403, 32)]
  for (const h of [o30, m32]) recordSequential(ledger, h)

  // v9: every window is retained (append-only history); the freshest is the latest record and `pairs()` reports it.
  const ws = ledger.witnesses()
  const windows = ws.map(w => [w.ownerExchange.timestampMs, w.memberExchange.timestampMs])
  assert.deepEqual(windows, [
    [10, 12],
    [30, 12],
    [30, 32],
  ])
  assert.equal(ws.at(-1)!.ownerExchange.exchangeId, o30.exchangeId)
  assert.equal(ws.at(-1)!.memberExchange.exchangeId, m32.exchangeId)
  assert.deepEqual(
    ledger.pairs().map(p => [p.ownerExchangeId, p.memberExchangeId]),
    [[o30.exchangeId, m32.exchangeId]],
  )
  assert.equal(ledger.pairsRecorded, 1)
  assert.equal(counts.get(LIVE_DENIAL_LEDGER_PAIRS_RECORDED), 1, 'a refresh is not a new pair')
})

test('an older fact-log seq arriving late never replaces the fresher witness', () => {
  const ledger = ledgerOf()
  const [o30, m32] = [hop('owner', 200, 30), hop('member', 403, 32)]
  for (const h of [o30, m32, hop('owner', 200, 8), hop('member', 403, 9)])
    recordSequential(ledger, h)
  const [w] = ledger.witnesses()
  assert.equal(w?.ownerExchange.exchangeId, o30.exchangeId)
  assert.equal(w?.memberExchange.exchangeId, m32.exchangeId)
})

test('a re-witness of a different member denial class never overwrites the recorded pair', () => {
  const ledger = ledgerOf()
  const m12 = hop('member', 403, 12)
  for (const h of [hop('owner', 200, 10), m12, hop('owner', 200, 30), hop('member', 401, 32)])
    recordSequential(ledger, h)
  assert.deepEqual(
    ledger.pairs().map(p => [p.memberExchangeId, p.memberStatus]),
    [[m12.exchangeId, 403]],
  )
})

test('refutation stays fail-closed: a member 2xx on the request is never erased by a newer re-witness', () => {
  const ledger = ledgerOf()
  const post = (who: Who, status: number, seq: number) =>
    hop(who, status, seq, {
      method: 'POST',
      pathAndQuery: '/api/orgs/org-a/api-keys/rotate',
      requestBody: JSON.stringify({ label: 'primary' }),
      responseBody: JSON.stringify(
        status === 200 ? { keys: [{ id: 'k2', label: 'p' }] } : { error: 'x' },
      ),
    })
  recordSequential(ledger, post('owner', 200, 10))
  recordSequential(ledger, post('member', 403, 12))
  assert.equal(ledger.pairsRecorded, 1, 'TP baseline: the unsafe-method pair is admitted')
  recordSequential(ledger, post('member', 200, 20)) // refuting: the member's own non-denied 2xx
  assert.equal(ledger.pairsRecorded, 0)
  for (const h of [post('owner', 200, 30), post('member', 403, 32), post('member', 403, 34)])
    recordSequential(ledger, h)
  assert.equal(ledger.pairsRecorded, 0, 'fresh re-witness never resurrects a refuted pair')
  assert.deepEqual(ledger.witnesses(), [])
})

const rec = (id: string, persona: string, ts: number, over: Partial<RecordedRequestExchange>) =>
  ({
    exchangeId: id,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/',
    persona,
    status: 200,
    responseHeaders: JSON_HDR,
    responseJson: { ok: true },
    timestampMs: ts,
    ...over,
  }) satisfies RecordedRequestExchange
const SIB = '/api/projects/prj_8f3a2c91'
const witness = (tag: string, ownerTs: number, memberTs: number): LiveDynamicDenialWitness => ({
  kind: 'operation_denial',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: SIB,
  tenant: TENANT,
  ownerExchange: rec(`${tag}-owner`, 'owner', ownerTs, {
    pathAndQuery: SIB,
    responseJson: { name: 'p' },
  }),
  memberExchange: rec(`${tag}-member`, 'member', memberTs, {
    pathAndQuery: SIB,
    status: 403,
    responseJson: { error: 'forbidden' },
  }),
  memberAliveExchange: rec(`${tag}-alive`, 'member', memberTs + 1, {
    pathAndQuery: '/api/me',
    responseJson: { userId: 'u_member_7' },
  }),
  memberCustody: ['u_member_7'],
  attestedAuthHeaders: [],
  aliveSameGeneration: true,
})

test('premise resolution leads with the freshest valid pre-probe witness window', () => {
  const probe: IntraTenantRbacExchange = {
    exchangeId: 'probe',
    origin: ORIGIN,
    method: 'POST',
    path: `${SIB}/archive`,
    requestHeaders: JSON_HDR,
    requestBody: '{}',
    status: 200,
    responseJson: { ok: true },
    actorPersona: 'member',
    actorTenant: TENANT,
    actorRole: 'member',
  }
  const resolve = (witnesses: readonly LiveDynamicDenialWitness[]) =>
    resolveLiveDynamicRolePremise({
      probe,
      probeReq: decodeProtocolRequest({
        origin: ORIGIN,
        method: probe.method,
        path: probe.path,
        headers: JSON_HDR,
        body: probe.requestBody,
      }),
      allExchanges: [probe],
      witnesses,
      roleOf: p =>
        p === 'owner'
          ? { role: 'owner', roleRank: 3, tenant: TENANT }
          : p === 'member'
            ? { role: 'member', roleRank: 1, tenant: TENANT }
            : undefined,
      probeRank: 1,
      sameOriginExchanges: noSameOriginHops,
      tenant: TENANT,
    })
  for (const ws of [
    [witness('stale', 10, 12), witness('fresh', 30, 32)],
    [witness('fresh', 30, 32), witness('stale', 10, 12)],
  ]) {
    const out = resolve(ws)
    assert.equal(out.premise?.kind, 'dynamic_sibling_denial')
    assert.equal(
      out.premise?.kind === 'dynamic_sibling_denial' && out.premise.ownerSibId,
      'fresh-owner',
    )
  }
})

test('prove hint: the id-free `window mutation` reason names the witness->probe re-witness', () => {
  const path = '/api/flags/flg_1'
  const probe: RecordedProveExchange = {
    exchangeId: 'p1',
    seq: 1,
    origin: ORIGIN,
    method: 'PATCH',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: JSON_HDR,
    rawRequestBody: undefined,
    requestHeaders: JSON_HDR,
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: JSON_HDR,
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'member',
    actorTenant: TENANT,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
  }
  const note = interveningExchangeNote(
    'intervening_role_mutation',
    { windowMutation: true },
    [probe],
    probe,
  )
  assert.match(note, /^ rewitness_denial_window: /)
  assert.match(note, /owner sibling -> member sibling -> probe/)
  assert.equal(
    interveningExchangeNote('public_operation_veto', { windowMutation: true }, [probe], probe),
    '',
  )
  assert.equal(
    interveningExchangeNote(
      'intervening_role_mutation',
      { citations: { exchangeIds: ['zz9'], role: 'intervening' } },
      [probe],
      probe,
    ),
    ' intervening_exchange=zz9',
  )
})

/**
 * Distilled v9 Gate-2: the live role-denial ledger retains every re-witness window (append-only history) instead of
 * overwriting a pair in place with the latest host `seq`, and the prove host feeds the premise resolver only witnesses
 * strictly before its probe in host fact-log order (`witnessesBeforeProbe`), freshest first. So a stale recon pair is
 * still superseded by a fresh pre-probe re-witness (the v8 fix), AND post-probe parallel traffic on the sibling route
 * never clobbers the valid pre-probe witness (the v8 regression: `denial_witness_not_before_probe`). Refutation stays
 * fail-closed over the whole history.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import {
  LIVE_DENIAL_LEDGER_PAIRS_RECORDED,
  LiveRoleDenialLedger,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { resolveProbeLivePremise } from '../src/server/verify/coding-prove/prove-rbac-cutover-wiring.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  witnessesBeforeProbe,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'

const ORIGIN = 'http://127.0.0.1:4311'
const TENANT = 'org-a'
const JSON_HDR = { 'content-type': 'application/json' }
const COOKIE = { owner: 'sid=hist-owner', member: 'sid=hist-member' } as const
type Who = keyof typeof COOKIE
const PROBE_SEQ = 40

let n = 0
const hop = (
  who: Who,
  status: number,
  seq: number,
  over: Partial<SequentialDenialExchange> = {},
): SequentialDenialExchange => ({
  exchangeId: `hist_${who}_${seq}_${(n += 1)}`,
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
/** Host fact-log order of every recorded hop (ledger snapshots carry it as `timestampMs`) plus the probe's. */
const factLogOf =
  (ws: readonly LiveDynamicDenialWitness[], probeId: string, probeSeq: number | null) =>
  (id: string): number | null => {
    if (id === probeId) return probeSeq
    for (const w of ws)
      for (const ex of [w.ownerExchange, w.memberExchange])
        if (ex.exchangeId === id) return ex.timestampMs
    return null
  }
const windowsOf = (ws: readonly LiveDynamicDenialWitness[]) =>
  ws.map(w => [w.ownerExchange.timestampMs, w.memberExchange.timestampMs])
/** The prove host's ranking (`resolveLiveDynamicRolePremise`): the window opening latest leads. */
const freshest = (ws: readonly LiveDynamicDenialWitness[]) =>
  ws.toSorted(
    (a, b) =>
      Math.min(b.ownerExchange.timestampMs, b.memberExchange.timestampMs) -
      Math.min(a.ownerExchange.timestampMs, a.memberExchange.timestampMs),
  )[0]

test('ledger: recon 10/12 -> write 20 -> re-witness 30/32 -> probe 40 -> post-probe 50/52 keeps 30/32', () => {
  const counts = new Map<string, number>()
  const ledger = ledgerOf(counts)
  for (const h of [hop('owner', 200, 10), hop('member', 403, 12)]) recordSequential(ledger, h)
  recordSequential(
    ledger,
    hop('owner', 200, 20, { method: 'POST', pathAndQuery: '/api/orgs/org-a/roles' }),
  )
  const [o30, m32] = [hop('owner', 200, 30), hop('member', 403, 32)]
  for (const h of [o30, m32]) recordSequential(ledger, h)
  // Parallel worker traffic on the sibling route AFTER the probe (seq 40).
  for (const h of [hop('owner', 200, 50), hop('member', 403, 52)]) recordSequential(ledger, h)

  const ws = ledger.witnesses()
  // Nothing is overwritten in place: every window the ledger paired is still recorded verbatim.
  assert.deepEqual(windowsOf(ws), [
    [10, 12],
    [30, 12],
    [30, 32],
    [50, 32],
    [50, 52],
  ])
  const before = witnessesBeforeProbe(ws, 'probe', factLogOf(ws, 'probe', PROBE_SEQ))
  assert.deepEqual(windowsOf(before), [
    [10, 12],
    [30, 12],
    [30, 32],
  ])
  const pick = freshest(before)!
  assert.equal(pick.ownerExchange.exchangeId, o30.exchangeId)
  assert.equal(pick.memberExchange.exchangeId, m32.exchangeId)
  // One pair identity: `pairs()` reports its latest re-witness; re-witnesses are not new pairs.
  assert.equal(ledger.pairsRecorded, 1)
  assert.equal(counts.get(LIVE_DENIAL_LEDGER_PAIRS_RECORDED), 1)
})

test('witnessesBeforeProbe: unsequenced witness hops never pass a sequenced probe; an unsequenced probe keeps all', () => {
  const ledger = ledgerOf()
  for (const h of [hop('owner', 200, 30), hop('member', 403, 32)]) recordSequential(ledger, h)
  const ws = ledger.witnesses()
  assert.equal(ws.length, 1)
  assert.deepEqual(
    witnessesBeforeProbe(ws, 'probe', id => (id === 'probe' ? 40 : null)),
    [],
  )
  assert.equal(witnessesBeforeProbe(ws, 'probe', factLogOf(ws, 'probe', null)), ws)
  // Strict order: a witness hop at the probe's own seq (or later) is not "before".
  assert.deepEqual(witnessesBeforeProbe(ws, 'probe', factLogOf(ws, 'probe', 32)), [])
  assert.equal(witnessesBeforeProbe(ws, 'probe', factLogOf(ws, 'probe', 33)).length, 1)
})

// ---------------------------------------------------------------------------------------------------------------------
// Prove-host wiring: `resolveProbeLivePremise` filters by the probe's fact-log order before ranking.
// ---------------------------------------------------------------------------------------------------------------------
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
const probe: RecordedProveExchange = {
  exchangeId: 'probe',
  seq: 1,
  origin: ORIGIN,
  method: 'POST',
  path: `${SIB}/archive`,
  pathAndQuery: `${SIB}/archive`,
  query: {},
  rawRequestUrl: `${ORIGIN}${SIB}/archive`,
  rawRequestHeaders: JSON_HDR,
  rawRequestBody: '{}',
  requestHeaders: JSON_HDR,
  requestBody: '{}',
  requestJson: {},
  status: 200,
  responseHeaders: JSON_HDR,
  responseBody: '{"ok":true}',
  responseJson: { ok: true },
  actorPersona: 'member',
  actorTenant: TENANT,
  actorRole: 'member',
  credentialFingerprint: null,
  usedHandles: [],
}
const resolveAt = (ws: readonly LiveDynamicDenialWitness[], probeSeq: number | null) =>
  resolveProbeLivePremise(
    probe,
    [probe],
    { witnesses: ws, sameOriginExchanges: noSameOriginHops },
    TENANT,
    {
      personaInfoOf: p => ({ tenant: TENANT, role: p }),
      factLogSeqOf: factLogOf(ws, probe.exchangeId, probeSeq),
    },
    (p, than) => p === 'owner' && than === 'member',
  )
const ownerSibOf = (out: ReturnType<typeof resolveAt>) =>
  out.premise?.kind === 'dynamic_sibling_denial' ? out.premise.ownerSibId : null

test('prove host: stale 10/12 + fresh pre-probe 30/32 + post-probe 50/52 -> selects 30/32 (any ledger order)', () => {
  const [stale, fresh, post] = [
    witness('stale', 10, 12),
    witness('fresh', 30, 32),
    witness('post', 50, 52),
  ]
  for (const ws of [
    [stale, fresh, post],
    [post, fresh, stale],
    [fresh, post, stale],
  ]) {
    const out = resolveAt(ws, PROBE_SEQ)
    assert.equal(out.unresolved, null)
    assert.equal(ownerSibOf(out), 'fresh-owner')
    assert.ok(
      out.injectedExchanges.every(e => e.timestampMs < PROBE_SEQ),
      'every injected witness precedes the probe (zero denial_witness_not_before_probe)',
    )
  }
  // v8 behaviour preserved with no post-probe traffic: the fresh re-witness supersedes the stale recon pair.
  assert.equal(ownerSibOf(resolveAt([stale, fresh], PROBE_SEQ)), 'fresh-owner')
  // A probe after every window ranks the freshest overall; a probe before every window has no witness at all.
  assert.equal(ownerSibOf(resolveAt([stale, fresh, post], 60)), 'post-owner')
  assert.equal(resolveAt([stale, fresh, post], 5).unresolved, 'no_denial_witnesses')
  // A witness straddling the probe (owner before, member after) is never "before".
  assert.equal(
    ownerSibOf(resolveAt([stale, witness('straddle', 35, 45)], PROBE_SEQ)),
    'stale-owner',
  )
})

// ---------------------------------------------------------------------------------------------------------------------
// Refutation stays fail-closed across the whole history.
// ---------------------------------------------------------------------------------------------------------------------
const post = (who: Who, status: number, seq: number) =>
  hop(who, status, seq, {
    method: 'POST',
    pathAndQuery: '/api/orgs/org-a/api-keys/rotate',
    requestBody: JSON.stringify({ label: 'primary' }),
    responseBody: JSON.stringify(
      status === 200 ? { keys: [{ id: 'k2', label: 'p' }] } : { error: 'x' },
    ),
  })

test('refutation: a later refuting observation retires every retained pre-probe window (antiForgeryAdmitted)', () => {
  const ledger = ledgerOf()
  for (const h of [post('owner', 200, 10), post('member', 403, 12)]) recordSequential(ledger, h)
  for (const h of [post('owner', 200, 30), post('member', 403, 32)]) recordSequential(ledger, h)
  assert.equal(ledger.pairsRecorded, 1, 'TP baseline: the unsafe-method pair is admitted')
  assert.equal(ledger.witnesses().length, 3, 'history: 10/12, 30/12, 30/32')
  // Refuting: the member's own non-denied 2xx on the same request, even one recorded AFTER the probe.
  recordSequential(ledger, post('member', 200, 50))
  assert.equal(ledger.pairsRecorded, 0)
  assert.deepEqual(ledger.witnesses(), [], 'no retained window survives a refutation')
  for (const h of [post('owner', 200, 60), post('member', 403, 62)]) recordSequential(ledger, h)
  assert.equal(ledger.pairsRecorded, 0, 'a fresh re-witness never resurrects a refuted pair')
  assert.deepEqual(ledger.witnesses(), [])
})

test('refutation: an owner denied under the member carriage refutes the carriage-tracking pair across history', () => {
  const ledger = ledgerOf()
  const csrf = (who: Who, status: number, seq: number, token: boolean) =>
    hop(who, status, seq, {
      method: 'POST',
      pathAndQuery: '/api/orgs/org-a/invite',
      requestHeaders: {
        accept: 'application/json',
        cookie: COOKIE[who],
        ...(token ? { 'x-csrf-token': `t-${who}` } : {}),
      },
      requestBody: '{}',
      responseBody: JSON.stringify(status === 200 ? { invited: [{ id: 'i1' }] } : { error: 'x' }),
    })
  // The member omits the carrier the owner sent: unexplained gap, fail closed (never admitted, at any window).
  for (const h of [csrf('owner', 200, 10, true), csrf('member', 403, 12, false)])
    recordSequential(ledger, h)
  for (const h of [csrf('owner', 200, 30, true), csrf('member', 403, 32, false)])
    recordSequential(ledger, h)
  assert.equal(ledger.pairsRecorded, 0)
  assert.deepEqual(ledger.witnesses(), [])
  // The owner sent WITHOUT the carrier gets the same denial: the denial tracks the carriage, not the role.
  recordSequential(ledger, csrf('owner', 403, 34, false))
  assert.equal(ledger.pairsRecorded, 0)
  assert.deepEqual(ledger.witnesses(), [])
})

test('soft candidates keep their pre-probe window when a post-probe re-witness of the same shape lands', () => {
  const ledger = ledgerOf()
  const soft = (who: Who, path: string, seq: number) =>
    hop(who, 200, seq, {
      pathAndQuery: path,
      responseBody: JSON.stringify(
        who === 'owner' ? { id: 'p_1', title: 'seed' } : { notice: 'n', ref: `r-${seq}` },
      ),
    })
  for (const [p, s] of [
    ['/api/teams/t_9', 10],
    ['/api/projects/p_1', 20],
    ['/api/projects/p_1', 50],
  ] as const) {
    recordSequential(ledger, soft('owner', p, s))
    recordSequential(ledger, soft('member', p, s + 2))
  }
  // Owner-oriented soft witnesses on the re-witnessed request (both orientations are emitted; rank decides downstream).
  const onProject = ledger
    .witnesses()
    .filter(
      w =>
        w.softCorroboration &&
        w.pathAndQuery === '/api/projects/p_1' &&
        w.ownerExchange.persona === 'owner',
    )
  assert.deepEqual(windowsOf(onProject), [
    [20, 22],
    [50, 22],
    [50, 52],
  ])
  const before = witnessesBeforeProbe(onProject, 'probe', factLogOf(onProject, 'probe', PROBE_SEQ))
  assert.deepEqual(windowsOf(before), [[20, 22]])
})

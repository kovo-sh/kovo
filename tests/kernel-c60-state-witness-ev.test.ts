/**
 * C60 1-file slice: `state-witness.ts` reads host order and request bodies only through EvidenceView custody (QA cycle
 * 135199366 P1 `:533`). A denied -> granted flip window, a regrant and another principal's write are judged in host
 * custody order: an equal-timestamp, unstamped or straddling hop (sent before, completed after) never credits and
 * never lifts a veto, and another principal's write vetoes whatever its status. A post-mutation readback must
 * provably follow the terminal. Request bodies decode from wire text: a repeated JSON key or a lossy pre-parsed record
 * is unread (fail closed). Each rejecting case has a clean twin that still binds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  isDistinctCrossRouteExportReadback,
  selectVerifiedPostMutationReadback,
} from '../src/server/kernel/invariants/state-witness.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

type Step = HydratableEntry['step'] & { requestBody?: string }
const entry = (
  exchangeId: string,
  timestampMs: number,
  s: Partial<Step> & { method: string; pathAndQuery: string },
  extra: Partial<HydratableEntry> = {},
): HydratableEntry => {
  const step: Step = {
    arm: 'control',
    status: 200,
    requestHeaders: {},
    actor: { handle: 'mallory', role: 'member', tenant: 'org_a' },
    ...s,
  }
  return { exchangeId, timestampMs, origin: 'http://app.test', step, ...extra }
}
const term = entry('term', 100, {
  arm: 'probe',
  method: 'PATCH',
  pathAndQuery: '/api/v1/orgs/org_b/projects/prj_58213/settings',
  body: '{"ok":true}',
})
const select = (rb: HydratableEntry, t: HydratableEntry, extra: HydratableEntry[], cross = false) =>
  selectVerifiedPostMutationReadback(
    [rb.exchangeId],
    t,
    new Map([t, rb, ...extra].map(e => [e.exchangeId, e] as const)),
    cross,
    () => false,
    () => true,
    () => false,
  ).postMutRb?.exchangeId ?? null

describe('@kernel C60 :533 denied -> granted flip window in host custody order', () => {
  const activity = (id: string, ts: number, status = 200, extra: Partial<HydratableEntry> = {}) =>
    entry(
      id,
      ts,
      { method: 'GET', pathAndQuery: '/api/v1/activity', body: '{"events":[]}', status },
      extra,
    )
  const rb = activity('rb', 200)
  const denied = activity('pre', 50, 403)
  const grant = entry(
    'grant',
    70,
    { arm: 'probe', method: 'PATCH', pathAndQuery: '/api/v1/members/usr_7', body: '{}' },
    { emittedCapabilities: ['cap:elevated'] },
  )
  const lift = {
    ...grant,
    exchangeId: 'lift',
    timestampMs: 60,
    step: { ...grant.step, status: 403 },
  }
  const use = entry(
    'use',
    80,
    { method: 'POST', pathAndQuery: '/api/v1/keys' },
    { consumedCapabilities: ['cap:elevated'] },
  )
  const chain = [denied, lift, grant, use]
  const foreign = (ts: number, status = 200, extra: Partial<HydratableEntry> = {}) =>
    entry(
      'other',
      ts,
      { method: 'POST', pathAndQuery: '/api/v1/grants', status, actor: { handle: 'owner_b' } },
      { actorPersona: 'owner_b', ...extra },
    )

  it('clean twin: the flip binds; a foreign write provably outside the window keeps it', () => {
    assert.equal(select(rb, term, chain), 'rb')
    assert.equal(select(rb, term, [...chain, foreign(40)]), 'rb', 'foreign write before the denial')
    assert.equal(
      select(rb, term, [...chain, foreign(300)]),
      'rb',
      'foreign write after the readback',
    )
    const seqd = [denied, lift, grant, use, term, rb].map((e, i) => ({ ...e, seq: i + 1 }))
    assert.equal(select(seqd[5]!, seqd[4]!, seqd.slice(0, 4)), 'rb', 'consistent host order')
  })

  it("another principal's non-2xx write inside the window still vetoes the flip", () => {
    for (const status of [302, 303, 500])
      assert.equal(select(rb, term, [...chain, foreign(90, status)]), null, `status ${status}`)
  })

  it('an equal-timestamp foreign write or regrant never lifts the veto', () => {
    assert.equal(select(rb, term, [...chain, foreign(50)]), null, 'foreign write at the denial')
    assert.equal(select(rb, term, [...chain, foreign(200)]), null, 'foreign write at the readback')
    assert.equal(
      select(rb, term, [...chain, activity('regrant', 50)]),
      null,
      'regrant at the denial',
    )
  })

  it('a foreign write sent before the denial but completed after it (straddling) vetoes', () => {
    const d = { ...denied, seq: 5 }
    assert.equal(select(rb, term, [d, lift, grant, use, foreign(40, 200, { seq: 6 })]), null)
    assert.equal(
      select(rb, term, [d, lift, grant, use, foreign(40, 200, { seq: 4 })]),
      'rb',
      'clean twin: the foreign write completed before the denial',
    )
  })

  it('a regrant sent before the terminal but completed after it (straddling) keeps the veto', () => {
    const [t, r] = [
      { ...term, seq: 10 },
      { ...rb, seq: 12 },
    ]
    // A distinct body: an identical one is a zero-delta baseline that rejects on its own.
    const regrant = (seq: number, ts = 90) =>
      entry(
        'regrant',
        ts,
        { method: 'GET', pathAndQuery: '/api/v1/activity', body: '{"events":[{"kind":"login"}]}' },
        { seq },
      )
    assert.equal(select(r, t, [...chain, regrant(11)]), null, 'straddles the terminal')
    assert.equal(select(r, t, [...chain, regrant(9)]), null, 'inside the window')
    assert.equal(select(r, t, [...chain, regrant(11, 150)]), 'rb', 'clean twin: after the terminal')
  })

  it('a boundary lift straddling the denial credits nothing', () => {
    const d = { ...denied, seq: 5 }
    assert.equal(select(rb, term, [d, lift, { ...grant, seq: 4 }, use]), null)
    assert.equal(select(rb, term, [d, lift, { ...grant, seq: 6 }, use]), 'rb', 'clean twin')
  })
})

describe('@kernel C60 post-mutation readback provably follows the terminal', () => {
  const obj = '/api/v1/orgs/org_b/projects/prj_58213'
  const t = entry('term', 100, { arm: 'probe', method: 'PATCH', pathAndQuery: obj, body: '{}' })
  const read = (ts: number, extra: Partial<HydratableEntry> = {}) =>
    entry(
      'rb',
      ts,
      { method: 'GET', pathAndQuery: obj, body: '{"id":"prj_58213","v":"b"}' },
      { evidenceRole: 'post_chain_readback', ...extra },
    )
  const pre = entry('pre', 50, { method: 'GET', pathAndQuery: obj, body: '{"id":"prj_58213"}' })

  it('rejects a readback sent with the terminal or completing before it', () => {
    assert.equal(select(read(200), t, [pre], true), 'rb', 'clean twin')
    assert.equal(select(read(100), t, [pre], true), null, 'equal timestamp, no host order')
    const seqT = { ...t, seq: 2 }
    assert.equal(select(read(200, { seq: 1 }), seqT, [pre], true), null, 'completed before')
    assert.equal(select(read(100, { seq: 3 }), seqT, [pre], true), 'rb', 'host order breaks a tie')
  })
})

describe('@kernel C60 request bodies decode from wire text (lossless)', () => {
  const recTerm = (s: Partial<Step>) =>
    entry('term', 100, {
      arm: 'probe',
      method: 'POST',
      pathAndQuery: '/api/v1/records',
      body: '{"ok":true}',
      ...s,
    })
  const json = { id: 'rec_41', state: 'done' }
  const rb = entry('rb', 200, {
    method: 'POST',
    pathAndQuery: '/api/v1/records',
    requestJson: { op: 'get', id: 'rec_41' },
    body: JSON.stringify(json),
    json,
  })

  it('a terminal body repeating a key, or a lossy pre-parsed record, never binds a readback', () => {
    assert.equal(select(rb, recTerm({ requestJson: json }), [], true), 'rb', 'clean twin')
    assert.equal(
      select(rb, recTerm({ requestBody: '{"id":"rec_41","state":"done"}' }), [], true),
      'rb',
      'clean twin: raw wire text',
    )
    const dup = '{"id":"rec_99","state":"done","id":"rec_41"}'
    assert.equal(select(rb, recTerm({ requestBody: dup, requestJson: json }), [], true), null)
    const lossy = { ...json, n: 2 ** 60 }
    assert.equal(select(rb, recTerm({ requestJson: lossy }), [], true), null, 'unsafe integer')
  })

  it('an unread export-readback body keeps the undeclared-hop veto', () => {
    const t = entry('t', 100, { method: 'PATCH', pathAndQuery: '/api/v1/projects/prj_1' })
    const exp = (requestBody: string) =>
      entry('rb', 200, { method: 'POST', pathAndQuery: '/api/v1/exports', requestBody })
    const q = (op: string) => `"query":"${op} { exportCsv }"`
    assert.equal(isDistinctCrossRouteExportReadback(exp(`{${q('mutation')}}`), t), false, 'write')
    assert.equal(isDistinctCrossRouteExportReadback(exp(`{${q('query')}}`), t), true, 'read')
    assert.equal(
      isDistinctCrossRouteExportReadback(exp(`{${q('query')},${q('mutation')}}`), t),
      true,
      'a repeated key hides which operation ran',
    )
  })
})

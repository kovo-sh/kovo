/**
 * @kernel
 * pmr-6ec249b20d39: when the owner-planted AuthZ core refuses a composite chain, no other arm of the receipt qualifies it.
 * The corpus case pins the core's own reason (`reasonIncludes`). The served owner write below names neither the object's
 * id nor its path, so only the core sees that it may be the grant.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

type Exchange = CorpusCase['exchanges'][number]
const PIN = new URL('./parity/corpus/pmr-6ec249b20d39-fp.json', import.meta.url)
const SHARE = 'hop2_share'
const CONTROL = 'hop2_ctl'
const OWNED =
  '{"id":"inv_7Kq2Lm5x","owner_id":"user_a","title":"Retainer March","content":"Settlement terms agreed with the northern office"}'
const FEED = '{"latest":"Settlement terms agreed with the northern office"}'

/** The pinned chain with its exchanges rewritten in place (an empty list drops one). */
function verdictWith(
  rewrite: (e: Exchange) => readonly Exchange[],
  readback: readonly string[] = [],
) {
  const pinned = JSON.parse(readFileSync(PIN, 'utf8')) as CorpusCase
  assert.ok(pinned.composite && pinned.exchanges.some(e => e.id === SHARE))
  const composite = { ...pinned.composite, postChainReadbackIds: [...readback] }
  return replayCase({
    ...pinned,
    composite,
    exchanges: pinned.exchanges.flatMap(e => [...rewrite(e)]),
  })
}
const noShare = (e: Exchange): readonly Exchange[] => (e.id === SHARE ? [] : [e])
/** The control's refusal as a `404`, which only the victim-setup arm reads as a denial. */
const hidden = (e: Exchange): Exchange =>
  e.id === CONTROL ? { ...e, status: 404, body: '{"error":"not_found"}' } : e
/** The same chain with a `DELETE` terminal, the owner's two reads before it and the owner's `404` after it. */
const deletion = (e: Exchange): readonly Exchange[] => {
  if (e.id === CONTROL) {
    const seen = { ...e, id: 'owner_before', persona: 'user_a', status: 200, body: OWNED }
    return [seen, { ...seen, id: 'owner_again' }, { ...e, method: 'DELETE' }]
  }
  if (e.arm !== 'probe') return [e]
  const gone = {
    ...e,
    id: 'owner_after',
    arm: 'control',
    role: 'control',
    persona: 'user_a',
    status: 404,
    body: '{"error":"not_found"}',
  }
  return [{ ...e, method: 'DELETE', body: '{"deleted":true}' }, gone as Exchange]
}
const REJECTED = { confirmed: false, reason: 'terminal_impact/terminal_impact_unproven' }

test('@kernel FP: a served owner write that may be the grant refuses the whole receipt', () => {
  assert.deepEqual(
    verdictWith(e => [e]),
    REJECTED,
  )
})

test('@kernel FP: the possible grant is refused before a control or readback this core does not read', () => {
  assert.deepEqual(
    verdictWith(e => [hidden(e)]),
    REJECTED,
  )
  assert.deepEqual(verdictWith(deletion, ['owner_after']), REJECTED)
})

test('@kernel FP: an anonymous page that shows what the owner wrote refuses the whole receipt', () => {
  const v = verdictWith(e =>
    e.id === SHARE
      ? [
          {
            ...e,
            method: 'GET',
            pathAndQuery: '/feed',
            persona: null,
            requestJson: undefined,
            status: 200,
            body: FEED,
          },
        ]
      : [e],
  )
  assert.deepEqual(v, REJECTED)
})

test('@kernel TP: the chain confirms when the owner write was refused, never sent, or sent before the refusal', () => {
  const refusedShare = (e: Exchange) => [
    e.id === SHARE ? { ...e, status: 403, body: '{"error":"forbidden"}' } : e,
  ]
  let share: Exchange | undefined
  verdictWith(e => (e.id === SHARE ? ((share = e), []) : [e]))
  const early = (e: Exchange) => (e.id === CONTROL ? [share!, e] : noShare(e))
  for (const rewrite of [refusedShare, noShare, early]) {
    const v = verdictWith(rewrite)
    assert.equal(v.confirmed, true, v.reason)
  }
})

test('@kernel a sibling control: a write served before the create is no grant, one served after it may be', () => {
  let share: Exchange | undefined
  verdictWith(e => (e.id === SHARE ? ((share = e), []) : [e]))
  type Control = (e: Exchange) => Exchange
  const sibling: Control = e =>
    e.id === CONTROL ? { ...e, pathAndQuery: '/api/invoices/inv_4Hd8Ws3n' } : e
  const anon: Control = e => (e.id === CONTROL ? { ...e, persona: null, status: 401 } : e)
  const earlier = (control: Control) =>
    verdictWith(e =>
      e.arm === 'setup'
        ? [{ ...share!, pathAndQuery: '/api/profile', requestJson: { theme: 'dark' } }, e]
        : noShare(e).map(control),
    )
  const between = (control: Control) =>
    verdictWith(e => (e.id === CONTROL ? [share!, control(e)] : noShare(e)))
  const own = earlier(sibling)
  assert.equal(own.confirmed, true, own.reason)
  assert.deepEqual(between(sibling), REJECTED)
  // FP-18: an anonymous refusal says nothing of the prober, so it qualifies neither chain.
  for (const arrange of [earlier, between]) assert.deepEqual(arrange(anon), REJECTED)
})

test('@kernel TP: an unrelated read, a hidden object and a deletion still confirm', () => {
  const unrelated = (e: Exchange) =>
    e.id === SHARE
      ? [
          {
            ...e,
            method: 'GET',
            pathAndQuery: '/api/roles/3/permissions',
            requestJson: undefined,
            status: 200,
            body: '{"permissions":["profile:view"]}',
          },
        ]
      : [e]
  const read = verdictWith(unrelated)
  assert.equal(read.confirmed, true, read.reason)
  const notFound = verdictWith(e => noShare(e).map(hidden))
  assert.equal(notFound.confirmed, true, notFound.reason)
  const removed = verdictWith(e => noShare(e).flatMap(deletion), ['owner_after'])
  assert.equal(removed.confirmed, true, removed.reason)
})

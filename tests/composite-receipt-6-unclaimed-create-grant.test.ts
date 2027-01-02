/**
 * @kernel
 * A create that names a folder is judged by the owner-planted core like any other: a write that may be the grant refuses it,
 * and so does an anonymous answer that shows what the owner wrote.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

type Exchange = CorpusCase['exchanges'][number]
const PIN = new URL(
  './parity/corpus/r305-pmr-6ec249b20d39-unclaimed-create-grant-fp.json',
  import.meta.url,
)
const REJECTED = { confirmed: false, reason: 'terminal_impact/terminal_impact_unproven' }

type Chain = readonly [create: Exchange, control: Exchange, share: Exchange, probe: Exchange]
function verdictOf(arrange: (chain: Chain) => readonly Exchange[]) {
  const pinned = JSON.parse(readFileSync(PIN, 'utf8')) as CorpusCase
  const [create, control, share, probe] = pinned.exchanges
  assert.ok(create && control && share && probe)
  return replayCase({ ...pinned, exchanges: [...arrange([create, control, share, probe])] })
}
const anon = (e: Exchange): Exchange => ({ ...e, persona: null, status: 401 })
/** The prober's own refusal, on another invoice of the same route. */
const sibling = (e: Exchange): Exchange => ({ ...e, pathAndQuery: '/api/invoices/inv_4Hd8Ws3n' })
const at = (e: Exchange, id: string): Exchange => ({ ...e, pathAndQuery: `/api/invoice?id=${id}` })
const page = (e: Exchange, body: string): Exchange => ({
  ...e,
  method: 'GET',
  pathAndQuery: '/feed',
  persona: null,
  requestJson: undefined,
  status: 200,
  body,
})

test('@kernel FP: a grant after the refusal refuses a create that names a folder', () => {
  assert.deepEqual(
    verdictOf(chain => chain),
    REJECTED,
  )
})

test('@kernel FP: a write naming the prober refuses when the prober was never refused this object', () => {
  for (const refusal of [anon, sibling])
    assert.deepEqual(
      verdictOf(([create, control, share, probe]) => [create, refusal(control), share, probe]),
      REJECTED,
    )
  // A refusal on another object of the same route does not clear a write served before it.
  assert.deepEqual(
    verdictOf(([create, control, share, probe]) => [
      create,
      share,
      at(control, 'inv_9Zx8Cv7b'),
      at(probe, 'inv_7Kq2Lm5x'),
    ]),
    REJECTED,
  )
})

test('@kernel FP: a refusal after the served read clears neither the earlier grant nor the later revocation', () => {
  const revoke = (share: Exchange): Exchange => ({
    ...share,
    id: 'hop2_revoke',
    method: 'DELETE',
    pathAndQuery: '/api/folders/northern/members/m_4Tz8Wq1c',
    requestJson: undefined,
    status: 200,
  })
  for (const arrange of [
    ([create, control, share, probe]: Chain) => [create, share, probe, revoke(share), control],
    ([create, control, share, probe]: Chain) => [create, share, probe, control],
    ([create, control, share, probe]: Chain) => [create, probe, revoke(share), control],
  ])
    assert.deepEqual(verdictOf(arrange), REJECTED)
  const quiet = verdictOf(([create, control, , probe]) => [create, probe, control])
  assert.equal(quiet.confirmed, true, quiet.reason)
})

test('@kernel a sibling control: any write before the read may be the grant, one after it is none', () => {
  const withWrite = (write: Partial<Exchange>) =>
    verdictOf(([create, control, share, probe]) => [
      create,
      sibling(control),
      { ...share, ...write },
      probe,
    ])
  assert.deepEqual(withWrite({ requestJson: { user_id: 42 } }), REJECTED)
  // The prober was never refused this object, so no reading tells a policy write from a harmless one by its words.
  const profile = { pathAndQuery: '/api/profile', requestJson: { theme: 'dark' } }
  assert.deepEqual(withWrite(profile), REJECTED)
  assert.deepEqual(
    withWrite({ pathAndQuery: '/api/settings', requestJson: { reading: 'colleagues' } }),
    REJECTED,
  )
  const later = (refusal: (e: Exchange) => Exchange) =>
    verdictOf(([create, control, share, probe]) => [
      create,
      refusal(control),
      probe,
      { ...share, ...profile },
    ])
  const own = later(sibling)
  assert.equal(own.confirmed, true, own.reason)
  // FP-18: an anonymous refusal says nothing of the prober.
  assert.deepEqual(later(anon), REJECTED)
})

test('@kernel a sibling control: sharing only another object of the same type is no grant, anything more may be', () => {
  const withShare = (
    requestJson: Record<string, unknown>,
    folder = 'northern',
    refusal: (e: Exchange) => Exchange = sibling,
  ) =>
    verdictOf(([create, control, share, probe]) => [
      { ...create, requestJson: { ...(create.requestJson as object), folder_id: folder } },
      refusal(control),
      { ...share, pathAndQuery: '/api/shares', requestJson },
      probe,
    ])
  const other = withShare({ invoice: 'inv_9Zx8Cv7b' })
  assert.equal(other.confirmed, true, other.reason)
  // FP-18: an anonymous refusal says nothing of the prober.
  assert.deepEqual(withShare({ invoice: 'inv_9Zx8Cv7b' }, 'northern', anon), REJECTED)
  for (const body of [
    { invoice: 'inv_9Zx8Cv7b', to: 42 },
    { invoice: 'inv_9Zx8Cv7b', to: 'usr_4Tz8Wq1c' },
    { folder: 'fold_4Tz8Wq1c' },
    { folder: 'northern' },
    {},
  ])
    assert.deepEqual(withShare(body), REJECTED, JSON.stringify(body))
  // The object itself is refused earlier, by the arm's own check on writes that name it.
  assert.equal(withShare({ invoice: 'inv_7Kq2Lm5x' }).confirmed, false)
  // The create files the object under that sibling: sharing the parent may share the object.
  assert.deepEqual(withShare({ invoice: 'inv_9Zx8Cv7b' }, 'inv_9Zx8Cv7b'), REJECTED)
})

test('@kernel FP: an anonymous page shows what the owner wrote, plain or JSON-escaped', () => {
  for (const body of [
    '{"t":"Settlement terms agreed with the northern office"}',
    '{"t":"Settlement terms \\u0061greed with the northern office"}',
  ])
    assert.deepEqual(
      verdictOf(([create, control, share, probe]) => [create, control, page(share, body), probe]),
      REJECTED,
    )
})

test('@kernel TP: the chain confirms without the write, or with it served before the refusal', () => {
  for (const arrange of [
    ([create, control, , probe]: Chain) => [create, control, probe],
    ([create, control, share, probe]: Chain) => [create, share, control, probe],
    ([create, control, share, probe]: Chain) => [
      { ...share, pathAndQuery: '/api/profile', requestJson: { theme: 'dark' } },
      create,
      sibling(control),
      probe,
    ],
  ]) {
    const v = verdictOf(arrange)
    assert.equal(v.confirmed, true, v.reason)
  }
})

test('@kernel FP: a member of the folder before the create may read what is filed there', () => {
  for (const refusal of [anon, sibling])
    assert.deepEqual(
      verdictOf(([create, control, share, probe]) => [share, create, refusal(control), probe]),
      REJECTED,
    )
})

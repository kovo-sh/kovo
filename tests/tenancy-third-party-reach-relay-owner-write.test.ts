// @kernel
/**
 * R3-05 P0 kernel-r305-fix-p0-vary-and-1056800f36f0-p0-10c87e2c54: principal_a follows a code a fork A catalog read showed
 * through a plain read on fork C, is shown a team reference there, and principal_b then addresses the fork B record to that
 * team. The authorized read must stay vetoed (clean-twin Family BC `relayed_read` replays the class). Real `evaluateTenancyCanary`, no network.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { HostUniverseStamp } from '../src/server/kernel/support/tenancy-foreign-fork.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import {
  pinnedCase,
  pinnedLiveSignature,
  pinnedVerdict,
  pinSignature,
  variantOf,
} from './helpers/pinned-case-variant.ts'
import { mapTenancyExchanges } from './helpers/tenancy-exchange-map.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const PIN = 'r305-relay-owner-write-ce30f7346e6d-fp'
const TEAM = 'team_Hn5Vx2Kq8R'
const SLUG = 'greenfield-ops'
const SLUG_PIN = 'r305-review-relay-slug-member-name-10c87e2c54-fp'
const OTHER = 'team_Zz9Other4Wm'
const FORKS: Readonly<Record<string, string>> = { catalog: 'fork-a', lookup: 'fork-c' }
type Exchange = PinnedCorpusCase['exchanges'][number]
type Patches = Readonly<Record<string, (e: Exchange) => Partial<Exchange>>>

/** The pin with fork stamps (capsules record none) and each named exchange patched. */
const input = (
  patches: Patches = {},
  drop: readonly string[] = [],
  pin = PIN,
): TenancyCanaryInput =>
  mapTenancyExchanges(
    corpusTenancyInput(variantOf(pinnedCase(pin), drop, e => ({ ...e, ...patches[e.id]?.(e) }))),
    (x): TenancyCanaryExchange & HostUniverseStamp => ({
      ...x,
      stateUniverse: { kind: 'fork', forkId: FORKS[x.exchangeId ?? ''] ?? 'fork-b' },
    }),
  )
const confirms = (patches: Patches, drop?: readonly string[]): void => {
  const v = judgeRecordedGrants(input(patches, drop))
  assert.equal(v.confirmed, true, v.reason)
}
const vetoes = (patches: Patches): void => {
  const v = judgeRecordedGrants(input(patches))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant')
  assert.match(v.reason, /run-wide grant catalog/)
}
const addressedTo =
  (team: string | null) =>
  (e: Exchange): Partial<Exchange> => {
    const { team: _t, ...rest } = e.requestJson as Record<string, unknown>
    return { requestJson: team === null ? rest : { ...rest, team } }
  }
/** The record's response (the create and every read of it) with `extra` leaves. */
const answers =
  (extra: object) =>
  (e: Exchange): Partial<Exchange> => ({
    body: JSON.stringify({ ...(JSON.parse(e.body!) as object), ...extra }),
  })
const shows = (json: unknown) => (): Partial<Exchange> => ({ body: JSON.stringify(json) })
const STAMP = '2026-12-25T10:05:00.000Z'

describe('a value a foreign-fork read displayed reaches the owner side of the round', () => {
  it('the pin rejects with its signed signature', () => {
    const v = pinnedVerdict(pinnedCase(PIN))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
      assert.equal(pinnedLiveSignature(pinnedCase(PIN)), pinSignature(PIN).signature)
  })
  it('FP: an owner write naming a reference shown inside a longer string leaf, or as a whole one, vetoes', () => {
    vetoes({})
    vetoes({ lookup: shows({ team: TEAM }) })
    vetoes({ lookup: shows({ [TEAM]: {} }) })
  })
  it('FP: a letters-only team slug vetoes too', () => {
    vetoes({ lookup: shows({ note: 'see greenfield-ops' }), setup: addressedTo('greenfield-ops') })
  })
  it('FP: a reference only the owner create RESPONSE shows vetoes', () => {
    const shown = answers({ assignee: TEAM })
    vetoes({ setup: e => ({ ...addressedTo(null)(e), ...shown(e) }), prb: shown })
  })
  it('FP (review): a letters-only slug the relay shows only as a member name vetoes', () => {
    const lookup = shows({ teams: { [SLUG]: 'member' } }),
      shown = answers({ team: SLUG })
    vetoes({ lookup, setup: addressedTo(SLUG) })
    vetoes({ lookup, setup: e => ({ ...addressedTo(null)(e), ...shown(e) }), prb: shown })
    const keyed = answers({ teams: { [SLUG]: 'viewer' } })
    vetoes({
      lookup: shows({ note: `see ${SLUG}` }),
      setup: e => ({ ...addressedTo(null)(e), ...keyed(e) }),
      prb: keyed,
    })
  })
  it('FP (review): an owner write addressed through its Host header vetoes', () => {
    vetoes({
      setup: e => ({
        ...addressedTo(null)(e),
        requestHeaders: { ...e.requestHeaders, host: `${TEAM}.app.test` },
      }),
    })
  })
  it('FP (review): the member-name pin rejects with its signed signature and with fork stamps', () => {
    const v = pinnedVerdict(pinnedCase(SLUG_PIN))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
      assert.equal(pinnedLiveSignature(pinnedCase(SLUG_PIN)), pinSignature(SLUG_PIN).signature)
    const stamped = judgeRecordedGrants(input({}, [], SLUG_PIN))
    assert.equal(stamped.confirmed, false)
    assert.equal(stamped.rejectedBy, 'intervening_share_or_grant')
  })
  it('TP (review): schema member names both sides show, or the collection name, confirm', () => {
    const lookup = shows({ description: 'x', documents: [], createdAt: 'n' })
    confirms({ lookup, setup: addressedTo(null), prb: answers({ description: 'n' }) })
    confirms({
      lookup,
      setup: e => ({
        requestJson: { ...(addressedTo(null)(e).requestJson as object), description: 'n' },
      }),
    })
  })
  it('TP: a record addressed to another team, or to nobody, confirms', () => {
    confirms({ setup: addressedTo(OTHER) })
    confirms({ setup: addressedTo(null) })
  })
  it('TP: a clock hour, a short number or an app-wide header both sides show confirms', () => {
    const at = answers({ createdAt: '2026-12-25T10:41:09.512Z', version: 12 })
    const build = (e: Exchange): Partial<Exchange> => ({
      responseHeaders: { ...e.responseHeaders, 'x-app-build': 'bld_7Kq2Lm4xW9' },
    })
    confirms({
      lookup: e => ({ ...shows({ createdAt: STAMP, version: 12 })(), ...build(e) }),
      setup: e => ({ ...addressedTo(null)(e), ...at(e), ...build(e) }),
      prb: at,
      anon: build,
    })
  })
})

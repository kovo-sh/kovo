/**
 * Post-merge P0 kernel-r305-qa-207-leak6-c60-b31b3f62f10b-p0-081195345a (@kernel, tenancy HTML-anchored read). The owner's
 * created object was bound from the pages echoing its canary, and a second page of another object answered `207` / `208`
 * dropped out of that one-object count, so an ambiguous binding confirmed. The binder (`ownerPageObject`) was deleted
 * with the `tenancy_canary` kernel (e83000f4ac4), and an authenticated foreign read nobody was refused is now an open
 * policy. This pins that the reviewer's round stays unconfirmed on that path, whatever 2xx the competing page answers,
 * and that an anonymous probe of it, which the kernel still judges by itself, stays unconfirmed too.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { isAnonymousReadRound, judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CASE = 'r305-c60-s6g-html-anchor-cut-sidebar-page-fp'
/** The owner's page of the other object, echoing the canary in its sidebar. */
const COMPETING = 'readback_other'

const recorded = corpusTenancyInput(
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
  ) as PinnedCorpusCase,
)

/** The recorded round with its competing page complete (no mismatched length) under `status`. */
function round(status: number): TenancyCanaryInput {
  const transcript = recorded.transcript ?? []
  const page = transcript.find(x => x.exchangeId === COMPETING)
  assert.ok(page?.responseBody?.includes(recorded.victimCanary ?? '\u0000'), 'the page competes')
  return {
    ...recorded,
    transcript: transcript.map(x =>
      x.exchangeId === COMPETING
        ? { ...x, status, responseHeaders: { 'content-type': 'text/html; charset=utf-8' } }
        : x,
    ),
  }
}
const anonymous = (x: TenancyCanaryExchange): TenancyCanaryExchange => ({
  ...x,
  requestHeaders: {},
  actorPersona: null,
  actorTenant: null,
  actorRole: null,
  credentialFingerprint: null,
})

describe('@kernel P0 081195345a: a competing owner page never resolves to one object by its 2xx status', () => {
  for (const status of [200, 207, 208]) {
    it(`${status} competing page: the foreign read stays an open policy`, () => {
      const v = judgeRecordedTenancy(round(status))
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'effect_policy_open')
    })
    it(`${status} competing page: an anonymous read of it never confirms`, () => {
      const r = round(status)
      const input = {
        ...r,
        attackerBaselineExchange: undefined,
        probeExchange: anonymous(r.probeExchange),
      }
      assert.ok(isAnonymousReadRound(input))
      const v = judgeRecordedTenancy(input)
      assert.equal(v.confirmed, false)
      // A redirect create anchors nothing here: no owner page is ever read to bind its object.
      assert.equal(v.rejectedBy, 'victim_anchor_unverified')
    })
  }
})

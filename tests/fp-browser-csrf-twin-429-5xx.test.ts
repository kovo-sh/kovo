/**
 * `browser_csrf` unauthenticated twin status (c60-479a6577f7, pmr-d1f7bbdfac76, @kernel): a twin the server throttled
 * (`429`), timed out (`408`), saw closed by the client (`499`) or failed (`5xx`) is no proof that the state change needed
 * the victim's session; a `401` / `403` or login redirect still is.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_EA_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-ea-csrf-unanswered-twin-d1f7bbdfac76.mts'
import {
  evaluateBrowserCsrf,
  type BrowserCsrfInput,
} from '../src/server/kernel/oracles/browser-csrf.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly input: BrowserCsrfInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const pinsOf = (id: string): Pin[] => {
  const file = new URL(`./parity/corpus/${id}.json`, import.meta.url)
  return (JSON.parse(readFileSync(file, 'utf8')) as { browserCsrfPins: Pin[] }).browserCsrfPins
}
const pins = pinsOf('v007-fp-browser-csrf-twin-status-fp')
const abortedPins = pinsOf('v007-fp-browser-csrf-twin-408-499-fp')
const twinStatus = (p: Pin): number | undefined => p.input.unauthTwin?.crossSiteRequest.status

/** The confirming 401 round with only the twin's status replaced. */
function withTwinStatus(status: unknown): BrowserCsrfInput {
  const base = pins.find(p => twinStatus(p) === 401)
  assert.ok(base?.input.unauthTwin, '401 twin pin missing')
  const twin = base.input.unauthTwin
  const crossSiteRequest = { ...twin.crossSiteRequest, status: status as number }
  return { ...base.input, unauthTwin: { ...twin, crossSiteRequest } }
}

describe('browser_csrf unauthenticated twin status (@kernel)', () => {
  it('pins both sides of the boundary', () => {
    const statuses = (from: Pin[], side: Pin['side']) =>
      from.filter(p => p.side === side).map(twinStatus)
    assert.deepEqual(statuses(pins, 'tp'), [401, 403, 302])
    assert.deepEqual(statuses(pins, 'fp'), [429, 500, 502, 503])
    assert.deepEqual(statuses(abortedPins, 'tp'), [401, 403])
    assert.deepEqual(statuses(abortedPins, 'fp'), [408, 499])
  })

  for (const p of [...pins, ...abortedPins]) {
    it(`${p.id} ${p.side === 'tp' ? 'confirms' : 'rejects'}`, () => {
      const v = evaluateBrowserCsrf(p.input)
      assert.deepEqual({ confirmed: v.confirmed, reasonCode: v.reasonCode }, p.expected, v.reason)
    })
  }

  // 404 hides the object, 422 rejects the sessionless form and a 2xx serves a login page: each time the server finished
  // the identical request and left the state alone, while a safe public endpoint would have applied it.
  for (const status of [401, 403, 404, 422, 200, 204]) {
    it(`TP twin: an unauthenticated request the server answered with ${status} confirms`, () => {
      assert.equal(evaluateBrowserCsrf(withTwinStatus(status)).confirmed, true)
    })
  }

  for (const status of [
    408,
    499,
    429,
    500,
    502,
    503,
    504,
    599,
    0,
    100,
    Number.NaN,
    null,
    undefined,
    '401',
  ]) {
    it(`twin status ${JSON.stringify(status) ?? 'undefined'} (${typeof status}) fails closed`, () => {
      const v = evaluateBrowserCsrf(withTwinStatus(status))
      assert.deepEqual(
        [v.confirmed, v.reasonCode],
        [false, 'browser_csrf_unauth_twin_invalid'],
        v.reason,
      )
    })
  }

  it('every Family EA variant applies to every confirming corpus round and rejects as an invalid twin', () => {
    const family = CLEAN_TWIN_MUTATORS.filter(
      m => mutatorCategoryOf(m.name) === 'r305_ea_csrf_unanswered_twin',
    )
    const { browserCsrf } = loadAllCorpusSeeds()
    assert.equal(family.length, R305_EA_VARIANTS.leaveCsrfTwinUnanswered.length)
    assert.ok(browserCsrf.length > 0)
    for (const m of family)
      for (const { fixture, subject } of browserCsrf) {
        const r = m.mutate(subject)
        assert.ok(r.applied, `${m.variant} applied to ${fixture}`)
        assert.deepEqual(
          evaluateFuzzSubject(r.mutated),
          { confirmed: false, rejectedBy: 'browser_csrf_unauth_twin_invalid' },
          `${m.variant} on ${fixture}`,
        )
      }
  })
})

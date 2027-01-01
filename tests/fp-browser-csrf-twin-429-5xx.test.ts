/**
 * `browser_csrf` unauthenticated twin status (c60-479a6577f7, @kernel): a twin the server throttled (`429`) or failed
 * (`5xx`) is no proof that the state change needed the victim's session; a `401` / `403` or login redirect still is.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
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
const CASE = new URL('./parity/corpus/v007-fp-browser-csrf-twin-status-fp.json', import.meta.url)
const pins = (JSON.parse(readFileSync(CASE, 'utf8')) as { browserCsrfPins: Pin[] }).browserCsrfPins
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
    const statuses = (side: Pin['side']) => pins.filter(p => p.side === side).map(twinStatus)
    assert.deepEqual(statuses('tp'), [401, 403, 302])
    assert.deepEqual(statuses('fp'), [429, 500, 502, 503])
  })

  for (const p of pins) {
    it(`${p.id} ${p.side === 'tp' ? 'confirms' : 'rejects'}`, () => {
      const v = evaluateBrowserCsrf(p.input)
      assert.deepEqual({ confirmed: v.confirmed, reasonCode: v.reasonCode }, p.expected, v.reason)
    })
  }

  for (const status of [401, 403]) {
    it(`TP twin: a genuine ${status} refusal of the unauthenticated request confirms`, () => {
      assert.equal(evaluateBrowserCsrf(withTwinStatus(status)).confirmed, true)
    })
  }

  for (const status of [429, 500, 502, 503, 504, 599, 0, 100, Number.NaN, null, undefined, '401']) {
    it(`twin status ${JSON.stringify(status) ?? 'undefined'} (${typeof status}) fails closed`, () => {
      const v = evaluateBrowserCsrf(withTwinStatus(status))
      assert.deepEqual(
        [v.confirmed, v.reasonCode],
        [false, 'browser_csrf_unauth_twin_invalid'],
        v.reason,
      )
    })
  }
})

/**
 * CSO-GAP1 `browser_csrf` oracle (<5s, no Chromium) (@kernel):
 *   - `kernel/oracles/browser-csrf.ts` replays every pin of every corpus case carrying `browserCsrfPins`
 *     (auto-discovered: a new matrix case is one new corpus file, never an edit here);
 *   - each matrix case is a rejecting FP with confirming mutating and top-level `GET` twins, and the clean-twin /
 *     forgery matrix stays covered (a deleted pin fails the coverage check below);
 *   - single-field mutations of every confirming twin never confirm (no gate is vacuous on the confirming path).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateBrowserCsrf,
  type BrowserCsrfInput,
} from '../src/server/kernel/oracles/browser-csrf.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: string
  readonly input: BrowserCsrfInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface MatrixCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly browserCsrfPins?: readonly Pin[]
}

const CORPUS = new URL('./parity/corpus/', import.meta.url)
const CASES: MatrixCase[] = readdirSync(CORPUS)
  .filter(f => f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as MatrixCase)
  .filter(c => c.browserCsrfPins !== undefined)

const FILE = 'src/server/kernel/oracles/browser-csrf.ts'
const pins = CASES.flatMap(c => c.browserCsrfPins ?? [])
const clone = (v: BrowserCsrfInput): Record<string, any> => JSON.parse(JSON.stringify(v))

describe('CSO-GAP1 browser CSRF corpus pins (@kernel)', () => {
  it('discovers mutating and top-level GET confirming twins', () => {
    assert.ok(pins.length > 0, 'browser CSRF matrix corpus case missing')
    const tpMethods = new Set(
      pins.filter(p => p.side === 'tp').map(p => p.input.crossSiteRequest.method),
    )
    assert.ok(tpMethods.has('GET'), 'top-level GET TP twin')
    assert.ok(tpMethods.has('POST'), 'mutating TP twin')
  })

  for (const c of CASES) {
    it(`${c.id} is a rejecting FP case with a confirming twin`, () => {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.covers.files.includes(FILE))
      const own = c.browserCsrfPins ?? []
      assert.ok(own.some(p => p.side === 'tp'))
      assert.ok(own.some(p => p.side === 'fp'))
    })
  }

  for (const p of pins) {
    it(`browser csrf ${p.side.toUpperCase()} ${p.id}`, () => {
      assert.equal(p.oracle, 'browser_csrf')
      assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
      const v = evaluateBrowserCsrf(p.input)
      assert.deepEqual({ confirmed: v.confirmed, reasonCode: v.reasonCode }, p.expected, v.reason)
      assert.ok(v.reason.trim().length > 0)
    })
  }

  it('covers every clean-twin and forgery matrix rejection', () => {
    const rejected = new Set(pins.filter(p => p.side === 'fp').map(p => p.expected.reasonCode))
    for (const code of [
      'browser_csrf_no_state_change', // read-only GET, accepted POST that changed nothing
      'browser_csrf_request_refused', // anti-CSRF token / origin check refuses the cross-site POST
      'browser_csrf_not_cross_site_request', // same-site / same-origin Sec-Fetch-Site
      'browser_csrf_canary_not_cross_site',
      'browser_csrf_get_not_top_level_navigation', // no-cors / cors / iframe GET
      'browser_csrf_samesite_blocks', // Lax / omitted POST, Strict GET
      'browser_csrf_initiator_unbound', // missing / foreign Origin, foreign initiator
      'browser_csrf_ambient_cookie_unattested',
      'browser_csrf_host_order_broken',
      'browser_csrf_unsupported_method',
      'browser_csrf_custody_unsealed',
      'browser_csrf_exchange_unsealed',
      'browser_csrf_unauth_twin_changed_state', // anonymous success
      'browser_csrf_missing_unauth_twin',
      'browser_csrf_unauth_twin_invalid',
    ]) {
      assert.ok(rejected.has(code), `no rejecting pin for ${code}`)
    }
  })
})

describe('browser CSRF confirming twins fail closed under single-field forgery (@kernel)', () => {
  const mutations: Array<readonly [string, (x: Record<string, any>) => void]> = [
    ['custody unsealed', x => void (x.custody.sealed = false)],
    ['request unsealed', x => void (x.crossSiteRequest.sealed = false)],
    ['session HMAC unset', x => void (x.custody.sessionCookie.valueHmac = '')],
    ['canary equals target', x => void (x.canaryOrigin = x.targetOrigin)],
    [
      'request headers truncated',
      x => void (x.crossSiteRequest.requestHeaders = { kind: 'truncated' }),
    ],
    ['response 401', x => void (x.crossSiteRequest.status = 401)],
    ['response status unreadable', x => void (x.crossSiteRequest.status = '200')],
    [
      'before digest equals after',
      x => void (x.beforeReadback.stateDigest = x.afterReadback.stateDigest),
    ],
    ['after readback unstamped', x => void delete x.afterReadback.hostSpan],
    [
      'lower-case method token',
      x => void (x.crossSiteRequest.method = x.crossSiteRequest.method.toLowerCase()),
    ],
    ['twin URL differs', x => void (x.unauthTwin.crossSiteRequest.url += '&other=1')],
    [
      'twin cookies truncated',
      x => void (x.unauthTwin.crossSiteRequest.attachedCookies = { kind: 'truncated' }),
    ],
    ['twin readback not lossless', x => void (x.unauthTwin.beforeReadback.lossless = false)],
    [
      'twin pre-state digest unbound from the victim pre-state',
      x => {
        x.unauthTwin.beforeReadback.stateDigest = 'sha256:unbound'
        x.unauthTwin.afterReadback.stateDigest = 'sha256:unbound'
      },
    ],
    [
      'twin re-ordered after the victim window on the set state',
      x => {
        for (const k of ['beforeReadback', 'crossSiteRequest', 'afterReadback']) {
          x.unauthTwin[k].hostSpan.sent += 5000
          x.unauthTwin[k].hostSpan.done += 5000
        }
        x.unauthTwin.beforeReadback.stateDigest = x.afterReadback.stateDigest
        x.unauthTwin.afterReadback.stateDigest = x.afterReadback.stateDigest
      },
    ],
    [
      'duplicate session cookie attached',
      x =>
        void x.crossSiteRequest.attachedCookies.cookies.push({
          name: 'sid',
          valueHmac: 'hmac-sha256:other',
        }),
    ],
  ]
  for (const p of pins.filter(pp => pp.side === 'tp')) {
    for (const [label, mutate] of mutations) {
      it(`${p.id}: ${label} never confirms`, () => {
        const x = clone(p.input)
        mutate(x)
        assert.equal(evaluateBrowserCsrf(x as BrowserCsrfInput).confirmed, false)
      })
    }
  }

  it('malformed top-level input fails closed without throwing', () => {
    for (const bad of [null, undefined, 7, 'x', [], {}]) {
      const v = evaluateBrowserCsrf(bad as unknown as BrowserCsrfInput)
      assert.deepEqual([v.confirmed, v.reasonCode], [false, 'browser_csrf_malformed_input'])
    }
  })

  it('is deterministic over repeated evaluation', () => {
    for (const p of pins)
      assert.deepEqual(evaluateBrowserCsrf(p.input), evaluateBrowserCsrf(p.input))
  })
})

/**
 * CSO-W1 browser-stack oracles (<5s, no Chromium) (@kernel):
 *   - `browser_clickjacking` (`kernel/oracles/browser-clickjacking.ts`) and `browser_sso` 3A / 3B
 *     (`kernel/oracles/browser-sso.ts`) replay every pin of every corpus case carrying `browserClickjackingPins` /
 *     `browserSsoPins` (auto-discovered: a new matrix case is one new corpus file, never an edit here);
 *   - each matrix case is a rejecting FP with a confirming clean twin, and the full negative-control / forgery matrix
 *     stays covered (a deleted pin fails the coverage check below);
 *   - the pure leaves `frame-ancestors-policy.ts` (lossless CSP-over-XFO) and `browser-stack-custody.ts` (strict host
 *     chain) fail closed directly.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateBrowserClickjacking,
  type BrowserClickjackingInput,
} from '../src/server/kernel/oracles/browser-clickjacking.ts'
import {
  evaluateBrowserSso,
  type BrowserSsoInput,
} from '../src/server/kernel/oracles/browser-sso.ts'
import {
  strictHostChain,
  type RecordedHeaders,
} from '../src/server/kernel/support/browser-stack-custody.ts'
import { framingDecision } from '../src/server/kernel/support/frame-ancestors-policy.ts'

interface Pin<I> {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: string
  readonly input: I
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface MatrixCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly browserClickjackingPins?: readonly Pin<BrowserClickjackingInput>[]
  readonly browserSsoPins?: readonly Pin<BrowserSsoInput>[]
}

const CORPUS = new URL('./parity/corpus/', import.meta.url)
const CASES: MatrixCase[] = readdirSync(CORPUS)
  .filter(f => f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as MatrixCase)
  .filter(c => c.browserClickjackingPins !== undefined || c.browserSsoPins !== undefined)

const CJ_FILE = 'src/server/kernel/oracles/browser-clickjacking.ts'
const SSO_FILE = 'src/server/kernel/oracles/browser-sso.ts'
const cjPins = CASES.flatMap(c => c.browserClickjackingPins ?? [])
const ssoPins = CASES.flatMap(c => c.browserSsoPins ?? [])

describe('CSO-W1 browser clickjacking + SSO corpus pins (@kernel)', () => {
  it('discovers the clickjacking, 3A and 3B matrix cases', () => {
    assert.ok(cjPins.length > 0 && ssoPins.length > 0, 'matrix corpus cases missing')
    for (const vulnClass of ['sso_credential_leak', 'sso_login_csrf']) {
      assert.ok(
        ssoPins.some(p => p.side === 'tp' && p.input.vulnClass === vulnClass),
        `${vulnClass} TP twin`,
      )
    }
  })

  for (const c of CASES) {
    it(`${c.id} is a rejecting FP case with a confirming twin`, () => {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      const pins = [...(c.browserClickjackingPins ?? []), ...(c.browserSsoPins ?? [])]
      assert.ok(c.covers.files.includes(c.browserClickjackingPins ? CJ_FILE : SSO_FILE))
      assert.ok(pins.some(p => p.side === 'tp'))
      assert.ok(pins.some(p => p.side === 'fp'))
    })
  }

  for (const p of cjPins) {
    it(`clickjacking ${p.side.toUpperCase()} ${p.id}`, () => {
      assert.equal(p.oracle, 'browser_clickjacking')
      assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
      const v = evaluateBrowserClickjacking(p.input)
      assert.deepEqual({ confirmed: v.confirmed, reasonCode: v.reasonCode }, p.expected, v.reason)
      assert.ok(v.reason.trim().length > 0)
    })
  }
  for (const p of ssoPins) {
    it(`sso ${p.side.toUpperCase()} ${p.id}`, () => {
      assert.equal(p.oracle, 'browser_sso')
      assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
      const v = evaluateBrowserSso(p.input)
      assert.deepEqual({ confirmed: v.confirmed, reasonCode: v.reasonCode }, p.expected, v.reason)
      assert.equal(v.vulnClass, p.input.vulnClass)
    })
  }

  it('binds the unauthenticated twin to the victim click (CSO-R3 mismatched-twin pins stay covered)', () => {
    const twinBinding = cjPins.filter(
      p => p.side === 'fp' && p.expected.reasonCode === 'clickjacking_unauth_twin_invalid',
    )
    for (const id of [
      'cj-r3-fp-twin-framed-decoy-document',
      'cj-r3-fp-twin-clicked-other-control',
      'cj-r3-fp-twin-clicked-other-point',
      'cj-r3-fp-twin-other-embedder-document',
      'cj-r3-fp-twin-extra-action-before-click',
      'cj-r3-fp-victim-action-site-unsealed',
      'cj-r3-fp-twin-action-site-missing',
    ]) {
      assert.ok(
        twinBinding.some(p => p.id === id),
        `no rejecting twin-binding pin ${id}`,
      )
    }
    assert.ok(cjPins.some(p => p.id === 'cj-r3-tp-twin-repeats-victim-click' && p.side === 'tp'))
  })

  it('pins the single exact Authorization: Bearer <artifact> 3A carrier and its fail-closed variants', () => {
    assert.ok(
      ssoPins.some(p => p.id === 'sso3a-tp-single-exact-bearer-artifact' && p.side === 'tp'),
    )
    for (const id of [
      'sso3a-fp-bearer-non-artifact-token',
      'sso3a-fp-repeated-authorization-bearer-artifact-twice',
      'sso3a-fp-form-code-plus-basic-client-auth',
      'sso3a-fp-bearer-artifact-plus-client-secret',
      'sso3a-fp-bearer-artifact-plus-session-cookie',
      'sso3a-fp-bearer-empty-artifact',
      'sso3a-fp-bearer-truncated-request-headers',
    ]) {
      assert.ok(
        ssoPins.some(p => p.id === id && p.side === 'fp'),
        `no rejecting bearer-carrier pin ${id}`,
      )
    }
  })

  it('covers every negative-control and forgery matrix rejection', () => {
    const rejected = new Set(
      [...cjPins, ...ssoPins].filter(p => p.side === 'fp').map(p => p.expected.reasonCode),
    )
    for (const code of [
      'clickjacking_framing_refused', // frame-ancestors 'self', XFO DENY without an overriding CSP
      'clickjacking_click_not_trusted_in_frame', // hasUserGesture false, frameId !== childFrameId
      'clickjacking_dialog_event',
      'clickjacking_click_count',
      'clickjacking_control_invisible',
      'clickjacking_unauth_twin_changed_state',
      'clickjacking_missing_unauth_twin',
      'clickjacking_frame_not_survived',
      'clickjacking_host_order_broken',
      'sso_callback_untrusted', // e.isTrusted === false
      'sso_redemption_credentialed', // client_secret / client_assertion / Basic
      'sso_baseline_leaks_canary',
      'sso_contexts_not_disjoint', // shared browserContextId
      'sso_pre_callback_set_cookie',
      'sso_victim_dispatched_inputs',
      'sso_missing_invalid_callback_control',
      'sso_invalid_callback_accepted',
    ]) {
      assert.ok(rejected.has(code), `no rejecting pin for ${code}`)
    }
  })
})

const headers = (...lines: Array<readonly [string, string]>): RecordedHeaders => ({
  kind: 'lossless',
  lines: lines.map(([name, value]) => ({ name, value })),
})
const EMBEDDER = 'https://framer.example.invalid'

describe('frame-ancestors-policy: lossless CSP-over-XFO (@kernel)', () => {
  it('CSP frame-ancestors overrides X-Frame-Options only when every enforced policy admits the embedder', () => {
    const star = framingDecision(
      headers(['X-Frame-Options', 'DENY'], ['Content-Security-Policy', 'frame-ancestors *']),
      EMBEDDER,
    )
    assert.deepEqual(star, { kind: 'frameable', basis: 'csp_frame_ancestors' })
    for (const csp of [
      "frame-ancestors 'self'",
      "frame-ancestors 'none' *",
      'frame-ancestors https://app-a.example.test',
      'frame-ancestors',
    ]) {
      assert.equal(
        framingDecision(headers(['content-security-policy', csp]), EMBEDDER).kind,
        'blocked',
        csp,
      )
    }
    const twoPolicies = headers([
      'content-security-policy',
      "frame-ancestors *, frame-ancestors 'self'",
    ])
    assert.equal(framingDecision(twoPolicies, EMBEDDER).kind, 'blocked')
    const firstWins = headers([
      'content-security-policy',
      "frame-ancestors 'self'; frame-ancestors *",
    ])
    assert.equal(framingDecision(firstWins, EMBEDDER).kind, 'blocked')
    assert.equal(
      framingDecision(headers(['content-security-policy', 'frame-ancestors http:']), EMBEDDER).kind,
      'frameable',
    )
  })

  it('X-Frame-Options applies without a CSP frame-ancestors; unknown values fail closed', () => {
    assert.equal(
      framingDecision(headers(['x-frame-options', 'SAMEORIGIN']), EMBEDDER).kind,
      'blocked',
    )
    assert.equal(
      framingDecision(headers(['x-frame-options', 'allowall, deny']), EMBEDDER).kind,
      'blocked',
    )
    assert.equal(
      framingDecision(headers(['x-frame-options', 'ALLOWALL']), EMBEDDER).kind,
      'frameable',
    )
    assert.equal(framingDecision(headers(['x-frame-options', '']), EMBEDDER).kind, 'indeterminate')
    assert.equal(
      framingDecision(
        headers(
          ['content-security-policy-report-only', 'frame-ancestors *'],
          ['x-frame-options', 'deny'],
        ),
        EMBEDDER,
      ).kind,
      'blocked',
    )
    assert.equal(framingDecision({ kind: 'truncated' }, EMBEDDER).kind, 'indeterminate')
    assert.equal(framingDecision(headers(), 'null').kind, 'indeterminate')
  })
})

describe('browser-stack-custody: strict host chain (@kernel)', () => {
  it('orders only fully stamped, strictly separated links', () => {
    const at = (sent: number, done: number) => ({ sent, done })
    assert.deepEqual(
      strictHostChain([
        { label: 'a', hostSpan: at(1, 2) },
        { label: 'b', hostSpan: at(3, 4) },
      ]),
      { ok: true },
    )
    assert.equal(
      strictHostChain([
        { label: 'a', hostSpan: at(1, 3) },
        { label: 'b', hostSpan: at(3, 4) },
      ]).ok,
      false,
    )
    assert.equal(
      strictHostChain([
        { label: 'a', hostSpan: at(5, 4) },
        { label: 'b', hostSpan: at(6, 7) },
      ]).ok,
      false,
    )
    const unstamped = {
      label: 'b',
      hostSpan: undefined as unknown as { sent: number; done: number },
    }
    assert.equal(strictHostChain([{ label: 'a', hostSpan: at(1, 2) }, unstamped]).ok, false)
  })
})

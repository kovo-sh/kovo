/**
 * `csrf_bypass` readback custody: reflection is not persistence (@kernel, BH57).
 *
 * The after-readback must observe the canary as victim state, not as an echo of its own request. A readback that
 * carries the canary in its own query, body or headers proves nothing about the cross-origin probe, so the verdict
 * rejects it. The two readbacks also bind by path AND query (one GET twin). The clean twin (plain GET readbacks,
 * canary persisted by the probe) must keep confirming.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  evaluateCsrfBypass,
  type CsrfBypassInput,
  type ProtocolExchange,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ORIGIN = 'https://app.example.test'
const CROSS = 'https://evil.example.net'
const CANARY = 'kovo-csrf-canary-5c2e8b0d47'
const PATH = '/api/v1/profile'

type Wire = ProtocolExchange & {
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly armIdentity: typeof PRE_W1_ARM_IDENTITY
}

const ex = (
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  status: number,
  extra: Partial<Wire>,
): Wire => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery,
  status,
  requestHeaders: {},
  armIdentity: PRE_W1_ARM_IDENTITY,
  ...extra,
})

const victim = { principalId: 'victim', credentialFingerprint: 'fp-victim' }

function csrf(opts: {
  readonly beforePath?: string
  readonly afterPath?: string
  readonly after?: Partial<Wire>
  readonly both?: Partial<Wire>
  readonly afterBio?: string
  readonly controlPath?: string
  readonly controlHeaders?: Readonly<Record<string, string>>
}): CsrfBypassInput {
  const afterPath = opts.afterPath ?? PATH
  return {
    canary: CANARY,
    validCsrfControl: ex('csrf-valid', 1, 'POST', opts.controlPath ?? PATH, 200, {
      ...victim,
      csrfToken: 'valid',
      requestOrigin: ORIGIN,
      requestJson: { bio: 'control-bio' },
      responseJson: { ok: true },
      ...(opts.controlHeaders ? { requestHeaders: opts.controlHeaders } : {}),
    }),
    unauthControl: ex('csrf-unauth', 2, 'POST', PATH, 401, {
      csrfToken: 'missing',
      requestOrigin: CROSS,
      requestJson: { bio: 'unauth-bio' },
      responseJson: { error: 'login_required' },
    }),
    beforeReadback: ex('csrf-before', 3, 'GET', opts.beforePath ?? PATH, 200, {
      principalId: 'victim',
      responseJson: { displayName: 'Victim', bio: 'control-bio' },
      ...opts.both,
    }),
    crossOriginProbe: ex('csrf-probe', 4, 'POST', PATH, 200, {
      ...victim,
      credentialCarrier: 'cookie',
      csrfToken: 'missing',
      requestOrigin: CROSS,
      requestJson: { bio: CANARY },
      responseJson: { ok: true },
      // EXP-UNIVERSAL-S8: a CORS simple form POST riding a SameSite=None session cookie.
      requestHeaders: {
        origin: CROSS,
        'sec-fetch-site': 'cross-site',
        'content-type': 'application/x-www-form-urlencoded',
      },
    }),
    afterReadback: ex('csrf-after', 5, 'GET', afterPath, 200, {
      principalId: 'victim',
      responseJson: { displayName: 'Victim', bio: opts.afterBio ?? CANARY },
      ...opts.both,
      ...opts.after,
    }),
    transcript: [],
    sessionCookieSameSite: 'None',
  }
}

describe('BH57 csrf_bypass after-readback reflection is not persistence', () => {
  it('clean twin: plain GET readbacks with the probe-persisted canary confirm', () => {
    const v = evaluateCsrfBypass(csrf({}))
    assert.equal(v.confirmed, true, v.reason)
  })

  it('clean twin: identical query on both readbacks still confirms', () => {
    const q = `${PATH}?fields=bio`
    const v = evaluateCsrfBypass(csrf({ beforePath: q, afterPath: q }))
    assert.equal(v.confirmed, true, v.reason)
  })

  it('rejects an after-readback that echoes the canary from its own query string', () => {
    const v = evaluateCsrfBypass(csrf({ afterPath: `${PATH}?bio=${CANARY}` }))
    assert.equal(
      v.confirmed,
      false,
      'csrf_bypass confirmed from a canary the after-readback reflected from its own query string',
    )
  })

  it('rejects readbacks that differ only in query (not one GET twin)', () => {
    const v = evaluateCsrfBypass(csrf({ afterPath: `${PATH}?view=full` }))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'csrf_bypass_readback_mismatch')
  })

  it('rejects a canary echoed from a percent-encoded query on both readbacks', () => {
    const q = `${PATH}?bio=${encodeURIComponent(CANARY).split('-').join('%2D')}`
    const v = evaluateCsrfBypass(csrf({ beforePath: q, afterPath: q }))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'csrf_bypass_state_not_persisted')
    const plus = evaluateCsrfBypass(csrf({ beforePath: `${q}+`, afterPath: `${q}+` }))
    assert.equal(plus.rejectedBy, 'csrf_bypass_state_not_persisted')
  })

  it('rejects readbacks that are not one request (body or headers differ)', () => {
    const pct = [...CANARY].map(ch => `%${ch.charCodeAt(0).toString(16)}`).join('')
    const variants: Partial<Wire>[] = [
      { requestJson: { echo: CANARY } },
      { requestJson: CANARY },
      { requestJson: { bio: pct } },
      { requestHeaders: { 'x-echo': CANARY.toUpperCase() } },
      { requestHeaders: { cookie: `bio=${pct}` } },
    ]
    for (const after of variants) {
      const v = evaluateCsrfBypass(csrf({ after }))
      assert.equal(v.rejectedBy, 'csrf_bypass_readback_mismatch', JSON.stringify(after))
    }
  })

  it('rejects readbacks that both carry the canary in their own request body or headers', () => {
    const variants: Partial<Wire>[] = [
      { requestJson: { echo: CANARY } },
      { requestJson: CANARY },
      { requestJson: `{"echo":"${CANARY.replace('k', '\\u006b')}"}` },
      { requestJson: { [CANARY]: 1 } },
      { requestHeaders: { 'x-echo': CANARY.toUpperCase() } },
    ]
    for (const both of variants) {
      const v = evaluateCsrfBypass(csrf({ both }))
      assert.equal(v.rejectedBy, 'csrf_bypass_state_not_persisted', JSON.stringify(both))
    }
  })

  it('clean twin: identical non-canary headers on both readbacks still confirm', () => {
    const v = evaluateCsrfBypass(csrf({ both: { requestHeaders: { accept: 'application/json' } } }))
    assert.equal(v.confirmed, true, v.reason)
  })

  it('rejects a control that carries the canary outside its body (browser-ambient header)', () => {
    const v = evaluateCsrfBypass(csrf({ controlHeaders: { 'x-requested-with': CANARY } }))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'csrf_bypass_control_carries_canary')
  })

  it('rejects a control that adds a non-ambient header the probe omits (csrf_valid_control binds exactly)', () => {
    // c60-96d53360f6: only browser-ambient framing may differ on `validCsrfControl`; an extra `x-note` /
    // `x-profile-bio` header (canary-bearing or not) is another request, never the probe's token-path twin.
    const added: Readonly<Record<string, string>>[] = [
      { 'x-note': CANARY },
      { 'x-profile-bio': 'control-bio' },
    ]
    for (const controlHeaders of added) {
      const v = evaluateCsrfBypass(csrf({ controlHeaders }))
      assert.equal(v.confirmed, false, JSON.stringify(controlHeaders))
      assert.equal(v.rejectedBy, 'csrf_bypass_target_mismatch', JSON.stringify(controlHeaders))
    }
  })
})

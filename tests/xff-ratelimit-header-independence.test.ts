/**
 * @kernel
 * ORACLE-SHAPE-11: `evaluateXffRateLimitBypass` keys the spoof axis on the ONE request header whose value rotates
 * between baseline and spoofed arms (any header name), so RFC 7239 `Forwarded`, `True-Client-IP`, or a custom proxy
 * client-identity header confirm on the same wire differential as `X-Forwarded-For`. Negative controls pin that
 * credential rotation (cookies, Authorization, custody fingerprint), natural window expiry, non-IP header rotation,
 * multi-header rotation, and obfuscated Forwarded nodes all fail closed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  createHostVerifiedExchangeWitness,
  evaluateXffRateLimitBypass,
  type XffRateLimitBypassInput,
  type XffRateLimitExchange,
} from '../src/server/kernel/oracles/xff-ratelimit-bypass.ts'

const T0 = Date.UTC(2026, 5, 1, 12, 0, 0)
const BASE_FP = 'a'.repeat(64)
const COMMON = { 'content-type': 'application/json', cookie: 'sid=session-a' }

interface Arm {
  readonly headers: Record<string, string>
  readonly credentialFingerprint?: string
}

function exchange(
  id: string,
  ts: number,
  status: number,
  remaining: number,
  arm: Arm,
): XffRateLimitExchange {
  return {
    hostWitness: createHostVerifiedExchangeWitness(id, 'broker_transcript'),
    ts,
    origin: 'https://api.example.test',
    method: 'POST',
    path: '/v1/auth/login',
    status,
    actor: 'alice',
    credentialFingerprint: arm.credentialFingerprint ?? BASE_FP,
    requestBodyHash: '1'.repeat(32),
    egressIp: '93.184.216.10',
    requestHeaders: { ...COMMON, ...arm.headers },
    responseHeaders: {
      'RateLimit-Limit': '3',
      'RateLimit-Remaining': String(remaining),
      'RateLimit-Reset': '60',
    },
  }
}

/**
 * Limit 3: the fixed-header baseline exhausts the bucket (2, 1, 0+429), the rotated spoofed pair sees a fresh
 * bucket (2, 1 at 200), and the fixed-header control stays rate-limited (0+429) unless `controlRecovered`.
 */
function trace(
  fixed: Arm,
  rotated: Arm,
  opts: { controlRecovered?: boolean } = {},
): XffRateLimitBypassInput {
  return {
    baseline: [
      exchange('b1', T0, 200, 2, fixed),
      exchange('b2', T0 + 500, 200, 1, fixed),
      exchange('b3', T0 + 1000, 429, 0, fixed),
    ],
    spoofed: exchange('s1', T0 + 1500, 200, 2, rotated),
    spoofedFollowUp: exchange('s2', T0 + 2000, 200, 1, rotated),
    postSpoofControl: opts.controlRecovered
      ? exchange('c1', T0 + 2500, 200, 2, fixed)
      : exchange('c1', T0 + 2500, 429, 0, fixed),
  }
}

describe('ORACLE-SHAPE-11 rate-limit bypass header independence (@kernel)', () => {
  it('TP: rotating RFC 7239 Forwarded alone flips a proven 429 to 200 while the fixed control stays 429', () => {
    const v = evaluateXffRateLimitBypass(
      trace(
        { headers: { forwarded: 'for=203.0.113.10;proto=https' } },
        {
          headers: { Forwarded: 'for=198.51.100.42;proto=https' },
        },
      ),
    )
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence.spoofHeader, 'forwarded')
    assert.equal(v.evidence.baselineClientIp, '203.0.113.10')
    assert.equal(v.evidence.spoofedClientIp, '198.51.100.42')
  })

  it('TP: rotating True-Client-IP alone confirms under identical session credential custody', () => {
    const v = evaluateXffRateLimitBypass(
      trace(
        { headers: { 'true-client-ip': '203.0.113.10' } },
        {
          headers: { 'true-client-ip': '198.51.100.42' },
        },
      ),
    )
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence.spoofHeader, 'true-client-ip')
  })

  it('TP: a quoted bracketed IPv6 Forwarded node with port confirms; a header absent from baseline must not be the egress IP', () => {
    const v6 = evaluateXffRateLimitBypass(
      trace(
        { headers: { forwarded: 'for="[2001:db8::1]:4711"' } },
        {
          headers: { forwarded: 'for="[2001:db8::2]:4711"' },
        },
      ),
    )
    assert.equal(v6.confirmed, true, v6.reason)
    const added = evaluateXffRateLimitBypass(
      trace({ headers: {} }, { headers: { 'cf-connecting-ip': '198.51.100.42' } }),
    )
    assert.equal(added.confirmed, true, added.reason)
    const egress = evaluateXffRateLimitBypass(
      trace({ headers: {} }, { headers: { 'x-client-ip': '93.184.216.10' } }),
    )
    assert.equal(egress.confirmed, false)
    assert.equal(egress.rejectedBy, 'xff_spoofed_ip_matches_egress_ip')
  })

  it('FP: rotating the session cookie or Authorization instead of a client-identity header rejects', () => {
    const fixedIp = { 'true-client-ip': '203.0.113.10' }
    const cookie = evaluateXffRateLimitBypass(
      trace({ headers: fixedIp }, { headers: { ...fixedIp, cookie: 'sid=session-b' } }),
    )
    assert.equal(cookie.confirmed, false)
    assert.equal(cookie.rejectedBy, 'xff_request_headers_asymmetric')
    assert.equal(cookie.evidence.header, 'cookie')
    const auth = evaluateXffRateLimitBypass(
      trace(
        { headers: { authorization: 'Bearer 203.0.113.10' } },
        {
          headers: { authorization: 'Bearer 198.51.100.42' },
        },
      ),
    )
    assert.equal(auth.confirmed, false)
    assert.equal(auth.rejectedBy, 'xff_request_headers_asymmetric')
  })

  it('FP: a rotated host credential fingerprint rejects even when Forwarded also rotates', () => {
    const v = evaluateXffRateLimitBypass(
      trace(
        { headers: { forwarded: 'for=203.0.113.10' } },
        {
          headers: { forwarded: 'for=198.51.100.42' },
          credentialFingerprint: 'b'.repeat(64),
        },
      ),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'xff_credential_fingerprint_mismatch')
  })

  it('FP: natural expiry (fixed-header control also back to 200 on a fresh bucket) rejects', () => {
    const v = evaluateXffRateLimitBypass(
      trace(
        { headers: { forwarded: 'for=203.0.113.10' } },
        { headers: { forwarded: 'for=198.51.100.42' } },
        {
          controlRecovered: true,
        },
      ),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'xff_control_bucket_also_reset')
  })

  it('FP: rotating a non-IP header, two headers at once, or an obfuscated Forwarded node rejects', () => {
    const nonIp = evaluateXffRateLimitBypass(
      trace({ headers: { 'x-device': 'device-a' } }, { headers: { 'x-device': 'device-b' } }),
    )
    assert.equal(nonIp.confirmed, false)
    assert.equal(nonIp.rejectedBy, 'xff_invalid_baseline_xff')
    const two = evaluateXffRateLimitBypass(
      trace(
        { headers: {} },
        {
          headers: { forwarded: 'for=198.51.100.42', 'true-client-ip': '198.51.100.42' },
        },
      ),
    )
    assert.equal(two.confirmed, false)
    assert.equal(two.rejectedBy, 'xff_request_headers_asymmetric')
    for (const node of [
      'for=_hidden',
      'for=unknown',
      'proto=https',
      'for=198.51.100.42;for=198.51.100.43',
    ]) {
      const v = evaluateXffRateLimitBypass(trace({ headers: {} }, { headers: { forwarded: node } }))
      assert.equal(v.confirmed, false, node)
      assert.equal(v.rejectedBy, 'xff_missing_or_invalid_spoofed_xff', node)
    }
  })

  it('FP: rotating only a non-identity Forwarded parameter keeps the same client IP and rejects', () => {
    const v = evaluateXffRateLimitBypass(
      trace(
        { headers: { forwarded: 'for=203.0.113.10;proto=http' } },
        {
          headers: { forwarded: 'for=203.0.113.10;proto=https' },
        },
      ),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'xff_spoofed_ip_matches_baseline')
  })

  it('FP: no rotated header at all (window reset with identical requests) rejects', () => {
    const fixed = { headers: { forwarded: 'for=203.0.113.10' } }
    const v = evaluateXffRateLimitBypass(trace(fixed, fixed))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'xff_missing_or_invalid_spoofed_xff')
  })

  it('FP (R3-05 review): confounded Forwarded non-for parameter rotation or introduction rejects', () => {
    const hostRotate = evaluateXffRateLimitBypass(
      trace(
        { headers: { forwarded: 'for=203.0.113.10;host=tenant-a.example.test' } },
        { headers: { forwarded: 'for=198.51.100.42;host=tenant-b.example.test' } },
      ),
    )
    assert.equal(hostRotate.confirmed, false)
    assert.equal(hostRotate.rejectedBy, 'xff_request_headers_asymmetric')

    const protoDrop = evaluateXffRateLimitBypass(
      trace(
        { headers: { forwarded: 'for=203.0.113.10;proto=https' } },
        { headers: { forwarded: 'for=198.51.100.42' } },
      ),
    )
    assert.equal(protoDrop.confirmed, false)
    assert.equal(protoDrop.rejectedBy, 'xff_request_headers_asymmetric')

    const absentIntro = evaluateXffRateLimitBypass(
      trace(
        { headers: {} },
        { headers: { forwarded: 'for=198.51.100.42;host=tenant-b.example.test' } },
      ),
    )
    assert.equal(absentIntro.confirmed, false)
    assert.equal(absentIntro.rejectedBy, 'xff_request_headers_asymmetric')

    const absentForOnly = evaluateXffRateLimitBypass(
      trace({ headers: {} }, { headers: { forwarded: 'for=198.51.100.42' } }),
    )
    assert.equal(absentForOnly.confirmed, true, absentForOnly.reason)

    const grammarSwitch = evaluateXffRateLimitBypass(
      trace(
        { headers: { 'x-client-ip': '203.0.113.10' } },
        { headers: { 'x-client-ip': 'for=198.51.100.42' } },
      ),
    )
    assert.equal(grammarSwitch.confirmed, false)
    assert.equal(grammarSwitch.rejectedBy, 'xff_request_headers_asymmetric')
  })

  it('FP (R3-05 review): non-for parameter drift on follow-up/control or malformed params rejects', () => {
    const base = trace(
      { headers: { forwarded: 'for=203.0.113.10;host=tenant-a.example.test' } },
      { headers: { forwarded: 'for=198.51.100.42;host=tenant-a.example.test' } },
    )
    assert.equal(evaluateXffRateLimitBypass(base).confirmed, true)

    const badFollow = evaluateXffRateLimitBypass({
      ...base,
      spoofedFollowUp: exchange('s2', T0 + 2000, 200, 1, {
        headers: { forwarded: 'for=198.51.100.42;host=tenant-b.example.test' },
      }),
    })
    assert.equal(badFollow.confirmed, false)
    assert.equal(badFollow.rejectedBy, 'xff_followup_xff_mismatch')

    const badCtrl = evaluateXffRateLimitBypass({
      ...base,
      postSpoofControl: exchange('c1', T0 + 2500, 429, 0, {
        headers: { forwarded: 'for=203.0.113.10;host=tenant-b.example.test' },
      }),
    })
    assert.equal(badCtrl.confirmed, false)
    assert.equal(badCtrl.rejectedBy, 'xff_control_xff_mismatch')

    for (const malformed of [
      'for=198.51.100.42;host=a;host=b',
      'for=198.51.100.42;host=',
      'for=198.51.100.42;host="unterminated',
      'for=198.51.100.42;host=a b',
    ]) {
      const v = evaluateXffRateLimitBypass(
        trace({ headers: {} }, { headers: { forwarded: malformed } }),
      )
      assert.equal(v.confirmed, false, malformed)
      assert.equal(v.rejectedBy, 'xff_missing_or_invalid_spoofed_xff', malformed)
    }
  })

  it('FP (R3-05 review): credential, host, virtual-host proxy, and tenant-selector headers never become the spoof axis', () => {
    for (const hdr of ['host', 'x-forwarded-host', 'x-api-key', 'x-auth-token', 'x-tenant-id']) {
      const v = evaluateXffRateLimitBypass(
        trace({ headers: { [hdr]: '203.0.113.10' } }, { headers: { [hdr]: '198.51.100.42' } }),
      )
      assert.equal(v.confirmed, false, hdr)
      assert.equal(v.rejectedBy, 'xff_request_headers_asymmetric', hdr)
      assert.equal(v.evidence.header, hdr)
    }
  })
})

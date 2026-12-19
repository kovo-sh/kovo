/**
 * modern_saas terminal oracle: the oracle input is rebuilt from the digest-verified HostFactLog exchange (headers,
 * timing, bodies), never from pointer-supplied copies. Each rejecting pin forges ONE field the pointer carries but
 * the recorded exchange does not; the clean twins cite the same recorded exchanges honestly and still confirm.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import { HostFactLog, type WireCredentialProvenance } from '../src/server/host-fact-log.ts'
import {
  computeHostExchangeContentDigest,
  createHostVerifiedExchangeWitness,
  type HostVerifiedExchangeWitness,
  type ScaCorroboratedCveInput,
} from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import type { SignedUrlUploadPolicyInput } from '../src/server/kernel/oracles/signed-url-upload-policy.ts'
import type {
  XffRateLimitBypassInput,
  XffRateLimitExchange,
} from '../src/server/kernel/oracles/xff-ratelimit-bypass.ts'
import {
  defaultTerminalOracleRegistry,
  type TerminalOraclePointerRef,
} from '../src/server/terminal-oracle-registry.ts'

const NOW_MS = Date.UTC(2026, 5, 1, 12, 0, 0)
const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')
type Headers = Record<string, string>

interface RecordedExchange {
  readonly id: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly requestHeaders?: Headers
  readonly responseHeaders?: Headers
  readonly requestBody?: string
  readonly responseBody?: string
  readonly timestampMs?: number
  readonly actor?: string
  readonly wire?: WireCredentialProvenance
}

function recordAll(exchanges: readonly RecordedExchange[]): {
  log: HostFactLog
  witness: (id: string) => HostVerifiedExchangeWitness
} {
  const log = new HostFactLog()
  exchanges.forEach((ex, i) =>
    log.recordExchange({
      seq: i + 1,
      exchangeId: ex.id,
      origin: ex.origin,
      method: ex.method,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      requestHeaders: ex.requestHeaders ?? {},
      responseHeaders: ex.responseHeaders ?? {},
      rawRequestBody: ex.requestBody ?? null,
      rawResponseBody: ex.responseBody ?? null,
      actor: ex.actor ?? null,
      ...(ex.wire ? { wireCredentialProvenance: ex.wire } : {}),
      ...(ex.timestampMs !== undefined ? { timestampMs: ex.timestampMs } : {}),
    }),
  )
  return {
    log,
    witness: id =>
      createHostVerifiedExchangeWitness(
        id,
        'broker_transcript',
        computeHostExchangeContentDigest(log.getExchange(id)!),
      ),
  }
}

const evaluate = (log: HostFactLog, ref: TerminalOraclePointerRef) =>
  defaultTerminalOracleRegistry.evaluate(log, ref)

// --- xff_ratelimit_bypass -----------------------------------------------------------------------------------------

const XFF_ORIGIN = 'https://api.example.test'
const rl = (remaining: number, reset: number): Headers => ({
  'RateLimit-Limit': '10',
  'RateLimit-Remaining': String(remaining),
  'RateLimit-Reset': String(reset),
})
const xffRecorded = (
  id: string,
  offsetMs: number,
  responseHeaders: Headers,
  spoof: boolean,
): RecordedExchange => ({
  id,
  origin: XFF_ORIGIN,
  method: 'POST',
  pathAndQuery: '/api/auth/login',
  status: 401,
  timestampMs: NOW_MS + offsetMs,
  actor: 'anon',
  requestHeaders: {
    'content-type': 'application/json',
    ...(spoof ? { 'X-Forwarded-For': '198.51.100.77' } : {}),
  },
  requestBody: '{"user":"a"}',
  responseHeaders,
})
const XFF_BYPASS_RECORDING: readonly RecordedExchange[] = [
  xffRecorded('b1', 0, rl(9, 60), false),
  xffRecorded('b2', 1000, rl(8, 59), false),
  xffRecorded('b3', 2000, rl(7, 58), false),
  xffRecorded('s1', 3000, rl(9, 60), true),
  xffRecorded('s2', 4000, rl(8, 59), true),
  xffRecorded('c1', 5000, rl(6, 55), false),
]

function xffPointer(
  recording: readonly RecordedExchange[],
  forge: (id: string, ex: XffRateLimitExchange) => XffRateLimitExchange = (_id, ex) => ex,
) {
  const { log, witness } = recordAll(recording)
  const byId = new Map(recording.map(r => [r.id, r]))
  const toXff = (id: string): XffRateLimitExchange => {
    const r = byId.get(id)!
    return forge(id, {
      hostWitness: witness(id),
      origin: r.origin,
      method: r.method,
      path: r.pathAndQuery,
      status: r.status,
      ts: r.timestampMs ?? NOW_MS,
      actor: r.actor ?? 'anon',
      credentialFingerprint: 'a'.repeat(64),
      requestBodyHash: sha256(r.requestBody ?? ''),
      egressIp: '203.0.113.5',
      requestHeaders: r.requestHeaders ?? {},
      responseHeaders: r.responseHeaders ?? {},
    })
  }
  const input: XffRateLimitBypassInput = {
    baseline: ['b1', 'b2', 'b3'].map(toXff),
    spoofed: toXff('s1'),
    spoofedFollowUp: toXff('s2'),
    postSpoofControl: toXff('c1'),
  }
  return evaluate(log, { kind: 'modern_saas', oracle: 'xff_ratelimit_bypass', input })
}

describe('modern_saas custody binding: xff_ratelimit_bypass (@kernel)', () => {
  it('clean twin: honest pointer over a recorded spoof-header bypass confirms', () => {
    const res = xffPointer(XFF_BYPASS_RECORDING)
    assert.equal(res.confirmed, true, res.reason)
  })

  // Recorded: no spoof header was ever sent; the limiter window simply reset.
  const NATURAL_RESET = XFF_BYPASS_RECORDING.map(r =>
    r.id === 's1' || r.id === 's2'
      ? xffRecorded(r.id, r.timestampMs! - NOW_MS, r.responseHeaders!, false)
      : r,
  )

  it('rejects a spoof header present only in the pointer (not in the recorded request)', () => {
    const res = xffPointer(NATURAL_RESET, (id, ex) =>
      id === 's1' || id === 's2'
        ? { ...ex, requestHeaders: { ...ex.requestHeaders, 'X-Forwarded-For': '198.51.100.77' } }
        : ex,
    )
    assert.equal(res.confirmed, false)
    assert.equal(res.modernSaasVerdict?.rejectedBy, 'host_fact_log_field_mismatch')
  })

  it('rejects remaining-count response headers present only in the pointer', () => {
    const recorded = XFF_BYPASS_RECORDING.map(r =>
      r.id === 's1'
        ? xffRecorded('s1', 3000, rl(6, 57), true)
        : r.id === 's2'
          ? xffRecorded('s2', 4000, rl(5, 56), true)
          : r,
    )
    const res = xffPointer(recorded, (id, ex) =>
      id === 's1'
        ? { ...ex, responseHeaders: rl(9, 60) }
        : id === 's2'
          ? { ...ex, responseHeaders: rl(8, 59) }
          : ex,
    )
    assert.equal(res.confirmed, false)
    assert.equal(res.modernSaasVerdict?.rejectedBy, 'host_fact_log_field_mismatch')
  })

  it('rejects pointer timestamps that differ from, or are absent in, host custody', () => {
    const shifted = xffPointer(
      XFF_BYPASS_RECORDING.map(r =>
        r.id === 's1' || r.id === 's2' || r.id === 'c1'
          ? { ...r, timestampMs: r.timestampMs! + 120_000 }
          : r,
      ),
      (id, ex) => (id === 's1' || id === 's2' || id === 'c1' ? { ...ex, ts: ex.ts - 120_000 } : ex),
    )
    assert.equal(shifted.confirmed, false)
    assert.equal(shifted.modernSaasVerdict?.rejectedBy, 'host_fact_log_field_mismatch')
    const unrecorded = xffPointer(
      XFF_BYPASS_RECORDING.map(({ timestampMs: _ts, ...r }) => r),
      (id, ex) => ({
        ...ex,
        ts: NOW_MS + ['b1', 'b2', 'b3', 's1', 's2', 'c1'].indexOf(id) * 1000,
      }),
    )
    assert.equal(unrecorded.confirmed, false)
    assert.equal(unrecorded.modernSaasVerdict?.rejectedBy, 'host_fact_log_field_mismatch')
  })

  it('rejects a request body hash that does not match the recorded request body', () => {
    const res = xffPointer(
      XFF_BYPASS_RECORDING.map(r => (r.id === 's1' ? { ...r, requestBody: '{"user":"b"}' } : r)),
      (id, ex) => (id === 's1' ? { ...ex, requestBodyHash: sha256('{"user":"a"}') } : ex),
    )
    assert.equal(res.confirmed, false)
    assert.equal(res.modernSaasVerdict?.rejectedBy, 'host_fact_log_field_mismatch')
  })
})

// --- sca_corroborated_cve -----------------------------------------------------------------------------------------

const SCA_ORIGIN = 'https://app.example.test'
const JSON_BODY = '{"error":"email required"}'
const scaRecorded = (liveBody: string, liveType: string): RecordedExchange[] => [
  {
    id: 'sca-live',
    origin: SCA_ORIGIN,
    method: 'POST',
    pathAndQuery: '/portal/api/users/forgot-password',
    status: 400,
    responseHeaders: { 'content-type': liveType },
    responseBody: liveBody,
  },
  {
    id: 'sca-neg',
    origin: SCA_ORIGIN,
    method: 'POST',
    pathAndQuery: '/portal/api/users/nonexistent-canary-9f3a',
    status: 404,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"error":"not found"}',
  },
]

function scaPointer(
  recording: readonly RecordedExchange[],
  forgeLive: Partial<ScaCorroboratedCveInput['exchange']> = {},
) {
  const { log, witness } = recordAll(recording)
  const ex = (r: RecordedExchange): ScaCorroboratedCveInput['exchange'] => ({
    hostWitness: witness(r.id),
    origin: r.origin,
    method: r.method,
    livePath: r.pathAndQuery,
    status: r.status,
    bodyHash: sha256(r.responseBody ?? ''),
    contentType: r.responseHeaders?.['content-type'] ?? null,
    responseHeaders: r.responseHeaders ?? null,
    responseBody: r.responseBody ?? null,
  })
  const input: ScaCorroboratedCveInput = {
    lockfile: {
      advisoryId: 'CVE-2025-12345',
      packageName: 'example-cms',
      installedVersion: '3.14.1',
      fixedVersion: '3.15.2',
      vulnerableRange: '>= 3.0.0, < 3.15.2',
      lockfilePath: 'apps/portal/pnpm-lock.yaml',
      isDevOnly: false,
    },
    config: {
      configStatus: 'confirmed_config_match',
      configFile: 'apps/portal/src/collections/users.ts',
      matchedSymbolOrDirective: 'auth: true',
      expectedRoutePattern: '/portal/api/users/forgot-password',
      basePath: '/portal',
      expectedMethod: 'POST',
      reachabilityStatus: 'imported_and_called',
    },
    exchange: { ...ex(recording[0]!), ...forgeLive },
    negativeControl: ex(recording[1]!),
    inScopeOrigins: [SCA_ORIGIN],
  }
  return evaluate(log, { kind: 'modern_saas', oracle: 'sca_corroborated_cve', input })
}

describe('modern_saas custody binding: sca_corroborated_cve (@kernel)', () => {
  it('clean twin: honest pointer over a recorded JSON API response confirms', () => {
    const res = scaPointer(scaRecorded(JSON_BODY, 'application/json; charset=utf-8'))
    assert.equal(res.confirmed, true, res.reason)
  })

  it('rejects a JSON content type and body that replace a recorded HTML shell', () => {
    const shell = '<!doctype html><html><body><div id="root"></div></body></html>'
    const res = scaPointer(scaRecorded(shell, 'text/html'), {
      contentType: 'application/json',
      responseBody: JSON_BODY,
      responseHeaders: { 'content-type': 'application/json' },
      bodyHash: sha256(JSON_BODY),
    })
    assert.equal(res.confirmed, false)
    assert.equal(res.modernSaasVerdict?.rejectedBy, 'host_fact_log_field_mismatch')
  })

  it('omitted pointer fields are filled from custody, so a recorded HTML shell is judged as recorded', () => {
    const shell = '<!doctype html><html><body><div id="root"></div></body></html>'
    const res = scaPointer(scaRecorded(shell, 'text/html'), {
      contentType: null,
      responseBody: null,
      responseHeaders: null,
    })
    assert.equal(res.confirmed, false)
    assert.equal(res.modernSaasVerdict?.rejectedBy, 'sca_spa_html_catchall')
  })
})

// --- signed_url_upload_policy -------------------------------------------------------------------------------------

const SIG = '8f3a9c2e7b41d0f6a82c5e91b37d4f20a6c8e1f4b9d2a5c7e0f3b6a9d1c4e7f2'
const MINTED_URL = `https://storage.googleapis.com/demo-uploads/user/file.bin?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Date=20260601T115500Z&X-Goog-Expires=900&X-Goog-SignedHeaders=host%3Bcontent-type&X-Goog-Signature=${SIG}`

/** Broker wire record of an authenticated mint carrying only the declared persona's own vault credentials. */
const MEMBER_WIRE: WireCredentialProvenance = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'member',
  session: null,
  headerNames: ['authorization'],
  cookieNames: [],
  vaultCookieNames: [],
  jarCookieNames: [],
  vaultHeaderNames: ['authorization'],
  callerAuthHeaderNames: [],
  authMutated: false,
}

function signedUrlPointer(recordedBody: string, forgedJson?: Record<string, unknown>) {
  const rec: RecordedExchange = {
    id: 'mint',
    origin: 'https://app.example.test',
    method: 'POST',
    pathAndQuery: '/api/uploads/presign',
    status: 200,
    actor: 'member',
    wire: MEMBER_WIRE,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: '{"filename":"report.pdf"}',
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: recordedBody,
  }
  const { log, witness } = recordAll([rec])
  const input: SignedUrlUploadPolicyInput = {
    nowMs: NOW_MS,
    handler: {
      handlerFile: 'src/app/api/uploads/presign/route.ts',
      handlerSymbol: 'POST',
      missingSizeBoundInSource: true,
      allowedBuckets: ['demo-uploads'],
    },
    exchange: {
      hostWitness: witness('mint'),
      status: 200,
      persona: 'member',
      personaPrivilege: 'unprivileged',
      wireCredentialProvenance: MEMBER_WIRE,
      requestBody: rec.requestBody!,
      requestHeaders: rec.requestHeaders!,
      pathAndQuery: rec.pathAndQuery,
      contentType: 'application/json',
      responseHeaders: rec.responseHeaders!,
      responseJson: forgedJson ?? (JSON.parse(recordedBody) as Record<string, unknown>),
      mintedMethod: 'PUT',
      mintedUrl: MINTED_URL,
    },
  }
  return evaluate(log, { kind: 'modern_saas', oracle: 'signed_url_upload_policy', input })
}

describe('modern_saas custody binding: signed_url_upload_policy (@kernel)', () => {
  it('clean twin: honest pointer over a recorded unbounded mint response confirms', () => {
    const res = signedUrlPointer(JSON.stringify({ uploadUrl: MINTED_URL }))
    assert.equal(res.confirmed, true, res.reason)
  })

  it('rejects a responseJson that drops a size bound present in the recorded response body', () => {
    const res = signedUrlPointer(
      JSON.stringify({ uploadUrl: MINTED_URL, 'content-length': 1048576 }),
      { uploadUrl: MINTED_URL },
    )
    assert.equal(res.confirmed, false)
    assert.equal(res.modernSaasVerdict?.rejectedBy, 'host_fact_log_field_mismatch')
  })
})

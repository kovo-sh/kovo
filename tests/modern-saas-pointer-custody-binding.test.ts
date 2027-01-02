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
  createHostVerifiedExchangeWitness,
  type HostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import { computeHostExchangeContentDigest } from '../src/server/kernel/support/modern-saas-custody-bind.ts'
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
  readonly egressIp?: string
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
      ...(ex.egressIp !== undefined ? { egressIp: ex.egressIp } : {}),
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
  egressIp: '93.184.216.5',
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
      egressIp: r.egressIp ?? '',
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

  it('rejects a public egress address the recorded private socket never had', () => {
    const forge = (_id: string, ex: XffRateLimitExchange) => ({ ...ex, egressIp: '93.184.216.5' })
    const local = XFF_BYPASS_RECORDING.map(r => ({ ...r, egressIp: '127.0.0.1' }))
    const honest = xffPointer(local)
    assert.equal(honest.confirmed, false)
    assert.equal(honest.modernSaasVerdict?.rejectedBy, 'xff_private_egress_untrusted_proxy_chain')
    const unattested = XFF_BYPASS_RECORDING.map(({ egressIp: _egress, ...r }) => r)
    for (const recording of [local, unattested]) {
      const res = xffPointer(recording, forge)
      assert.equal(res.confirmed, false)
      assert.equal(res.modernSaasVerdict?.rejectedBy, 'host_fact_log_field_mismatch')
      assert.equal(res.evidence?.['field'], 'egressIp')
    }
    const honestUnattested = xffPointer(unattested)
    assert.equal(honestUnattested.modernSaasVerdict?.rejectedBy, 'xff_invalid_egress_ip')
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

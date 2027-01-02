/**
 * No `modern_saas` pointer reaches a verdict: the registry refuses it before it reads host custody. An honest pointer over
 * recorded exchanges (the trace the deleted `xff_ratelimit_bypass` oracle confirmed) and one that forges a field the
 * recorded exchange never carried end the same way.
 */
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createHostVerifiedExchangeWitness,
  type HostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import { computeHostExchangeContentDigest } from '../src/server/kernel/support/modern-saas-custody-bind.ts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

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
  readonly timestampMs?: number
  readonly actor?: string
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
      rawResponseBody: null,
      actor: ex.actor ?? null,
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

type Forge = (id: string) => Record<string, unknown>

/** The pointer input over the recorded exchanges, each arm overlaid with what `forge` claims for it. */
function assertPointerRefused(label: string, forge: Forge = () => ({})): void {
  const { log, witness } = recordAll(XFF_BYPASS_RECORDING)
  const [b1, b2, b3, s1, s2, c1] = XFF_BYPASS_RECORDING.map(r => ({
    hostWitness: witness(r.id),
    origin: r.origin,
    method: r.method,
    path: r.pathAndQuery,
    status: r.status,
    ts: r.timestampMs,
    actor: r.actor,
    credentialFingerprint: 'a'.repeat(64),
    requestBodyHash: sha256(r.requestBody ?? ''),
    egressIp: r.egressIp,
    requestHeaders: r.requestHeaders,
    responseHeaders: r.responseHeaders,
    ...forge(r.id),
  }))
  const input = { baseline: [b1, b2, b3], spoofed: s1, spoofedFollowUp: s2, postSpoofControl: c1 }
  assertXffCaseUnconfirmable(input, label, log)
}

describe('modern_saas pointers over recorded custody are refused (@kernel)', () => {
  it('an honest pointer over a recorded spoof-header reset', () => assertPointerRefused('honest'))

  for (const [field, value] of [
    ['requestHeaders', { 'X-Forwarded-For': '198.51.100.99' }],
    ['responseHeaders', rl(9, 60)],
    ['ts', NOW_MS],
    ['egressIp', '93.184.216.6'],
    ['requestBodyHash', sha256('{"user":"b"}')],
  ] as const)
    it(`a pointer that forges ${field}`, () =>
      assertPointerRefused(field, id => (id === 's1' ? { [field]: value } : {})))
})

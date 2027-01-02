/**
 * @kernel
 * The IETF draft-7/8 `RateLimit` / `RateLimit-Policy` traces that the deleted `xff_ratelimit_bypass` oracle confirmed:
 * neither header form reaches a kernel verdict.
 */
import { describe, it } from 'node:test'
import {
  createHostVerifiedExchangeWitness,
  type HostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

const NOW_MS = Date.UTC(2026, 5, 1, 12, 0, 0)
const DEFAULT_CRED_FP = 'a'.repeat(64)
const DEFAULT_BODY_HASH = '1'.repeat(32)
const witness = (id: string): HostVerifiedExchangeWitness => createHostVerifiedExchangeWitness(id, 'broker_transcript')

function makeExchange(overrides: { hostWitness: HostVerifiedExchangeWitness; ts: number; [field: string]: unknown }) {
  return {
    origin: 'https://api.example.test',
    method: 'POST',
    path: '/v1/auth/login',
    status: 200,
    actor: 'anon',
    credentialFingerprint: DEFAULT_CRED_FP,
    requestBodyHash: DEFAULT_BODY_HASH,
    egressIp: '93.184.216.10',
    requestHeaders: { 'content-type': 'application/json' },
    responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' },
    ...overrides,
  }
}

function makeDraft7Input() {
  return {
    baseline: [
      makeExchange({ hostWitness: witness('d7-b1'), ts: NOW_MS, responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' } }),
      makeExchange({ hostWitness: witness('d7-b2'), ts: NOW_MS + 500, responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' } }),
      makeExchange({ hostWitness: witness('d7-b3'), ts: NOW_MS + 1000, responseHeaders: { RateLimit: 'limit=100, remaining=97, reset=59' } }),
    ],
    spoofed: makeExchange({
      hostWitness: witness('d7-s1'),
      ts: NOW_MS + 1500,
      requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' },
      responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' },
    }),
    spoofedFollowUp: makeExchange({
      hostWitness: witness('d7-s2'),
      ts: NOW_MS + 2000,
      requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' },
      responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' },
    }),
    postSpoofControl: makeExchange({
      hostWitness: witness('d7-c1'),
      ts: NOW_MS + 2500,
      responseHeaders: { RateLimit: 'limit=100, remaining=96, reset=58' },
    }),
  }
}

function makeDraft8Input() {
  return {
    baseline: [
      makeExchange({ hostWitness: witness('d8-b1'), ts: NOW_MS, responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=99;t=60' } }),
      makeExchange({ hostWitness: witness('d8-b2'), ts: NOW_MS + 500, responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=98;t=60' } }),
      makeExchange({ hostWitness: witness('d8-b3'), ts: NOW_MS + 1000, responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=97;t=59' } }),
    ],
    spoofed: makeExchange({
      hostWitness: witness('d8-s1'),
      ts: NOW_MS + 1500,
      requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.88' },
      responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=99;t=60' },
    }),
    spoofedFollowUp: makeExchange({
      hostWitness: witness('d8-s2'),
      ts: NOW_MS + 2000,
      requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.88' },
      responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=98;t=60' },
    }),
    postSpoofControl: makeExchange({
      hostWitness: witness('d8-c1'),
      ts: NOW_MS + 2500,
      responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=96;t=58' },
    }),
  }
}

describe('IETF draft-7/8 RateLimit traces have no Tier-1 evaluator (@kernel)', () => {
  it('draft-7 dictionary', () => assertXffCaseUnconfirmable(makeDraft7Input()))
  it('draft-8 named policy', () => assertXffCaseUnconfirmable(makeDraft8Input()))
})

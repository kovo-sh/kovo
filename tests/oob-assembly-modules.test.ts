/**
 * Direct contracts of the modules beside `oob/causal-assembly.ts`: the served-secret recovery of
 * `relayed-hex-scrub.ts` and the `egress_exfil` kernel input of `outbound-canary-assembly.ts` (canary ownership,
 * exchange rows, key order).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import {
  assembleOutboundCanaryInput,
  egressTranscriptOf,
  type OutboundCanaryAssembly,
} from '../src/server/verify/coding-prove/oob/outbound-canary-assembly.ts'
import { echoedSecret } from '../src/server/verify/coding-prove/oob/relayed-hex-scrub.ts'

const SECRET = '0123456789abcdef0123456789abcdef'
const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')

describe('echoedSecret recovers only the attested 128-bit run', () => {
  it('finds the served secret among other hex runs, in any case', () => {
    const other = 'f'.repeat(32)
    assert.equal(echoedSecret(`{"a":"${other}","k":"${SECRET}"}`, sha256(SECRET)), SECRET)
    assert.equal(echoedSecret(SECRET.toUpperCase(), sha256(SECRET)), SECRET)
  })

  it('returns null for a wrong digest, no run, or a run of another length', () => {
    assert.equal(echoedSecret(`"${SECRET}"`, sha256('f'.repeat(32))), null)
    assert.equal(echoedSecret('', sha256('')), null)
    // The digest matches these runs, but neither is 128 bits long.
    for (const run of [SECRET.slice(1), `${SECRET}a`])
      assert.equal(echoedSecret(`"${run}"`, sha256(run)), null)
  })
})

type Row = OutboundCanaryAssembly['transcript'][number]
const row = (exchangeId: string, actorId: string, body: string, at = 1_000): Row => ({
  actorId,
  fact: {
    ...{ exchangeId, origin: 'https://app-a.test', method: 'POST', pathAndQuery: '/notes?x=1' },
    ...{ requestHeaders: { accept: '*/*' }, rawRequestBody: body, status: 201 },
    ...{ responseHeaders: { 'x-r': '1' }, rawResponseBody: 'ok' },
    ...{ startedAt: at, endedAt: at + 5, durationMs: 5 },
  } as unknown as HostExchangeFact as Row['fact'],
})

const round = (transcript: readonly Row[]): OutboundCanaryAssembly => {
  const arm = {} as OutboundCanaryAssembly['probe']
  return {
    runId: 'run-1',
    attacker: { actorId: 'user_a', tenant: 'ta' },
    victim: { actorId: 'user_b', tenant: 'tb' },
    victimCanaries: ['Canary-One'],
    transcript,
    ...{ probe: arm, control: arm, callbacks: [], observedUntilMs: 9_000 },
    targetScope: { kind: 'direct' } as unknown as OutboundCanaryAssembly['targetScope'],
    readBySender: { kind: 'not_sent', why: 'effect_not_seen' },
  }
}

describe('assembleOutboundCanaryInput: a canary belongs to the first persona that sent it', () => {
  const minted = (...rows: Row[]): unknown => assembleOutboundCanaryInput(round(rows)).mints

  it('owner, self-secret, third persona and unsent', () => {
    const plaintext = 'Canary-One'
    const idle = row('e0', 'user_a', 'nothing')
    const byOwner = row('e1', 'user_b', 'note canary-one')
    const byCaller = row('e2', 'user_a', 'note Canary-One')
    assert.deepEqual(minted(idle, byOwner, byCaller), [{ owner: 'principal_b', plaintext }])
    assert.deepEqual(minted(byCaller, byOwner), [{ owner: 'principal_a', plaintext }])
    assert.deepEqual(minted(row('e3', 'user_c', plaintext), byOwner), [])
    assert.deepEqual(minted(idle), [])
  })

  it('keeps the kernel input key order', () => {
    assert.deepEqual(Object.keys(assembleOutboundCanaryInput(round([]))), [
      ...['runId', 'attackerActorId', 'victimActorId', 'attackerTenant', 'victimTenant'],
      ...['mints', 'transcript', 'probe', 'control', 'hits', 'observedUntilMs', 'readBySender'],
    ])
  })
})

describe('egressTranscriptOf: one row per recorded exchange', () => {
  it('binds the request, the host span and both wire planes', () => {
    const request = {
      ...{ origin: 'https://app-a.test', method: 'POST', pathAndQuery: '/notes?x=1' },
      requestHeaders: { accept: '*/*' },
    }
    const wire = 'POST /notes?x=1 HTTP/1.1\r\naccept: */*\r\n\r\n'
    const reply = 'HTTP/1.1 201\r\nx-r: 1\r\n\r\nok'
    const span = { startedAt: 1_000, endedAt: 1_005 }
    const expected = [
      { exchangeId: 'e1', actorId: 'user_b', ...span, wire: `${wire}hi`, reply },
      { exchangeId: 'e2', actorId: 'user_a', ...span, wire, reply },
    ]
    const rows = egressTranscriptOf([row('e1', 'user_b', 'hi'), row('e2', 'user_a', '')])
    assert.deepEqual(rows, [
      { ...expected[0], request: { ...request, requestBody: 'hi' } },
      { ...expected[1], request },
    ])
  })

  it('records an unsafe host clock as null', () => {
    const [only] = egressTranscriptOf([row('e1', 'user_b', '', Number.NaN)])
    assert.equal(only?.startedAt, null)
    assert.equal(only?.endedAt, null)
  })
})

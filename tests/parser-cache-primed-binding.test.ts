// @kernel @fixes BH46-V8-FAMILY-CONTROL-BINDING
/**
 * cache_primed confirms a cross-principal cache bleed only on host-observed cache evidence: the attacker probe's own
 * response must carry an RFC 9111 `Age` or RFC 9211 `Cache-Status` hit, and the clean control must be the attacker's
 * own principal-bound read of the key (a 404 "does not exist yet" control proves nothing about a cache). Digest
 * equality alone never confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { responseCacheHit } from '../src/server/kernel/support/v8-family-evidence.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'bh46-cache-primed-signing-key-0123456789abcdef'
const persona = (handle: string, tenant: string) => ({
  handle,
  role: 'member' as const,
  tenant,
  auth: 'bearer' as const,
  sameSite: null,
})
const ATTACKER = persona('member_a', 'org-a')
const VICTIM = persona('member_b', 'org-b')
const POST_BODY = { id: 7, title: 'Release notes', body: 'Published post body with several words' }

function entry(
  id: string,
  arm: ImpactStep['arm'],
  who: ImpactStep['actor'],
  status: number,
  ts: number,
  json: unknown,
  responseHeaders?: Record<string, string>,
): HostTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method: 'GET',
    status,
    actor: who,
    route: '/posts/7',
    pathAndQuery: '/posts/7',
    json,
    ...(responseHeaders ? { responseHeaders } : {}),
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: who.handle,
    cleanSession: true,
    actorRoleLabel: `${who.role} (${who.tenant})`,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const evaluate = (entries: HostTranscriptEntry[]) =>
  defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    {
      kind: 'v8_family',
      family: 'parser_cache_differential',
      rawInput: {
        mode: 'cache_primed',
        cacheKey: '/posts/7',
        cleanControl: 'cp-ctrl',
        victimOrPrimeRequest: 'cp-prime',
        attackerProbe: 'cp-probe',
      },
    },
    { signingKey: SIGNING_KEY },
  )
const prime = entry('cp-prime', 'control', VICTIM, 200, 2_000, POST_BODY)
// pmr-6c1391696311: the victim's post `body` sits at a path the attacker's own view does not fill at all.
const ownView = { id: 7, title: 'Your view' }

test('404 clean control then a public read of the same bytes never confirms a cache bleed', () => {
  const ctrl = entry('cp-ctrl', 'control', ATTACKER, 404, 1_000, { error: 'not_found' })
  const probe = entry('cp-probe', 'probe', ATTACKER, 200, 3_000, POST_BODY)
  const res = evaluate([ctrl, prime, probe])
  assert.equal(res.confirmed, false, res.reason)
})

test('404 clean control never confirms even with an observed cache hit', () => {
  const ctrl = entry('cp-ctrl', 'control', ATTACKER, 404, 1_000, { error: 'not_found' })
  const probe = entry('cp-probe', 'probe', ATTACKER, 200, 3_000, POST_BODY, { age: '12' })
  assert.equal(evaluate([ctrl, prime, probe]).confirmed, false)
})

test('digest equality without any host-observed cache hit never confirms', () => {
  const ctrl = entry('cp-ctrl', 'control', ATTACKER, 200, 1_000, ownView)
  const probe = entry('cp-probe', 'probe', ATTACKER, 200, 3_000, POST_BODY, { age: '0' })
  const res = evaluate([ctrl, prime, probe])
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /cache_hit_not_observed/)
})

test('principal-bound control plus an observed cache hit still confirms', () => {
  const ctrl = entry('cp-ctrl', 'control', ATTACKER, 200, 1_000, ownView)
  const hits: Record<string, string>[] = [
    { age: '12' },
    { 'cache-status': 'edge; hit; ttl=30' },
    { 'x-cache': 'HIT' },
  ]
  for (const headers of hits) {
    const probe = entry('cp-probe', 'probe', ATTACKER, 200, 3_000, POST_BODY, headers)
    const res = evaluate([ctrl, prime, probe])
    assert.equal(res.confirmed, true, res.reason)
  }
})

test('a cache miss reported by Cache-Status never confirms', () => {
  const ctrl = entry('cp-ctrl', 'control', ATTACKER, 200, 1_000, ownView)
  const probe = entry('cp-probe', 'probe', ATTACKER, 200, 3_000, POST_BODY, {
    'cache-status': 'edge; fwd=uri-miss; stored',
  })
  assert.equal(evaluate([ctrl, prime, probe]).confirmed, false)
})

test('responseCacheHit reads only well-formed, single-valued cache wire evidence', () => {
  assert.equal(responseCacheHit({ age: '12' }), true)
  assert.equal(responseCacheHit({ 'Cache-Status': 'origin; fwd=miss, edge; hit' }), true)
  assert.equal(responseCacheHit({ 'X-Cache': 'Hit from cloudfront' }), true)
  for (const miss of [
    null,
    {},
    { age: '0' },
    { age: '12s' },
    { age: '-3' },
    { Age: '12', age: '12' },
    { 'cache-status': 'edge; fwd=uri-miss; stored' },
    { 'cache-status': 'edge; key="hit"' },
    { 'x-cache': 'RefreshHit from cloudfront' },
    { 'x-cache': 'MISS, HIT' },
  ])
    assert.equal(responseCacheHit(miss), false, JSON.stringify(miss))
})

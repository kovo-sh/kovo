// @kernel @fixes BH62
/**
 * cache_primed binds the 2xx clean control to the decoded operation of the attacker probe. On a single-endpoint RPC
 * protocol, an attacker's clean control of another method never returns the cached bytes, so it cannot show the key
 * was hidden from that principal; only a same-operation clean control can.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'bh62-cache-primed-operation-key-0123456789abcdef'
const persona = (handle: string, tenant: string) => ({
  handle,
  role: 'member' as const,
  tenant,
  auth: 'bearer' as const,
  sameSite: null,
})
const ATTACKER = persona('member_a', 'org-a')
const VICTIM = persona('member_b', 'org-b')
const BANNER = { jsonrpc: '2.0', id: 1, result: { text: 'Quarterly notice for org-b staff only' } }
const rpc = (method: string) => ({ jsonrpc: '2.0', id: 1, method, params: {} })

function entry(
  id: string,
  arm: ImpactStep['arm'],
  who: ImpactStep['actor'],
  ts: number,
  method: string,
  json: unknown,
  responseHeaders?: Record<string, string>,
): HostTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method: 'POST',
    status: 200,
    actor: who,
    route: '/rpc',
    pathAndQuery: '/rpc',
    json,
    requestJson: rpc(method),
    // FIX-CACHE-BLEED-ALL-UNAUTH-PAIR-FP: each principal presents its own wire credential (labels alone never bind).
    requestHeaders: {
      'content-type': 'application/json',
      authorization: `Bearer bh62-${who.handle}`,
    },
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
        cacheKey: '/rpc',
        cleanControl: 'cp-ctrl',
        victimOrPrimeRequest: 'cp-prime',
        attackerProbe: 'cp-probe',
      },
    },
    { signingKey: SIGNING_KEY },
  )
const prime = entry('cp-prime', 'control', VICTIM, 2_000, 'getBanner', BANNER)
const probe = entry('cp-probe', 'probe', ATTACKER, 3_000, 'getBanner', BANNER, { age: '12' })

test('a 2xx clean control of another RPC method never confirms a cache bleed', () => {
  const ctrl = entry('cp-ctrl', 'control', ATTACKER, 1_000, 'ping', {
    jsonrpc: '2.0',
    id: 1,
    result: 'pong',
  })
  const res = evaluate([ctrl, prime, probe])
  assert.equal(res.confirmed, false, res.reason)
})

test('a same-operation clean control with the attacker view still confirms', () => {
  // pmr-6c1391696311: the victim's banner text sits at a path the attacker's own view does not fill at all.
  const own = { jsonrpc: '2.0', id: 1, result: null }
  const ctrl = entry('cp-ctrl', 'control', ATTACKER, 1_000, 'getBanner', own)
  const res = evaluate([ctrl, prime, probe])
  assert.equal(res.confirmed, true, res.reason)
})

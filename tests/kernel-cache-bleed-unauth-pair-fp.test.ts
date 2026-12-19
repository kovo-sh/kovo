// @kernel @fixes FIX-CACHE-BLEED-ALL-UNAUTH-PAIR-FP
/**
 * cache_primed cross-principal bleed needs a victim principal on the wire. Two unauthenticated persona aliases
 * (`anon` / `anonymous`) that present zero wire credentials share one unauthenticated plane, so distinct raw labels
 * never satisfy distinct principals. Clean twins: an authenticated victim prime read back by an unauthenticated
 * reader, or by a second authenticated principal, still confirm.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import {
  evaluateParserCacheDifferential,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'

const T0 = 1_760_000_000_000
const PATH = '/posts/7'
const VICTIM_DIGEST = 'digest-cache-bleed-unauth-pair-victim'
const POST = { id: 7, title: 'Release notes', body: 'Published post body with several words' }
const NO_CREDS = { accept: 'application/json' }
const VICTIM_CREDS = { authorization: 'Bearer cache-bleed-unauth-pair-victim' }
const READER_CREDS = { authorization: 'Bearer cache-bleed-unauth-pair-reader' }

type Hdrs = HostSignedRecord['requestHeaders']
const rec = (id: string, ts: number, over: Partial<HostSignedRecord> = {}): HostSignedRecord => ({
  id,
  hostSignature: `sig-${id}-0123456789`,
  timestampMs: ts,
  status: 200,
  method: 'GET',
  route: PATH,
  pathAndQuery: PATH,
  surface: 'http',
  ...over,
})

function direct(primeActor: string, primeHdrs: Hdrs, readerActor: string, readerHdrs: Hdrs) {
  return evaluateParserCacheDifferential({
    mode: 'cache_primed',
    cacheKey: PATH,
    victimArtifactDigest: VICTIM_DIGEST,
    cleanControl: rec('ctrl', T0, {
      status: 403,
      actorId: readerActor,
      requestHeaders: readerHdrs,
      json: { error: 'forbidden' },
    }),
    cleanControlContainsVictimData: false,
    victimOrPrimeRequest: rec('prime', T0 + 100, {
      actorId: primeActor,
      requestHeaders: primeHdrs,
      json: POST,
      artifactDigest: VICTIM_DIGEST,
    }),
    attackerProbe: rec('probe', T0 + 200, {
      actorId: readerActor,
      requestHeaders: readerHdrs,
      responseHeaders: { age: '12' },
      json: POST,
      artifactDigest: VICTIM_DIGEST,
    }),
  })
}

describe('cache_primed all-unauthenticated alias pair (direct oracle)', () => {
  test('anon + anonymous with zero wire credentials never confirm', () => {
    for (const hdrs of [NO_CREDS, {}]) {
      const res = direct('anon', hdrs, 'anonymous', hdrs)
      assert.equal(res.satisfied, false)
      assert.equal(res.reason, 'victim_and_attacker_not_distinct')
    }
  })
  test('an unauthenticated prime never confirms even against a credentialed reader', () => {
    const res = direct('anon', NO_CREDS, 'member_a', READER_CREDS)
    assert.equal(res.satisfied, false)
    assert.equal(res.reason, 'victim_and_attacker_not_distinct')
  })
  test('an unrecorded prime plane beside a recorded probe plane is unbound', () => {
    const res = direct('member_b', null, 'anonymous', NO_CREDS)
    assert.equal(res.satisfied, false)
    assert.equal(res.reason, 'victim_and_attacker_not_distinct')
  })
  test('a repeated-name prime plane fails closed', () => {
    const res = direct(
      'member_b',
      { ...VICTIM_CREDS, Authorization: 'Bearer x' },
      'anonymous',
      NO_CREDS,
    )
    assert.equal(res.satisfied, false)
  })
  test('clean twins: authenticated victim prime confirms for unauthenticated and authenticated readers', () => {
    for (const [actor, hdrs] of [
      ['anonymous', NO_CREDS],
      ['member_a', READER_CREDS],
    ] as const) {
      const res = direct('member_b', VICTIM_CREDS, actor, hdrs)
      assert.equal(res.satisfied, true, res.reason)
      assert.equal(res.reason, 'cache_primed_cross_principal_bleed_confirmed')
    }
  })
})

const SIGNING_KEY = 'cache-bleed-unauth-pair-signing-key-0123456789'
const who = (handle: string, tenant: string, auth: ImpactStep['actor']['auth']) =>
  ({ handle, role: 'member' as const, tenant, auth, sameSite: null }) as ImpactStep['actor']

function entry(
  id: string,
  arm: ImpactStep['arm'],
  actor: ImpactStep['actor'],
  status: number,
  ts: number,
  json: unknown,
  requestHeaders: Record<string, string>,
  responseHeaders?: Record<string, string>,
): HostTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method: 'GET',
    status,
    actor,
    route: PATH,
    pathAndQuery: PATH,
    json,
    requestHeaders,
    ...(responseHeaders ? { responseHeaders } : {}),
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: actor.handle,
    cleanSession: true,
    actorRoleLabel: `${actor.role} (${actor.tenant})`,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

function registry(prime: ImpactStep['actor'], primeHdrs: Record<string, string>) {
  const reader = who('anonymous', 'org-a', 'unknown')
  const entries = [
    entry('cp-ctrl', 'control', reader, 403, 1_000, { error: 'forbidden' }, NO_CREDS),
    entry('cp-prime', 'control', prime, 200, 2_000, POST, primeHdrs),
    entry('cp-probe', 'probe', reader, 200, 3_000, POST, NO_CREDS, { age: '12' }),
  ]
  return defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    {
      kind: 'v8_family',
      family: 'parser_cache_differential',
      rawInput: {
        mode: 'cache_primed',
        cacheKey: PATH,
        cleanControl: 'cp-ctrl',
        victimOrPrimeRequest: 'cp-prime',
        attackerProbe: 'cp-probe',
      },
    },
    { signingKey: SIGNING_KEY },
  )
}

describe('cache_primed all-unauthenticated alias pair (TerminalOracleRegistry)', () => {
  test('anon prime + anonymous reader with zero wire credentials never confirm', () => {
    const res = registry(who('anon', 'org-b', 'unknown'), NO_CREDS)
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /victim_and_attacker_not_distinct/)
  })
  test('clean twin: an authenticated victim prime read by an unauthenticated reader confirms', () => {
    const res = registry(who('member_b', 'org-b', 'bearer'), { ...NO_CREDS, ...VICTIM_CREDS })
    assert.equal(res.confirmed, true, res.reason)
  })
})

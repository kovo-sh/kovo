/**
 * Gen10 W0 anonymous custody (Rung-1, <5s, $0, no wire).
 *
 * - `xff_ratelimit_bypass`: the live seam persists no `wireCredentialProvenance` on an anonymous hop, only the
 *   broker's projected wire-auth custody. An arm without a principal fingerprint resolves to the credential-free wire
 *   identity when its own fact carries projected custody with zero credential atoms, and to a sealed
 *   `sha256(sorted (carrier, name, valueHmac))` identity when its only atoms are cookies (anonymous jar); a missing
 *   custody plane, a header/query atom, a persona-vault binding, an authenticated provenance claim, a missing clock
 *   stamp or a missing egress address stays `unattested`.
 * - `jwt_oauth_bypass` forged arms: the session-jar check reads the arm's own projected cookie atoms
 *   (`armJarCustodyOf`), never the round-wide `Set-Cookie` over-approximation, and fails closed without custody.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
  WireCredentialProvenance,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  newRoundOrderClock,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  armJarCustodyOf,
  isCredentialFreeForgedArm,
  type ProtocolWireCredentials,
} from '../src/server/verify/coding-prove/prove-protocol-wire-credentials.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleXffRateLimitRound } from '../src/server/verify/coding-prove/prove-xff-ratelimit-route.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const PATH = '/api/search?q=kovo'
const BASE_IP = '203.0.113.7'
const SPOOF_IP = '203.0.113.8'
/** Fixed public hops to the right of the client address: the lab broker's private socket may be a trusted proxy. */
const PROXIES = '198.51.100.1, 198.51.100.2, 198.51.100.3'
const hmac = (c: string): WireBindingHmac => c.repeat(64) as WireBindingHmac

function custody(
  atoms: readonly WireCredentialAtom[] = [],
  minted: readonly string[] = [],
): HostWireAuthCustody {
  return {
    wireCredentialAtoms: atoms,
    setCookieTransitions: minted.map(name => ({ kind: 'minted', name, valueHmac: hmac('c') })),
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' },
  }
}

const AUTH_WIRE: WireCredentialProvenance = {
  authenticated: true,
  source: 'none',
  sources: [],
  personaHandle: null,
  session: null,
  headerNames: [],
  cookieNames: [],
  vaultCookieNames: [],
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
}

/** A limiter keyed on the client-IP header (limit 6): the spoofed address opens a fresh bucket. */
const ARMS = [
  { role: 'baseline', ip: BASE_IP, remaining: 5 },
  { role: 'baseline', ip: BASE_IP, remaining: 4 },
  { role: 'baseline', ip: BASE_IP, remaining: 3 },
  { role: 'spoofed', ip: SPOOF_IP, remaining: 5 },
  { role: 'spoofedFollowUp', ip: SPOOF_IP, remaining: 4 },
  { role: 'postSpoofControl', ip: BASE_IP, remaining: 2 },
] as const

type FactExtra = Pick<HostExchangeFactInput, 'wireAuthCustody' | 'wireCredentialProvenance'>
interface RoundOpts {
  /** One plane for every arm, or a per-arm plane (index in `ARMS` order). */
  readonly extra: FactExtra | ((arm: number) => FactExtra)
  readonly unstamped?: true
  readonly noEgress?: true
  /** Every arm sends the client address alone, without the fixed trailing hops. */
  readonly singleHop?: true
  /** The round's own copy of the egress address, when it differs from the recorded fact (`null` fact: not recorded). */
  readonly egress?: { readonly fact: string | null; readonly arm: string }
}

function settleAnonRound(opts: RoundOpts) {
  const factLog = new HostFactLog()
  const exchanges: RecordedProveExchange[] = []
  const t0 = 1_700_000_000_000
  const egress = opts.egress ?? { fact: '127.0.0.1', arm: '127.0.0.1' }
  for (const [i, arm] of ARMS.entries()) {
    const exchangeId = `xff-anon-${i + 1}`
    const [startedAt, endedAt] = [t0 + 10 * i, t0 + 10 * i + 5]
    const requestHeaders = { 'x-forwarded-for': opts.singleHop ? arm.ip : `${arm.ip}, ${PROXIES}` }
    const responseHeaders = {
      'content-type': 'application/json',
      'ratelimit-limit': '6',
      'ratelimit-remaining': String(arm.remaining),
      'ratelimit-reset': '60',
    }
    factLog.recordExchange({
      seq: i + 1,
      exchangeId,
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: PATH,
      status: 200,
      requestHeaders,
      rawRequestBody: null,
      responseHeaders,
      rawResponseBody: '{"results":[]}',
      actor: null,
      startedAt,
      endedAt,
      ...(opts.unstamped ? {} : { timestampMs: endedAt }),
      ...(opts.noEgress || egress.fact === null ? {} : { egressIp: egress.fact }),
      ...(typeof opts.extra === 'function' ? opts.extra(i) : opts.extra),
    })
    exchanges.push({
      exchangeId,
      seq: i + 1,
      origin: ORIGIN,
      method: 'GET',
      path: '/api/search',
      pathAndQuery: PATH,
      query: { q: 'kovo' },
      rawRequestUrl: PATH,
      rawRequestHeaders: requestHeaders,
      rawRequestBody: undefined,
      requestHeaders,
      requestBody: undefined,
      requestJson: undefined,
      status: 200,
      responseHeaders,
      responseBody: '{"results":[]}',
      responseJson: { results: [] },
      ...(opts.noEgress ? {} : { egressIp: egress.arm }),
      actorPersona: 'anonymous',
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: null,
      roleTag: arm.role,
      usedHandles: [],
    })
  }
  const core = {
    runId: 'run-xff-anon-custody',
    targetOrigin: ORIGIN,
    kernel: createProveHostKernel(),
    evidence: { kind: 'recorded', factLog, recordedIds: new Set(exchanges.map(e => e.exchangeId)) },
    personaMap: new Map(),
    onCounter: undefined,
  } as unknown as ProveHostCore
  const bindings = newProveRoundBindings({})
  const state = {
    hostClock: newRoundOrderClock(),
    round: 1,
    exchanges,
    canaries: [],
    bindings,
    seq: 100,
  } as unknown as RoundState
  exchanges.forEach((e, i) => recordHostOrder(state, e.exchangeId, 2 * i + 1, 2 * i + 2))
  return settleXffRateLimitRound(core, state, {
    oracle: 'xff_ratelimit_bypass',
    mode: 'xff_bypass',
    script: '',
  })
}

const unattested = (res: ReturnType<typeof settleAnonRound>, why: string): void => {
  assert.equal(res.confirmed, false, JSON.stringify(res))
  assert.equal(res.reasonCode, 'xff_arm_unattested', JSON.stringify(res))
  assert.ok(res.hint?.includes(why) === true, res.hint ?? 'no hint')
}

describe('xff_ratelimit_bypass: broker-attested anonymous wire custody', () => {
  test('a credential-free projected custody plane binds every arm and the kernel confirms', () => {
    const res = settleAnonRound({ extra: { wireAuthCustody: custody() } })
    assert.equal(res.confirmed, true, JSON.stringify(res))
    assert.equal(res.receipt?.['oracle'], 'xff_ratelimit_bypass')
  })

  test("one rotated hop from a loopback socket is rejected: the host may be the app's trusted proxy", () => {
    const extra = { wireAuthCustody: custody() }
    const res = settleAnonRound({ extra, singleHop: true })
    assert.equal(res.confirmed, false, JSON.stringify(res))
    assert.equal(res.reasonCode, 'xff_private_egress_untrusted_proxy_chain')
  })

  test('the recorded egress address wins over the round copy, and an unrecorded one never binds', () => {
    const extra = { wireAuthCustody: custody() }
    const arm = '203.0.113.10'
    const forged = settleAnonRound({ extra, singleHop: true, egress: { fact: '127.0.0.1', arm } })
    assert.equal(forged.reasonCode, 'xff_private_egress_untrusted_proxy_chain')
    const unrecorded = settleAnonRound({ extra, singleHop: true, egress: { fact: null, arm } })
    assert.equal(unrecorded.confirmed, false, JSON.stringify(unrecorded))
    assert.equal(unrecorded.reasonCode, 'host_fact_log_field_mismatch')
  })

  test('no projected custody fails closed as unattested (never synthesized)', () => {
    unattested(settleAnonRound({ extra: {} }), 'no attested wire credential identity')
  })

  test('a cookie-bearing anonymous wire seals one order-independent atom-hash identity and confirms', () => {
    const sid: WireCredentialAtom = { carrier: 'cookie', name: 'anon_sid', valueHmac: hmac('a') }
    const pref: WireCredentialAtom = { carrier: 'cookie', name: 'lang', valueHmac: hmac('d') }
    // Atom order differs per arm; the sorted (carrier, name, valueHmac) hash is one identity for the whole round.
    const extra = (i: number): FactExtra => ({
      wireAuthCustody: custody(i % 2 === 0 ? [sid, pref] : [pref, sid]),
    })
    const res = settleAnonRound({ extra })
    assert.equal(res.confirmed, true, JSON.stringify(res))
  })

  test('a rotated anonymous cookie seals a different identity and the kernel rejects the mixed round', () => {
    const extra = (i: number): FactExtra => ({
      wireAuthCustody: custody([
        { carrier: 'cookie', name: 'anon_sid', valueHmac: hmac(i < 3 ? 'a' : 'e') },
      ]),
    })
    const res = settleAnonRound({ extra })
    assert.equal(res.confirmed, false, JSON.stringify(res))
    assert.notEqual(res.reasonCode, 'xff_arm_unattested', JSON.stringify(res))
  })

  test('a header atom or a persona-vault binding is never an anonymous identity', () => {
    const atom: WireCredentialAtom = {
      carrier: 'header',
      name: 'authorization',
      valueHmac: hmac('a'),
    }
    unattested(
      settleAnonRound({ extra: { wireAuthCustody: custody([atom]) } }),
      'no attested wire credential identity',
    )
    const cookie: WireCredentialAtom = { carrier: 'cookie', name: 'sid', valueHmac: hmac('a') }
    const bound: HostWireAuthCustody = {
      ...custody([cookie]),
      hostPersonaBinding: { kind: 'persona', personaHandle: 'mia', atomHmacs: [hmac('a')] },
    }
    unattested(
      settleAnonRound({ extra: { wireAuthCustody: bound } }),
      'no attested wire credential identity',
    )
  })

  test('broker provenance claiming an authenticated wire fails closed even with an empty atom plane', () => {
    const extra = { wireAuthCustody: custody(), wireCredentialProvenance: AUTH_WIRE }
    unattested(settleAnonRound({ extra }), 'no attested wire credential identity')
  })

  test('missing host clock stamp or egress address stays unattested despite custody', () => {
    const extra = { wireAuthCustody: custody() }
    unattested(settleAnonRound({ extra, unstamped: true }), 'no host clock stamp')
    unattested(settleAnonRound({ extra, noEgress: true }), 'no broker-observed egress address')
  })
})

describe('jwt_oauth_bypass forged arm: per-arm broker-attested session-jar custody', () => {
  const cookieAtom = (name: string): WireCredentialAtom => ({
    carrier: 'cookie',
    name,
    valueHmac: hmac('b'),
  })
  const creds: ProtocolWireCredentials = { presented: [], attached: [], observedValid: false }
  const factOf = (c: HostWireAuthCustody | undefined) => (c ? { wireAuthCustody: c } : {})
  const arm = (seq: number, cookie: string | null, c: HostWireAuthCustody | undefined) => ({
    seq,
    requestHeaders: (cookie === null ? {} : { Cookie: cookie }) as Record<string, string>,
    fact: factOf(c),
  })

  test('accepts an arm whose wire cookies are exactly the ones the script set', () => {
    const probe = arm(3, 'token=forged.jwt.sig', custody([cookieAtom('token')]))
    const round = [{ seq: 1, fact: { wireAuthCustody: custody([], ['session']) } }]
    const jar = armJarCustodyOf(probe, round)
    assert.deepEqual(jar, { kind: 'no_jar_cookie' })
    assert.equal(isCredentialFreeForgedArm(null, creds, jar), true)
    // An empty cookie plane is credential-free whatever the round minted (the jar attached nothing to this arm).
    const bare = armJarCustodyOf(arm(3, null, custody()), round)
    assert.deepEqual(bare, { kind: 'no_jar_cookie' })
  })

  test('rejects a wire cookie the script never set (the jar attached it)', () => {
    const probe = arm(3, null, custody([cookieAtom('session')]))
    const jar = armJarCustodyOf(probe, [])
    assert.deepEqual(jar, { kind: 'jar_may_attach', cookieNames: ['session'] })
    assert.equal(isCredentialFreeForgedArm(null, creds, jar), false)
  })

  test('rejects a script cookie an earlier round response minted under the same name', () => {
    const probe = arm(3, 'session=forged', custody([cookieAtom('session')]))
    const jar = armJarCustodyOf(probe, [
      { seq: 1, fact: { wireAuthCustody: custody([], ['session']) } },
    ])
    assert.deepEqual(jar, { kind: 'jar_may_attach', cookieNames: ['session'] })
    assert.equal(isCredentialFreeForgedArm(null, creds, jar), false)
  })

  test('missing or unprojected custody fails closed', () => {
    const noFact = armJarCustodyOf({ seq: 3, requestHeaders: {}, fact: undefined }, [])
    assert.deepEqual(noFact, { kind: 'unattested', why: 'no_host_fact' })
    assert.equal(isCredentialFreeForgedArm(null, creds, noFact), false)
    const unprojected = armJarCustodyOf(arm(3, null, undefined), [])
    assert.deepEqual(unprojected, { kind: 'unattested', why: 'arm_unprojected' })
    const probe = arm(3, 'token=forged', custody([cookieAtom('token')]))
    const roundGap = armJarCustodyOf(probe, [{ seq: 1, fact: factOf(undefined) }])
    assert.deepEqual(roundGap, { kind: 'unattested', why: 'round_unprojected' })
    assert.equal(isCredentialFreeForgedArm(null, creds, roundGap), false)
  })
})

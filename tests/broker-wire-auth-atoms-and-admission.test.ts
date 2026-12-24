/**
 * C92 W0-B1: pre-redaction broker wire-auth atoms (run-scoped HMAC), wordlist-free caller-auth admission
 * (`CallerAuthAdmission`: unsecured JWS structural, signed JWS only via the host derivation ledger), the
 * non-shaping synthetic API-key control header, and full-leaf ephemeral-token digesting within registered budgets.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { extractCandidateEphemeralTokens } from '../src/server/boundary/transport/broker-ephemeral-tokens.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import {
  resolveSyntheticApiKeyHeaderName,
  validateCallerHeaders,
} from '../src/server/boundary/transport/request-admission-headers.ts'
import {
  isRoundEphemeralJarSessionKey,
  roundEphemeralJarSessionKey,
} from '../src/server/boundary/transport/broker-jar-csrf-preflight.ts'
import {
  BrokerWireAuthCustody,
  DERIVED_JWT_HANDLE_ADMITTED_EVENT,
  hostWireAuthCustodyOf,
  WIRE_AUTH_ATOMS_PROJECTED_EVENT,
  projectWireAuthCustody,
  type WireAuthCustodyInput,
} from '../src/server/boundary/transport/wire-auth-atoms.ts'
import {
  roundReadbackJarSessionKey,
  roundSessionBrokerHandle,
} from '../src/server/broker-session-isolation.ts'
import { sessionScopeOf } from '../src/server/core/auth/principal-binding.ts'
import { EPHEMERAL_TOKEN_SCAN_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')
const b64u = (v: unknown): string => Buffer.from(JSON.stringify(v), 'utf8').toString('base64url')
const jws = (header: Record<string, unknown>, claims: Record<string, unknown>, sigBytes: number) =>
  `${b64u(header)}.${b64u(claims)}.${Buffer.alloc(sigBytes, 7).toString('base64url')}`

const ORIGIN = 'https://app.wireauth.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const PERSONA_JWT = jws({ alg: 'HS256', typ: 'JWT' }, { sub: 'user-1', role: 'member' }, 32)

type Ev = { kind: string; detail: Record<string, unknown> | undefined }

function eventStore(events: Ev[]) {
  return {
    insertSecondOrderCanary: () => {
      throw new Error('unused')
    },
    event: (_r: string | null, kind: string, _m: string, detail?: Record<string, unknown>) =>
      void events.push({ kind, detail }),
  }
}

describe('projectWireAuthCustody: run-scoped broker HMAC atoms', () => {
  const input = (overrides: Partial<WireAuthCustodyInput> = {}): WireAuthCustodyInput => ({
    outboundHeaders: {
      authorization: `Bearer ${PERSONA_JWT}`,
      cookie: 'sid=abc123; theme=dark',
      'x-request-id': 'r-1',
    },
    attestedHeaderNames: [],
    url: new URL(`${ORIGIN}/api?api_key=vault-key-0123&page=2`),
    secrets: [{ value: 'vault-key-0123', placeholder: '[persona:key:secret]' }],
    rawResponseHeaders: {
      'set-cookie': [
        'sid=next-gen-1; Path=/; HttpOnly',
        'old=; Max-Age=0',
        'gone=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT',
      ],
    },
    nowMs: 1_700_000_000_000,
    jar: { kind: 'other' },
    callerAuthHeaderNames: [],
    authMutated: false,
    hostCookieSlotSwapped: false,
    vault: { kind: 'no_vault_credential' },
    ...overrides,
  })

  test('header, cookie and provenance-only query atoms bind values under a keyed HMAC, never a bare digest', () => {
    const custody = new BrokerWireAuthCustody()
    const events: Ev[] = []
    const out = projectWireAuthCustody(custody, eventStore(events), 'run-a', input())
    assert.deepEqual(
      out.wireCredentialAtoms.map(a => `${a.carrier}:${a.name}`),
      ['cookie:sid', 'cookie:theme', 'header:authorization', 'query:api_key'],
    )
    const authz = out.wireCredentialAtoms.find(a => a.carrier === 'header')!
    assert.notEqual(authz.valueHmac, sha256(`Bearer ${PERSONA_JWT}`))
    assert.equal(authz.valueHmac, custody.bind('run-a', `Bearer ${PERSONA_JWT}`))
    assert.equal(JSON.stringify(out).includes('vault-key-0123'), false, 'no value leaves custody')
    assert.deepEqual(
      out.setCookieTransitions.map(t => `${t.kind}:${t.name}`),
      ['minted:sid', 'cleared:old', 'cleared:gone'],
    )
    const minted = out.setCookieTransitions[0]
    assert.equal(minted?.kind === 'minted' && minted.valueHmac, custody.bind('run-a', 'next-gen-1'))
    assert.deepEqual(events, [
      {
        kind: WIRE_AUTH_ATOMS_PROJECTED_EVENT,
        detail: {
          runId: 'run-a',
          headerAtoms: 1,
          cookieAtoms: 2,
          queryAtoms: 1,
          preRunVaultAtoms: 0,
          guestAtoms: 0,
          minted: 1,
          cleared: 2,
        },
      },
    ])
  })

  test('HMAC keys are run-scoped and re-minted after disposeRun', () => {
    const custody = new BrokerWireAuthCustody()
    const a1 = custody.bind('run-a', PERSONA_JWT)
    assert.equal(custody.bind('run-a', PERSONA_JWT), a1, 'stable within one run')
    assert.notEqual(custody.bind('run-b', PERSONA_JWT), a1, 'never comparable across runs')
    custody.disposeRun('run-a')
    assert.notEqual(custody.bind('run-a', PERSONA_JWT), a1, 'disposed key never returns')
  })

  test('no credential plane and no Set-Cookie: empty custody, no event', () => {
    const events: Ev[] = []
    const out = projectWireAuthCustody(new BrokerWireAuthCustody(), eventStore(events), 'run-a', {
      ...input(),
      outboundHeaders: { accept: 'application/json' },
      url: new URL(`${ORIGIN}/api?page=2`),
      rawResponseHeaders: {},
    })
    assert.deepEqual(out, { wireCredentialAtoms: [], setCookieTransitions: [] })
    assert.deepEqual(events, [])
  })
})

describe('DJ-7 S2 guest cookie provenance (jar ledger, never a cookie name)', () => {
  const CONTROL = roundSessionBrokerHandle(roundEphemeralJarSessionKey('r1:7', 'control'))
  const CLOSURE = roundSessionBrokerHandle(roundEphemeralJarSessionKey('r1:7', 'closure'))
  const RUN = 'run-guest'
  const hop = (over: Partial<WireAuthCustodyInput> = {}): WireAuthCustodyInput => ({
    outboundHeaders: {},
    attestedHeaderNames: [],
    url: new URL(`${ORIGIN}/admin/login`),
    secrets: [],
    rawResponseHeaders: {},
    nowMs: 1_700_000_000_000,
    vault: { kind: 'no_vault_credential' },
    jar: { kind: 'round_ephemeral', session: CONTROL },
    callerAuthHeaderNames: [],
    authMutated: false,
    hostCookieSlotSwapped: false,
    ...over,
  })
  const mint = (...lines: string[]) => ({ rawResponseHeaders: { 'set-cookie': lines } })
  const guestOf = (custody: BrokerWireAuthCustody, over: Partial<WireAuthCustodyInput>) =>
    hostWireAuthCustodyOf(projectWireAuthCustody(custody, undefined, RUN, hop(over)), null)
      .guestAtomHmacs ?? []

  test('ephemeral jar classifier: host-minted control / closure keys and their broker handles only', () => {
    assert.equal(
      isRoundEphemeralJarSessionKey(roundEphemeralJarSessionKey('r1:7', 'control')),
      true,
    )
    assert.equal(isRoundEphemeralJarSessionKey(CONTROL), true)
    assert.equal(isRoundEphemeralJarSessionKey(CLOSURE), true)
    assert.notEqual(CONTROL, CLOSURE)
    assert.match(CONTROL, /^[a-z0-9_-]{1,32}$/)
    assert.equal(sessionScopeOf(CONTROL)?.kind, 'round_jar')
    assert.equal(isRoundEphemeralJarSessionKey(roundSessionBrokerHandle('r1:7')), false)
    assert.equal(isRoundEphemeralJarSessionKey(roundReadbackJarSessionKey('r1:7')), false)
    assert.equal(isRoundEphemeralJarSessionKey('r1:7'), false)
    assert.equal(isRoundEphemeralJarSessionKey('jar-control-zz'), false)
    assert.equal(isRoundEphemeralJarSessionKey(undefined), false)
  })

  test('a cookie minted on a guest-only control-jar hop is an ephemeral_guest atom when it rides that jar back', () => {
    const custody = new BrokerWireAuthCustody()
    const events: Ev[] = []
    const warm = projectWireAuthCustody(custody, eventStore(events), RUN, {
      ...hop(mint('app_session=guest-1; Path=/; HttpOnly', 'XSRF-TOKEN=tok-1; Path=/')),
    })
    assert.equal(warm.wireCredentialAtoms.length, 0)
    const write = projectWireAuthCustody(
      custody,
      eventStore(events),
      RUN,
      hop({ outboundHeaders: { cookie: 'app_session=guest-1; XSRF-TOKEN=tok-1' } }),
    )
    assert.deepEqual(
      write.wireCredentialAtoms.map(a => a.jarOrigin),
      ['ephemeral_guest', 'ephemeral_guest'],
    )
    const host = hostWireAuthCustodyOf(write, null)
    assert.deepEqual(
      [...(host.guestAtomHmacs ?? [])].sort(),
      write.wireCredentialAtoms.map(a => a.valueHmac).sort(),
    )
    assert.equal(events.at(-1)?.detail?.guestAtoms, 2)
    // The same value on another jar (or the closure jar) is never a guest stamp.
    assert.deepEqual(
      guestOf(custody, {
        jar: { kind: 'other' },
        outboundHeaders: { cookie: 'app_session=guest-1' },
      }),
      [],
    )
    const other = new BrokerWireAuthCustody()
    projectWireAuthCustody(other, undefined, RUN, hop(mint('app_session=guest-1')))
    assert.deepEqual(
      guestOf(other, {
        jar: { kind: 'round_ephemeral', session: CLOSURE },
        outboundHeaders: { cookie: 'app_session=guest-1' },
      }),
      [],
    )
  })

  test('a header carrier, caller auth, auth mutation or vault credential is never guest and taints its mints', () => {
    for (const over of [
      { outboundHeaders: { authorization: 'Bearer caller-1' } },
      { callerAuthHeaderNames: ['authorization'] },
      { authMutated: true },
      {
        vault: {
          kind: 'persona_vault' as const,
          personaHandle: 'alice',
          headers: new Map([['x-session', 'v-1']]),
          cookies: new Map<string, string>(),
        },
      },
    ]) {
      const custody = new BrokerWireAuthCustody()
      projectWireAuthCustody(custody, undefined, RUN, hop({ ...over, ...mint('sid=minted-1') }))
      assert.deepEqual(guestOf(custody, { outboundHeaders: { cookie: 'sid=minted-1' } }), [])
    }
    const custody = new BrokerWireAuthCustody()
    projectWireAuthCustody(custody, undefined, RUN, hop(mint('sid=g-1')))
    const mixed = projectWireAuthCustody(
      custody,
      undefined,
      RUN,
      hop({ outboundHeaders: { cookie: 'sid=g-1', authorization: 'Bearer x' } }),
    )
    assert.deepEqual(
      mixed.wireCredentialAtoms.map(a => [a.carrier, a.jarOrigin]),
      [
        ['cookie', 'ephemeral_guest'],
        ['header', 'other'],
      ],
    )
    // The non-guest-only hop filed the cookie as principal: it never reads as guest again.
    assert.deepEqual(guestOf(custody, { outboundHeaders: { cookie: 'sid=g-1' } }), [])
  })

  test('a principal persona value echoed by a guest Set-Cookie stays principal (persona cookie masquerade)', () => {
    const custody = new BrokerWireAuthCustody()
    projectWireAuthCustody(
      custody,
      undefined,
      RUN,
      hop({ jar: { kind: 'other' }, outboundHeaders: { cookie: 'app_session=alice-sess' } }),
    )
    projectWireAuthCustody(custody, undefined, RUN, hop(mint('app_session=alice-sess')))
    assert.deepEqual(
      guestOf(custody, { outboundHeaders: { cookie: 'app_session=alice-sess' } }),
      [],
    )
  })

  test('disposeRun releases the guest and principal ledgers with the run key', () => {
    const custody = new BrokerWireAuthCustody()
    projectWireAuthCustody(custody, undefined, RUN, hop(mint('sid=g-2')))
    custody.disposeRun(RUN)
    assert.deepEqual(guestOf(custody, { outboundHeaders: { cookie: 'sid=g-2' } }), [])
  })
})

describe('CallerAuthAdmission: structural unsecured JWS, ledger-only signed JWS', () => {
  const signed = jws({ alg: 'HS256' }, { sub: 'admin' }, 32)

  test('signed JWS is denied unless the host derivation ledger recorded its exact digest', () => {
    assert.equal(validateCallerHeaders({ Authorization: `Bearer ${signed}` }).ok, false)
    assert.equal(
      validateCallerHeaders(
        { Authorization: `Bearer ${signed}` },
        { isLedgerDerivedJws: () => false },
      ).ok,
      false,
    )
    const ok = validateCallerHeaders(
      { Authorization: `Bearer ${signed}` },
      { isLedgerDerivedJws: d => d === sha256(signed) },
    )
    assert.equal(ok.ok, true)
    if (ok.ok)
      assert.equal(
        ok.ephemeralObservedAuth,
        undefined,
        'a derivation is not an observed in-run token',
      )
    // WebSocket admission never takes caller-minted credentials, ledger or not.
    assert.equal(
      validateCallerHeaders(
        { Authorization: `Bearer ${signed}` },
        { allowSelfMintedBearer: false, isLedgerDerivedJws: () => true },
      ).ok,
      false,
    )
  })

  test('unsecured JWS is admitted for any JOSE alg; opaque and non-Bearer values stay denied', () => {
    for (const alg of ['none', 'HS256', 'PS512', 'EdDSA'])
      assert.equal(
        validateCallerHeaders({ Authorization: `Bearer ${jws({ alg }, { sub: 'x' }, 0)}` }).ok,
        true,
        alg,
      )
    assert.equal(
      validateCallerHeaders({
        Authorization: `Bearer ${b64u({ typ: 'JWT' })}.${b64u({ sub: 'x' })}.`,
      }).ok,
      false,
    )
    assert.equal(
      validateCallerHeaders({ Authorization: `Basic ${jws({ alg: 'none' }, { sub: 'x' }, 0)}` }).ok,
      false,
    )
    assert.equal(
      validateCallerHeaders({ Authorization: 'Bearer opaque-token-0123456789' }).ok,
      false,
    )
    assert.equal(
      validateCallerHeaders({ Cookie: 'sid=forged' }, { isLedgerDerivedJws: () => true }).ok,
      false,
    )
  })
})

describe('synthetic API-key control header: no name allowlist', () => {
  test('any settable non-shaping token header; credential carriers / framing / shaping refused', () => {
    assert.equal(resolveSyntheticApiKeyHeaderName(), 'X-API-Key')
    assert.equal(resolveSyntheticApiKeyHeaderName('  Private-Token '), 'Private-Token')
    assert.equal(resolveSyntheticApiKeyHeaderName('X-Tenant-Api-Key'), 'X-Tenant-Api-Key')
    for (const bad of [
      'Cookie',
      'Authorization',
      'Host',
      'X-Forwarded-For',
      'Content-Type',
      'Accept-Language',
      'bad name',
    ])
      assert.equal(resolveSyntheticApiKeyHeaderName(bad), null, bad)
  })
})

describe('ephemeral-token digesting: every scalar leaf within registered budgets', () => {
  const TOKEN = 'opaque0123456789abcdefOPAQUE'

  test('a JSON leaf under any key name is a candidate; non-token68 leaves are not', () => {
    const scan = extractCandidateEphemeralTokens(
      {},
      JSON.stringify({
        data: { grant: { value: TOKEN } },
        note: 'free text with spaces here',
        at: '2026-12-15T00:00:00Z',
      }),
      'application/json',
    )
    assert.deepEqual(scan, { tokens: [TOKEN], truncated: false })
  })

  test('a scan clipped by a registered bound reports truncated (never silent)', () => {
    const many = Array.from(
      { length: EPHEMERAL_TOKEN_SCAN_BUDGETS.maxCandidatesPerResponse + 5 },
      (_, i) => `${TOKEN}${i}`,
    )
    const wide = extractCandidateEphemeralTokens({}, JSON.stringify(many), 'application/json')
    assert.equal(wide.tokens.length, EPHEMERAL_TOKEN_SCAN_BUDGETS.maxCandidatesPerResponse)
    assert.equal(wide.truncated, true)
    let deep: unknown = TOKEN
    for (let i = 0; i < EPHEMERAL_TOKEN_SCAN_BUDGETS.maxJsonDepth + 3; i += 1) deep = { n: deep }
    assert.deepEqual(
      extractCandidateEphemeralTokens({}, JSON.stringify(deep), 'application/json'),
      {
        tokens: [],
        truncated: true,
      },
    )
  })
})

describe('broker integration', () => {
  function harness() {
    const events: Ev[] = []
    const seen: Array<Record<string, string>> = []
    const broker = new SealedRunBroker({
      resolve: async () => [PUBLIC_ADDR],
      transport: async (_url, _addr, _signal, req) => {
        seen.push({ ...(req?.headers ?? {}) })
        return {
          status: 200,
          headers: { 'content-type': 'application/json', 'set-cookie': ['sid=s-1; Path=/'] },
          body: '{"ok":true}',
        }
      },
    })
    const persona = {
      id: 'persona-jwt',
      handle: 'jwt_user',
      roleLabel: 'member',
      originAllowlist: [ORIGIN],
      authKind: 'header',
      headerName: 'Authorization',
      secret: `Bearer ${PERSONA_JWT}`,
      canaryMarkers: [],
    } as unknown as ResolvedPersona
    const grant: Grant = {
      origin: ORIGIN,
      tier: 2,
      allowLocalLab: false,
      maxRpsPerOrigin: 100,
      canRead: o => o === ORIGIN,
      audit: () => {},
      personas: new Map([[persona.handle, persona]]),
      storage: eventStore(events),
    }
    return { broker, grant, events, seen }
  }

  test('exchange result carries HMAC wire-auth atoms and emits broker.wire_auth_atoms.projected', async t => {
    const { broker, grant, events } = harness()
    t.after(() => broker.closeTransport())
    const res = await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/me',
        runId: 'run-atoms',
        persona: 'jwt_user',
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    const atoms = res.wireAuth?.wireCredentialAtoms ?? []
    assert.deepEqual(
      atoms.map(a => `${a.carrier}:${a.name}`),
      ['header:authorization'],
    )
    assert.notEqual(atoms[0]?.valueHmac, sha256(`Bearer ${PERSONA_JWT}`))
    assert.deepEqual(
      res.wireAuth?.setCookieTransitions.map(t => `${t.kind}:${t.name}`),
      ['minted:sid'],
    )
    assert.equal(events.filter(e => e.kind === WIRE_AUTH_ATOMS_PROJECTED_EVENT).length, 1)
  })

  test('a host-derived (kid_inject) JWS is admitted on the caller plane; any other signed JWS is denied', async t => {
    const { broker, grant, events, seen } = harness()
    t.after(() => broker.closeTransport())
    const sig = AbortSignal.timeout(5_000)
    await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/me',
        runId: 'run-derive',
        persona: 'jwt_user',
        authMutation: { kind: 'kid_inject', value: 'kid-probe-1' },
      },
      grant,
      sig,
    )
    const derived = /^Bearer (.+)$/.exec(
      seen[0]?.Authorization ?? seen[0]?.authorization ?? '',
    )?.[1]
    assert.ok(derived && derived !== PERSONA_JWT, 'broker derived a distinct JWS inside custody')

    const send = (token: string) =>
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: '/me',
          runId: 'run-derive',
          headers: { Authorization: `Bearer ${token}` },
        },
        grant,
        sig,
      )
    const ok = await send(derived)
    assert.equal(ok.status, 200)
    assert.equal(events.filter(e => e.kind === DERIVED_JWT_HANDLE_ADMITTED_EVENT).length, 1)
    for (const forged of [PERSONA_JWT, jws({ alg: 'HS256' }, { sub: 'admin' }, 32)])
      await assert.rejects(
        send(forged),
        err => err instanceof BrokerDenied && /cannot be set directly/i.test(err.message),
      )

    // The ledger is run-scoped: another run never admits this run's derivation.
    await assert.rejects(
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: '/me',
          runId: 'run-other',
          headers: { Authorization: `Bearer ${derived}` },
        },
        grant,
        sig,
      ),
      err => err instanceof BrokerDenied,
    )
  })
})

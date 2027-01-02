/**
 * DJ-AFL S2.5 (rung 1, $0, in-process transport, well under 5s): the host-only cookie slot swap and frozen jar fork over
 * a real `RequestBroker` (`bindHopCookies` + `seedJarClone` on the wire), and the anti-abuse wire-custody projection.
 *
 *  (a) a swapped hop presents the source jar's exact `Cookie` bytes with only the swapped pair's value changed;
 *  (b) a vault cookie, a name the hop's jar lacks, or a name two eligible jar entries carry is refused (nothing sent);
 *  (c) a frozen fork never absorbs a response `Set-Cookie` and never writes the stand-in back into either jar;
 *  (d) a caller-supplied `Cookie` header is still refused at admission;
 *  (e) `projectAntiAbuseWireParityFacts` counts only ambient credential atoms and excludes the readback bracket arms;
 *  (f) DJ-AFL S3b scoped raw `Cookie` custody: only a host `rawCookieCustody` hop on a round-ephemeral drive jar (or a
 *      frozen fork of one) with no persona / vault cookie hands its pre-scrub `Cookie` to `onRawResponse`; the
 *      projected broker result stays `[redacted]`;
 *  (g) the egress folds that capture into the fact-log request plane only on opt-in.
 *
 * Defensive QA verification only: synthetic personas and an in-process transport.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  BrokerHttpRequest,
  Grant,
  PublicAddress,
} from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { BrokerRawCapture } from '../src/server/boundary/transport/broker-exact-wire-view.ts'
import {
  roundEphemeralJarSessionKey,
  roundReadbackJarSessionKey,
  roundSessionBrokerHandle,
} from '../src/server/broker-session-isolation.ts'
import {
  hostCookieCustodyBrokerFields,
  hostCustodyFactStamps,
} from '../src/server/boundary/transport/broker-host-cookie-custody.ts'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { HostExchangeFact, HostExchangeTiming } from '../src/server/host-fact-log.ts'
import {
  projectAntiAbuseWireParityFacts,
  type ProjectAntiAbuseWireParityInput,
} from '../src/server/verify/coding-prove/prove-anti-abuse-wire-custody.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const ORIGIN = 'https://app-a.cookie-swap.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const RUN = 'run-dj-afl-s25'
const SOURCE = roundSessionBrokerHandle('r1:afl-drive:pre')
const FROZEN = roundReadbackJarSessionKey('r1:afl-drive')

/**
 * `/set/<name>/<value>[/<path>]` answers `Set-Cookie: <name>=<value>; Path=/<path>`; every other path answers `200`.
 * Every hop records the `Cookie` header it presented.
 */
function harness(personas?: Grant['personas']) {
  const wire: string[] = []
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { headers?: Record<string, string> },
  ) => {
    const cookie =
      Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? ''
    wire.push(cookie)
    const [, verb, name, value, path] = url.pathname.split('/')
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (verb === 'set' && name && value)
      headers['set-cookie'] = `${name}=${value}; Path=/${path ?? ''}; Secure`
    return { status: 200, headers, body: '{"ok":true}' }
  }
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 1000,
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    ...(personas ? { personas } : {}),
  }
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: transport as never,
  })
  /** One GET on `session` (plus host-only fields), returning the `Cookie` header it presented. */
  const send = async (path: string, extra: Partial<BrokerHttpRequest>): Promise<string> => {
    const req: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null } as const,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: path,
      runId: RUN,
      assignmentId: 'a1',
      ...extra,
    }
    await broker.executeHttp(req, grant, AbortSignal.timeout(5_000))
    return wire.at(-1) ?? ''
  }
  /** One GET whose broker raw capture and projected (scrubbed) request plane are returned with the wire `Cookie`. */
  const sendRaw = async (path: string, extra: Partial<BrokerHttpRequest>) => {
    let capture: BrokerRawCapture | null = null
    const res = await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null } as const,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: path,
        runId: RUN,
        assignmentId: 'a1',
        ...extra,
        onRawResponse: raw => {
          capture = raw
        },
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    const raw = capture as BrokerRawCapture | null
    return {
      wire: wire.at(-1) ?? '',
      captured: raw !== null && 'requestCookie' in raw ? raw.requestCookie : 'absent',
      projected: Object.entries(res.reqHeaders ?? {}).find(
        ([k]) => k.toLowerCase() === 'cookie',
      )?.[1],
    }
  }
  return { send, sendRaw, wire, close: () => broker.closeTransport() }
}

/** The source jar holds `a=1`, `sid=real-0001`, `z=9` in that order. */
async function seededSource(send: ReturnType<typeof harness>['send']): Promise<void> {
  for (const path of ['/set/a/1', '/set/sid/real-0001', '/set/z/9'])
    await send(path, { session: SOURCE })
}

const swapOn = (name: string, value: string): Partial<BrokerHttpRequest> => ({
  session: FROZEN,
  frozenForkFromJarId: SOURCE,
  hostCookieSlotSwap: { name, value },
})

describe('host cookie slot swap on a frozen jar fork', () => {
  test('(a) the swapped pair keeps its slot: the Cookie bytes differ in that value alone', async () => {
    const h = harness()
    try {
      await seededSource(h.send)
      assert.equal(await h.send('/me', { session: SOURCE }), 'a=1; sid=real-0001; z=9')
      assert.equal(await h.send('/me', swapOn('sid', 'fake-7392')), 'a=1; sid=fake-7392; z=9')
    } finally {
      h.close()
    }
  })

  test('(c) a frozen fork absorbs no Set-Cookie and never writes the stand-in back', async () => {
    const h = harness()
    try {
      await seededSource(h.send)
      // The server "clears" the bad session on the swapped hop: neither jar moves.
      await h.send('/set/sid/rotated-1', swapOn('sid', 'fake-7392'))
      assert.equal(
        await h.send('/me', { session: FROZEN, frozenForkFromJarId: SOURCE }),
        'a=1; sid=real-0001; z=9',
      )
      assert.equal(await h.send('/me', { session: SOURCE }), 'a=1; sid=real-0001; z=9')
      // The source jar keeps learning on its own: a later fork of it is keyed by the same source (one frozen snapshot).
      await h.send('/set/late/2', { session: SOURCE })
      assert.equal(await h.send('/me', { session: SOURCE }), 'a=1; sid=real-0001; z=9; late=2')
      assert.equal(
        await h.send('/me', { session: FROZEN, frozenForkFromJarId: SOURCE }),
        'a=1; sid=real-0001; z=9',
      )
    } finally {
      h.close()
    }
  })

  test('(b) a missing name, a shadowed name and a non-cookie stand-in are refused before the wire', async () => {
    const h = harness()
    try {
      await seededSource(h.send)
      await h.send('/set/sid/deep-0002/p', { session: SOURCE })
      const before = h.wire.length
      for (const [path, name, value, reason] of [
        ['/me', 'nope', 'fake-1', 'not on this hop from its jar'],
        // two eligible `sid` jar entries (Path=/ and Path=/p) ride this hop
        ['/p/me', 'sid', 'fake-2', 'not one jar entry on this hop'],
        ['/me', 'sid', 'fake; admin=1', 'the stand-in is not a cookie value'],
        ['/me', 'sid', '', 'the stand-in is not a cookie value'],
        ['/me', 'sid', 'real-0001', 'the stand-in equals the jar value'],
      ] as const)
        await assert.rejects(h.send(path, swapOn(name, value)), (err: Error) => {
          assert.equal(err.name, 'BrokerDenied')
          assert.match(err.message, /^Host cookie slot swap refused: /)
          assert.ok(err.message.includes(reason), err.message)
          return true
        })
      assert.equal(h.wire.length, before, 'a refused swap sends nothing')
    } finally {
      h.close()
    }
  })

  test('(b) a frozen fork needs its own frozen_jar session and a live source jar', async () => {
    const h = harness()
    try {
      await seededSource(h.send)
      const before = h.wire.length
      await assert.rejects(
        h.send('/me', { session: SOURCE, frozenForkFromJarId: SOURCE }),
        /frozen_jar session/,
      )
      await assert.rejects(
        h.send('/me', {
          session: roundReadbackJarSessionKey('r2:other'),
          frozenForkFromJarId: roundSessionBrokerHandle('r2:never-used'),
        }),
        /no jar to clone/,
      )
      assert.equal(h.wire.length, before)
    } finally {
      h.close()
    }
  })

  test('(b) a persona vault cookie is never swapped', async () => {
    const owner: ResolvedPersona = {
      id: 'persona-owner_a',
      handle: 'owner_a',
      roleLabel: 'member',
      originAllowlist: [ORIGIN],
      authKind: 'cookie',
      headerName: null,
      loginConfig: null,
      secret: 'sid=vault-owner-a-5f20',
      canaryMarkers: [],
    }
    const h = harness(new Map([['owner_a', owner]]))
    try {
      await h.send('/set/theme/dark', { session: SOURCE, persona: 'owner_a' })
      const asOwner = (name: string) => ({ ...swapOn(name, 'fake-3'), persona: 'owner_a' })
      const before = h.wire.length
      await assert.rejects(h.send('/me', asOwner('sid')), /persona vault custody/)
      assert.equal(h.wire.length, before)
      assert.match(await h.send('/me', asOwner('theme')), /theme=fake-3/)
    } finally {
      h.close()
    }
  })

  test('(d) a caller-supplied Cookie header is still refused at admission', async () => {
    const h = harness()
    try {
      await seededSource(h.send)
      await assert.rejects(
        h.send('/me', { session: SOURCE, headers: { Cookie: 'sid=forged-1' } }),
        {
          reasonCode: 'forbidden_header',
        },
      )
    } finally {
      h.close()
    }
  })
})

describe('DJ-AFL S3b scoped raw Cookie custody', () => {
  /** A host round-ephemeral drive jar (`jar-closure-<20 hex>`): the only jar class raw custody reads. */
  const DRIVE = roundSessionBrokerHandle(roundEphemeralJarSessionKey('r1:afl-drive', 'closure'))

  test('(f) only an opted-in round-ephemeral hop hands its raw Cookie to the host; the projection stays scrubbed', async () => {
    const h = harness()
    try {
      await h.send('/set/sid/real-0001', { session: DRIVE })
      const opted = await h.sendRaw('/me', { session: DRIVE, rawCookieCustody: true })
      assert.deepEqual(opted, {
        wire: 'sid=real-0001',
        captured: 'sid=real-0001',
        projected: '[redacted]',
      })
      // No opt-in (every script hop): nothing captured.
      assert.equal((await h.sendRaw('/me', { session: DRIVE })).captured, 'absent')
      // A round jar that is not a host-ephemeral drive jar: nothing captured, even when opted in.
      await seededSource(h.send)
      assert.equal(
        (await h.sendRaw('/me', { session: SOURCE, rawCookieCustody: true })).captured,
        'absent',
      )
      // An opted-in hop that sends no Cookie records that fact as `null`.
      const empty = roundSessionBrokerHandle(roundEphemeralJarSessionKey('r1:afl-drive', 'unarmed'))
      assert.equal(
        (await h.sendRaw('/me', { session: empty, rawCookieCustody: true })).captured,
        null,
      )
    } finally {
      h.close()
    }
  })

  test('(f) a frozen fork reads raw custody only when its source is a drive jar; it records the swapped bytes', async () => {
    const h = harness()
    try {
      await h.send('/set/sid/real-0001', { session: DRIVE })
      const swapped = await h.sendRaw('/me', {
        session: FROZEN,
        frozenForkFromJarId: DRIVE,
        hostCookieSlotSwap: { name: 'sid', value: 'fake-7392' },
        rawCookieCustody: true,
      })
      assert.deepEqual(swapped, {
        wire: 'sid=fake-7392',
        captured: 'sid=fake-7392',
        projected: '[redacted]',
      })
      await seededSource(h.send)
      const other = await h.sendRaw('/me', { ...swapOn('sid', 'fake-1'), rawCookieCustody: true })
      assert.equal(other.captured, 'absent')
    } finally {
      h.close()
    }
  })

  test('(f) a persona hop (vault custody) never hands its Cookie to the host', async () => {
    const owner: ResolvedPersona = {
      id: 'persona-owner_a',
      handle: 'owner_a',
      roleLabel: 'member',
      originAllowlist: [ORIGIN],
      authKind: 'cookie',
      headerName: null,
      loginConfig: null,
      secret: 'sid=vault-owner-a-5f20',
      canaryMarkers: [],
    }
    const h = harness(new Map([['owner_a', owner]]))
    try {
      const sent = await h.sendRaw('/me', {
        session: DRIVE,
        persona: 'owner_a',
        rawCookieCustody: true,
      })
      assert.match(sent.wire, /vault-owner-a-5f20/)
      assert.equal(sent.captured, 'absent')
    } finally {
      h.close()
    }
  })

  test('(g) the egress folds a capture into the fact plane only on opt-in, and maps custody to broker fields', () => {
    const base = { accept: 'text/html', Cookie: '[redacted]' }
    const recordedOf = (cookie: string | null | undefined, optIn: boolean) =>
      hostCustodyFactStamps(optIn ? { kind: 'raw_cookie' } : undefined, base, cookie, {
        status: 200,
        body: '',
      }).requestHeaders
    assert.equal(recordedOf('sid=a1', false), base)
    assert.equal(recordedOf(undefined, true), base)
    assert.deepEqual(recordedOf('sid=a1', true), {
      accept: 'text/html',
      cookie: 'sid=a1',
    })
    assert.deepEqual(recordedOf(null, true), { accept: 'text/html' })
    assert.deepEqual(hostCookieCustodyBrokerFields(undefined), {})
    assert.deepEqual(hostCookieCustodyBrokerFields({ kind: 'raw_cookie' }), {
      rawCookieCustody: true,
    })
    const source = roundEphemeralJarSessionKey('r1:afl-drive', 'closure')
    assert.deepEqual(
      hostCookieCustodyBrokerFields({
        kind: 'slot_swap',
        swap: { name: 'sid', value: 'fake-1' },
        frozenForkFromJarId: source,
      }),
      {
        rawCookieCustody: true,
        hostCookieSlotSwap: { name: 'sid', value: 'fake-1' },
        frozenForkFromJarId: DRIVE,
      },
    )
  })
})

describe('anti-abuse wire-custody projection', () => {
  const hm = (v: string) => v.padEnd(64, '0') as WireBindingHmac
  const custody = (over: Partial<HostWireAuthCustody>): HostWireAuthCustody => ({
    wireCredentialAtoms: [],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' },
    ...over,
  })
  /** A minimal fact-log read port over `[id, custody | null, [startMs, endMs]]` rows (`null` custody: unprojected). */
  function factLog(
    rows: readonly (readonly [string, HostWireAuthCustody | null, readonly [number, number]])[],
  ): ProjectAntiAbuseWireParityInput['factLog'] {
    const facts = rows.map(
      ([id, wire]) =>
        ({
          exchangeId: id,
          origin: ORIGIN,
          requestHeaders: { accept: 'text/html' },
          actorTenant: null,
          ...(wire ? { wireAuthCustody: wire } : {}),
        }) as unknown as HostExchangeFact,
    )
    const timing = new Map(
      rows.map(([id, , [s, e]]): [string, HostExchangeTiming] => [
        id,
        { kind: 'windowed', startedAtMs: s, endedAtMs: e, durationMs: e - s },
      ]),
    )
    return {
      getExchange: id => facts.find(f => f.exchangeId === id),
      getExchangeTiming: id => timing.get(id),
      orderedExchanges: () => facts,
    }
  }
  const csrfMint = { kind: 'minted', name: 'csrf', valueHmac: hm('c1') } as const
  const sessionMint = { kind: 'minted', name: 'sid', valueHmac: hm('51') } as const
  const rows = (foreignCookie: boolean) =>
    [
      ['pre', custody({ setCookieTransitions: [sessionMint] }), [0, 1]],
      ['rb-1', custody({}), [2, 3]],
      ['rb-2', custody({}), [4, 5]],
      ['g1', custody({ setCookieTransitions: [csrfMint] }), [6, 7]],
      [
        'g2',
        custody({
          wireCredentialAtoms: [
            { carrier: 'cookie', name: 'csrf', valueHmac: hm('c1') },
            ...(foreignCookie
              ? [{ carrier: 'cookie' as const, name: 'sid', valueHmac: hm('51') }]
              : []),
          ],
        }),
        [8, 9],
      ],
      [
        'post',
        custody({
          wireCredentialAtoms: [{ carrier: 'cookie', name: 'csrf', valueHmac: hm('c1') }],
          setCookieTransitions: [sessionMint],
        }),
        [10, 11],
      ],
    ] as const
  const project = (
    log: ProjectAntiAbuseWireParityInput['factLog'],
    bracket: string[],
    primes: ProjectAntiAbuseWireParityInput['primes'] = [],
  ) =>
    projectAntiAbuseWireParityFacts({
      factLog: log,
      primes,
      preControl: { id: 'pre', jar: 'pre' },
      burst: [
        { id: 'g1', jar: 'burst' },
        { id: 'g2', jar: 'burst' },
      ],
      postControl: { id: 'post', jar: 'burst' },
      preControlReadbackArmIds: bracket,
      postControlReadbackArmIds: [],
      hmac: v => hm(Buffer.from(v).toString('hex').slice(0, 8)),
    })

  test('(e) same-round guest cookies on burst arms are not ambient; bracket arms are not foreign', () => {
    const facts = project(factLog(rows(false)), ['rb-1', 'rb-2'])
    assert.equal(facts.intervalExclusive, true)
    const g2 = facts.arms['g2']!
    assert.equal(g2.wireCredentialAtomsCount, 0)
    assert.equal(g2.sentCookieSourcesInRound, true)
    assert.equal(g2.hostPersonaBindingKind, 'unbound')
    // g1 minted on the burst jar: g2 and post read the jar after that write, and nothing moved it in between.
    assert.equal(facts.arms['g1']!.incarnationAtSend, 0)
    assert.equal(g2.incarnationAtSend, 1)
    assert.equal(facts.arms['post']!.incarnationAtSend, 1)
    assert.equal(facts.arms['post']!.jarId, 'burst')
    assert.notEqual(facts.arms['pre']!.jarId, 'burst')
    assert.equal(g2.nonCookieContextHeaderDigest, facts.arms['post']!.nonCookieContextHeaderDigest)
  })

  test('(e) clean twins: a cookie minted on another jar is ambient, unlisted traffic breaks exclusivity', () => {
    const facts = project(factLog(rows(true)), ['rb-1', 'rb-2'])
    assert.equal(facts.arms['g2']!.wireCredentialAtomsCount, 1)
    assert.equal(facts.arms['g2']!.sentCookieSourcesInRound, false)
    assert.equal(project(factLog(rows(false)), ['rb-1']).intervalExclusive, false)
  })

  test('(e) a priming GET seeds its jar state only: its cookie is same-round, it is never an arm', () => {
    // The burst jar's priming GET (before the interval) mints the csrf cookie g1 then sends; g1 mints nothing.
    const primed = rows(false).map(row =>
      row[0] === 'g1' ? ([row[0], custody({}), row[2]] as const) : row,
    )
    const prime = ['prime-b', custody({ setCookieTransitions: [csrfMint] }), [-3, -2]] as const
    const log = factLog([prime, ...primed])
    const facts = project(log, ['rb-1', 'rb-2'], [{ id: 'prime-b', jar: 'burst' }])
    assert.equal(Object.hasOwn(facts.arms, 'prime-b'), false)
    assert.equal(facts.intervalExclusive, true)
    for (const id of ['g1', 'g2', 'post']) {
      assert.equal(facts.arms[id]!.incarnationAtSend, 1, id)
      assert.equal(facts.arms[id]!.sentCookieSourcesInRound, true, id)
    }
    // Unlisted, the same cookie has no same-round source on the burst jar: ambient (fail closed).
    assert.equal(project(log, ['rb-1', 'rb-2']).arms['g2']!.sentCookieSourcesInRound, false)
  })

  test('(e) an arm without broker custody is left out and moves its jar', () => {
    const r = rows(false).map(row => (row[0] === 'g1' ? ([row[0], null, row[2]] as const) : row))
    const facts = project(factLog(r), ['rb-1', 'rb-2'])
    assert.equal(Object.hasOwn(facts.arms, 'g1'), false)
    assert.equal(facts.arms['g2']!.incarnationAtSend, 1)
    // The unprojected arm's response is unattested, so the csrf cookie g2 sent is not proven same-round.
    assert.equal(facts.arms['g2']!.sentCookieSourcesInRound, false)
  })
})

/**
 * The host-only credential omission (`BrokerHttpRequest.hostOmitCredentialAtoms`) over a real `RequestBroker` and an
 * in-process transport. The hop leaves out exactly the named cookies, headers and query parameters and is otherwise the
 * whole request, its anti-forgery header included; a hop that cannot leave them out is denied and nothing is sent.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { HostOmitCredentialAtom } from '../src/server/boundary/transport/broker-omit-atom.ts'
import type {
  BrokerHttpRequest,
  BrokerOptions,
  Grant,
  PublicAddress,
} from '../src/server/boundary/transport/broker.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import {
  roundReadbackJarSessionKey,
  roundSessionBrokerHandle,
  upstreamLoginSessionKey,
} from '../src/server/broker-session-isolation.ts'
import { hostCookieCustodyBrokerFields } from '../src/server/boundary/transport/broker-host-cookie-custody.ts'
import {
  dispatchPreparedExchange,
  prepareExchange,
} from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  sendOnHostJar,
  replayRequestOf,
} from '../src/server/verify/coding-prove/prove-control-replay.ts'
import type { ProveHopRequest } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { sendableRow } from './helpers/committed-row.ts'

const ORIGIN = 'https://app-a.omit-atom.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const RUN = 'run-omit-atom'
const ROUND = 'r1:omit'
const SOURCE = roundSessionBrokerHandle(ROUND)
const FROZEN = roundReadbackJarSessionKey(ROUND)
const SID = 'jar-sid-value-0001'
const CSRF = 'jar-csrf-value-0001'
const VAULT_TOKEN = 'vault-token-value-0001'
const VAULT_SID = 'vault-sid-value-0001'

const persona = (over: Partial<ResolvedPersona>): ResolvedPersona => ({
  ...{ id: 'p1', handle: 'owner', roleLabel: 'member', originAllowlist: [ORIGIN] },
  ...{ authKind: 'cookie', headerName: null, canaryMarkers: [] },
  secret: `vsid=${VAULT_SID}`,
  extraHeaders: custodyHeaderMap({ Authorization: `Bearer ${VAULT_TOKEN}` }),
  ...over,
})

interface WireLine {
  readonly method: string
  readonly target: string
  readonly cookie: string | undefined
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | undefined
}

class CustodyBroker extends SealedRunBroker {
  bindValue(value: string): string {
    return this.wireAuthCustody.bind(RUN, value)
  }
}

const omits = (...names: readonly string[]): readonly HostOmitCredentialAtom[] =>
  names.map(slot => {
    const [carrier, name] = slot.split(':') as [HostOmitCredentialAtom['carrier'], string]
    return { carrier, name }
  })

/** `/login` sets both cookies, `/whoami` sets a second pair, `/gone` clears them with a `401`, `/moved` redirects. */
function harness(mint?: BrokerOptions['mintIsolatedSession']) {
  const wire: WireLine[] = []
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { method?: string; headers?: Record<string, string>; body?: string | Buffer },
  ) => {
    const headers = Object.fromEntries(
      Object.entries(options?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]),
    )
    wire.push({
      ...{ method: options?.method ?? 'GET', target: `${url.pathname}${url.search}` },
      ...{ cookie: headers.cookie, headers, body: options?.body?.toString() },
    })
    const setCookie: Record<string, string[]> = {
      '/login': [`sid=${SID}; Path=/; Secure; HttpOnly`, `csrftoken=${CSRF}; Path=/; Secure`],
      '/gone': [
        'sid=; Max-Age=0; Path=/',
        'csrftoken=; Max-Age=0; Path=/',
        'vsid=; Max-Age=0; Path=/',
      ],
    }
    const lines = setCookie[url.pathname]
    return {
      status: url.pathname === '/gone' ? 401 : url.pathname === '/moved' ? 302 : 200,
      headers: {
        'content-type': 'application/json',
        ...(lines ? { 'set-cookie': lines } : {}),
        ...(url.pathname === '/moved' ? { location: '/login-page' } : {}),
      },
      body: '{"ok":true}',
    }
  }
  const grant: Grant = {
    ...{ origin: ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 1000 },
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([['owner', persona({})]]),
  }
  const broker = new CustodyBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: transport as never,
  })
  if (mint) broker.setMintIsolatedSession(mint)
  const send = async (pathAndQuery: string, extra: Partial<BrokerHttpRequest> = {}) => {
    const res = await broker.executeHttp(
      {
        ...{ hopCustody: 'host_choreography', origin: ORIGIN, method: 'GET', pathAndQuery },
        egress: { plane: 'script_http', roundId: null },
        ...{ runId: RUN, assignmentId: 'a1', session: SOURCE },
        ...extra,
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.ok(res.wireAuth)
    const sealed = hostWireAuthCustodyOf(res.wireAuth, res.wireCredentialProvenance ?? null)
    return { res, sealed, line: wire.at(-1)! }
  }
  const omit = (
    pathAndQuery: string,
    names: readonly string[],
    extra: Partial<BrokerHttpRequest> = {},
  ) => send(pathAndQuery, { ...onFork(...names), ...extra })
  return { broker, send, omit, wire, close: () => broker.closeTransport() }
}

/** The broker fields the runtime's `omit_atoms` custody maps to, on the round's frozen jar. */
const onFork = (...names: readonly string[]): Partial<BrokerHttpRequest> => ({
  session: FROZEN,
  disableAutoReauth: true,
  ...hostCookieCustodyBrokerFields({
    ...{ kind: 'omit_atoms', omit: omits(...names), frozenForkFromJarId: ROUND },
  }),
})

const slots = (atoms: readonly { carrier: string; name: string; valueHmac: string }[]) =>
  atoms.map(a => ({ carrier: a.carrier, name: a.name, valueHmac: a.valueHmac }))

test('one cookie left out of a two-cookie jar is off the wire and sealed by its value HMAC', async () => {
  const h = harness()
  try {
    await h.send('/login')
    const whole = await h.send('/me')
    assert.equal(whole.line.cookie, `sid=${SID}; csrftoken=${CSRF}`)
    assert.equal(whole.sealed.livenessAblatedAtomHmac, null)
    const { line, sealed, res } = await h.omit('/me', ['cookie:sid'])
    assert.equal(line.cookie, `csrftoken=${CSRF}`)
    assert.deepEqual(slots(sealed.wireCredentialAtoms), [
      { carrier: 'cookie', name: 'csrftoken', valueHmac: h.broker.bindValue(CSRF) },
    ])
    assert.equal(sealed.livenessAblatedAtomHmac, h.broker.bindValue(SID))
    assert.deepEqual(res.wireCredentialProvenance?.cookieNames, ['csrftoken'])
    assert.equal(res.armIdentity?.kind, 'attested')
    // No raw value reaches the projected result.
    assert.equal(JSON.stringify(res).includes(SID), false)
    // The source jar still sends both.
    assert.equal((await h.send('/me')).line.cookie, whole.line.cookie)
  } finally {
    h.close()
  }
})

test('a write keeps its anti-forgery header when the cookie behind it is left out', async () => {
  const h = harness()
  try {
    await h.send('/login')
    const write = {
      method: 'POST',
      ...{ body: '{"title":"t"}', csrfBind: true },
      headers: { 'content-type': 'application/json' },
    } as const
    const whole = await h.send('/items', write)
    assert.equal(whole.line.cookie, `sid=${SID}; csrftoken=${CSRF}`)
    assert.equal(whole.res.csrfWireBinding?.mirroredCookie, 'csrftoken')
    const header = whole.res.csrfWireBinding?.headerName ?? ''
    assert.equal(whole.line.headers[header], CSRF)
    const { line, sealed, res } = await h.omit('/items', ['cookie:csrftoken'], write)
    assert.equal(line.cookie, `sid=${SID}`)
    assert.equal(sealed.livenessAblatedAtomHmac, h.broker.bindValue(CSRF))
    assert.deepEqual({ ...line.headers, cookie: '' }, { ...whole.line.headers, cookie: '' })
    assert.equal(line.body, whole.line.body)
    // The binding no longer names a cookie the hop did not send.
    assert.equal(res.csrfWireBinding?.headerName, header)
    assert.equal(res.csrfWireBinding?.mirroredCookie, null)
  } finally {
    h.close()
  }
})

test('several credentials left out seal no single one', async () => {
  const h = harness()
  try {
    await h.send('/login')
    const both = await h.omit('/me', ['cookie:sid', 'cookie:csrftoken'])
    assert.equal(both.line.cookie, undefined)
    assert.deepEqual(both.sealed.wireCredentialAtoms, [])
    assert.equal(both.sealed.livenessAblatedAtomHmac, null)
  } finally {
    h.close()
  }
})

test('vault cookies, vault headers and query credentials are left out alike', async () => {
  const h = harness()
  try {
    const owner = { persona: 'owner' }
    await h.send('/login', owner)
    const whole = await h.send('/me', owner)
    assert.equal(whole.line.headers.authorization, `Bearer ${VAULT_TOKEN}`)
    const noHeader = await h.omit('/me', ['header:Authorization'], owner)
    assert.equal(noHeader.line.headers.authorization, undefined)
    assert.equal(noHeader.line.cookie, whole.line.cookie)
    assert.equal(
      noHeader.sealed.livenessAblatedAtomHmac,
      h.broker.bindValue(`Bearer ${VAULT_TOKEN}`),
    )
    assert.deepEqual(noHeader.res.wireCredentialProvenance?.vaultHeaderNames, [])

    const noVaultCookie = await h.omit('/me', ['cookie:vsid'], owner)
    assert.equal(noVaultCookie.line.cookie?.includes('vsid'), false)
    assert.equal(noVaultCookie.sealed.livenessAblatedAtomHmac, h.broker.bindValue(VAULT_SID))
    assert.deepEqual(noVaultCookie.res.wireCredentialProvenance?.vaultCookieNames, [])

    const secrets = [{ placeholder: '[redacted:key]', value: 'query-key-value-01' }]
    const target = '/me?a=1%2F2&key=query-key-value-01&b'
    const noQuery = await h.omit(target, ['query:key'], { ...owner, secrets })
    assert.equal(noQuery.line.target, '/me?a=1%2F2&b')
    assert.equal(noQuery.sealed.livenessAblatedAtomHmac, h.broker.bindValue('query-key-value-01'))
    assert.equal(
      noQuery.sealed.wireCredentialAtoms.some(a => a.carrier === 'query'),
      false,
    )
  } finally {
    h.close()
  }
})

test('a hop that cannot leave the credential out is denied before the wire', async () => {
  const h = harness()
  try {
    await h.send('/login')
    const before = h.wire.length
    const vault = { carrier: 'cookie', name: 'vsid' } as const
    const one = ['cookie:sid']
    const key = [{ placeholder: '[redacted:key]', value: 'query-key-value-01' }]
    for (const [names, extra, why, path] of [
      [one, { session: SOURCE, frozenForkFromJarId: undefined }, 'frozen_jar session'],
      [one, { disableAutoReauth: false }, 'may sign in again'],
      [one, { disableAutoReauth: undefined }, 'may sign in again'],
      [one, { hostOnlyVaultAtom: vault }, 'changes another credential'],
      [one, { hostCookieSlotSwap: { name: 'sid', value: 'x-1' } }, 'changes another credential'],
      [one, { authMutation: { kind: 'synthetic_invalid_bearer' } }, 'changes another credential'],
      [[], {}, 'names no credential'],
      [['cookie:sid', 'cookie:sid'], {}, 'names one credential twice'],
      [['cookie:absent'], {}, 'does not carry it'],
      // One absent credential refuses the hop, whatever else it could have left out.
      [['cookie:sid', 'cookie:absent'], {}, 'does not carry it'],
      [['header:authorization'], {}, 'does not carry it'],
      // The whole `Cookie` header and a header that is no credential are not atoms of the hop.
      [['header:cookie'], {}, 'does not carry it'],
      [['header:accept'], { headers: { accept: 'text/html' } }, 'does not carry it'],
      [['query:key'], {}, 'does not carry it'],
      // A parameter that carries no custody value is no credential.
      [['query:page'], {}, 'does not carry it', '/me?page=2'],
      [
        ...[['query:key'], { secrets: key }, 'more than once'],
        '/me?key=query-key-value-01&key=query-key-value-01',
      ],
    ] as unknown as readonly (readonly [
      readonly string[],
      Partial<BrokerHttpRequest>,
      string,
      string?,
    ])[])
      await assert.rejects(h.omit(path ?? '/me', names, extra), (err: Error) => {
        assert.equal(err.name, 'BrokerDenied', `${why}: ${err.message}`)
        assert.ok(err.message.includes(why), `${err.message} / ${why}`)
        return true
      })
    assert.equal(h.wire.length, before, 'a refused hop sends nothing')
  } finally {
    h.close()
  }
})

test('the 401 of a hop that left a credential out moves neither the live jar nor the live session', async () => {
  const h = harness()
  try {
    const owner = { persona: 'owner' }
    await h.send('/login', owner)
    const whole = await h.send('/me', owner)
    const denied = await h.omit('/gone', ['cookie:sid'], owner)
    assert.equal(denied.res.status, 401)
    assert.equal(denied.res.evidenceInvalid, undefined)
    const after = await h.send('/me', owner)
    assert.equal(after.line.cookie, whole.line.cookie)
    assert.equal(after.res.evidenceInvalid, undefined)
    // The frozen fork kept its snapshot too.
    const again = await h.omit('/me', ['cookie:csrftoken'], owner)
    assert.ok(again.line.cookie?.includes(`sid=${SID}`))
  } finally {
    h.close()
  }
})

test('a redirect is the answer of the hop, never followed', async () => {
  const h = harness()
  try {
    await h.send('/login')
    const { res, line } = await h.omit('/moved', ['cookie:sid'])
    assert.equal(res.status, 302)
    assert.equal(line.target, '/moved')
  } finally {
    h.close()
  }
})

test('the hop reuses the isolated login of its source session', async () => {
  const round = upstreamLoginSessionKey(ROUND)
  let logins = 0
  const h = harness(async () => {
    const n = ++logins
    return mintedLogin({
      headers: { Cookie: `vsid=isolated-sid-value-${n}; vcsrf=isolated-csrf-${n}` },
    })
  })
  try {
    const owner = { persona: 'owner' }
    const whole = await h.send('/me', { ...owner, session: roundSessionBrokerHandle(round) })
    assert.equal(whole.line.cookie, 'vsid=isolated-sid-value-1; vcsrf=isolated-csrf-1')
    const { line, sealed } = await h.send('/me', {
      ...{ ...owner, session: roundReadbackJarSessionKey(round), disableAutoReauth: true },
      ...hostCookieCustodyBrokerFields({
        ...{ kind: 'omit_atoms', omit: omits('cookie:vcsrf'), frozenForkFromJarId: round },
      }),
    })
    assert.equal(line.cookie, 'vsid=isolated-sid-value-1')
    assert.equal(sealed.livenessAblatedAtomHmac, h.broker.bindValue('isolated-csrf-1'))
    assert.equal(logins, 1)
  } finally {
    h.close()
  }
})

test('the runtime custody maps to broker fields without raw cookie custody', () => {
  const omit = omits('cookie:sid')
  assert.deepEqual(
    hostCookieCustodyBrokerFields({ kind: 'omit_atoms', omit, frozenForkFromJarId: ROUND }),
    { hostOmitCredentialAtoms: omit, frozenForkFromJarId: SOURCE },
  )
})

test('the host replays a recorded write verbatim on the frozen fork, without another sign-in', async () => {
  const sent: ProveHopRequest[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    ...{ runId: 'run-omit-replay', targetOrigin: ORIGIN },
    send: async (_persona, req) => {
      sent.push(req)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
    personas: attestedPersonas([
      { id: 'owner', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
  })
  const { state } = openRoundSandbox(
    ...([core, 1, 1, { args: {} }, new Set<string>(), new Map()] as const),
    [],
    ...([PROOF_ROUND_IO, null] as const),
  )
  const write = {
    ...{ url: '/items', method: 'POST', body: '{"title":"t"}' },
    headers: { 'content-type': 'application/json' },
  }
  const source = await dispatchPreparedExchange(
    core,
    state,
    await prepareExchange(core, state, 'owner', write, false),
  )
  const whole = sent.at(-1)!
  const jar = state.personaSessionOf('owner')
  const omit = omits('cookie:csrftoken')
  const resent = await sendOnHostJar(
    ...([core, state, source.actorPersona, replayRequestOf(sendableRow(source))] as const),
    {
      sessionKey: roundReadbackJarSessionKey(state.session),
      cookieCustody: { kind: 'omit_atoms', omit, frozenForkFromJarId: jar },
    },
  )
  assert.ok(resent.ok)
  const hop = sent.at(-1)!
  assert.notEqual(hop, whole)
  assert.deepEqual(
    { method: hop.method, url: hop.url, headers: hop.headers, body: hop.body },
    { method: whole.method, url: whole.url, headers: whole.headers, body: whole.body },
  )
  assert.equal(hop.session, roundReadbackJarSessionKey(state.session))
  assert.equal(hop.disableAutoReauth, true)
  assert.deepEqual(hop.hostCookieCustody, { kind: 'omit_atoms', omit, frozenForkFromJarId: jar })
})

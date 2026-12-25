/**
 * Wire cookie scoping of the request broker, driven through the production pipeline (`RequestBroker` -> H1 stages -> wire
 * stub): host-only jar cookies ignore the port and nothing else (RFC 6265 §8.5), `SameSite` reads a schemeful same-site
 * verdict latched over a redirect chain, and a `Path`-scoped rotation supersedes the vault cookie of its own path.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { MintedPersonaSession, ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type {
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import { runScopeKey } from '../src/server/boundary/transport/broker-jar-scope.ts'
import { isSchemefulSameSite, schemefulSite } from '../src/server/public-suffix.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const APP = 'https://app.shop.example'
const APP_ALT_PORT = 'https://app.shop.example:8443'
const API = 'https://api.shop.example'
/** One lab service over both schemes: plaintext is admitted only under a local-lab grant. */
const LAB = 'https://app:3443'
const LAB_PLAIN = 'http://app:3000'
const OTHER = 'https://other.example'
const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }
const labAddr: PublicAddress = { address: '10.0.0.5', family: 4 }

interface Reply {
  readonly status?: number
  readonly setCookie?: readonly string[]
  readonly location?: string
}
type VaultCookie = { readonly name: string; readonly value: string; readonly path: string }

let runSeq = 0

/** A broker over a wire stub answering `replies[origin + path]` (default: an empty 200). */
function harness(
  replies: Readonly<Record<string, Reply>>,
  vault: readonly VaultCookie[] = [],
  lab = false,
) {
  const runId = `run-wire-cookies-${(runSeq += 1)}`
  const hops: { url: string; cookies: Record<string, string> }[] = []
  const broker = new SealedRunBroker({
    resolve: async () => [lab ? labAddr : publicAddr],
    transport: async (url, _address, _signal, options): Promise<RawHttpResponse> => {
      const header = Object.entries(options?.headers ?? {}).find(
        ([name]) => name.toLowerCase() === 'cookie',
      )?.[1]
      const pairs = (header ?? '').split('; ').filter(Boolean)
      hops.push({
        url: `${url.origin}${url.pathname}`,
        cookies: Object.fromEntries(pairs.map(p => [p.split('=')[0], p.split('=')[1]])),
      })
      const { status = 200, setCookie, location } = replies[`${url.origin}${url.pathname}`] ?? {}
      return {
        status,
        headers: {
          'content-type': 'application/json',
          ...(setCookie ? { 'set-cookie': [...setCookie] } : {}),
          ...(location ? { location } : {}),
        },
        body: '{}',
        bodyBytes: 2,
      }
    },
  })
  const session: MintedPersonaSession = {
    headerType: 'cookie',
    value: '',
    adapterUsed: 'import',
    bundle: { cookies: vault.map(c => ({ ...c, domain: new URL(APP).hostname })) },
  }
  const member: ResolvedPersona = {
    ...{ id: 'id-member', handle: 'member', roleLabel: 'member', originAllowlist: [APP] },
    ...{ authKind: 'login', headerName: null, secret: '', canaryMarkers: [], session },
  }
  const origins = new Set([APP, APP_ALT_PORT, API, OTHER, LAB, LAB_PLAIN])
  const grant: Grant = {
    ...{ origin: APP, tier: 3, maxRpsPerOrigin: 1_000, allowLocalLab: lab },
    allowedPorts: [443, 8443],
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map([['member', member]]),
    canRead: o => origins.has(o),
    audit: () => {},
  }
  const send = async (href: string, extra: Record<string, unknown> = {}) => {
    const url = new URL(href)
    const from = hops.length
    await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        ...{ origin: url.origin, method: 'GET', pathAndQuery: url.pathname, runId },
        ...(vault.length > 0 ? { persona: 'member', csrfBind: true } : { session: 'jar-a' }),
        ...extra,
      },
      grant,
      AbortSignal.timeout(10_000),
    )
    return hops.slice(from)
  }
  return { broker, runId, send }
}

const follow = { followRedirects: true }

describe('host-only jar cookies (RFC 6265 §8.5)', () => {
  const login = { [`${APP}/login`]: { setCookie: ['sid=one; Path=/'] } }

  test('a host-only cookie rides every port of its host', async () => {
    const h = harness(login)
    await h.send(`${APP}/login`)
    assert.deepEqual((await h.send(`${APP_ALT_PORT}/me`))[0]?.cookies, { sid: 'one' })
  })

  test('clean twin: it never reaches a sibling, a parent or an unrelated host', async () => {
    const h = harness(login)
    await h.send(`${APP}/login`)
    for (const other of [API, OTHER])
      assert.deepEqual((await h.send(`${other}/me`))[0]?.cookies, {}, other)
  })

  test('both ports write one slot, and a clear on either empties it', async () => {
    const h = harness({
      ...login,
      [`${APP_ALT_PORT}/login`]: { setCookie: ['sid=two; Path=/'] },
      [`${APP_ALT_PORT}/logout`]: { setCookie: ['sid=; Path=/; Max-Age=0'] },
    })
    await h.send(`${APP}/login`)
    await h.send(`${APP_ALT_PORT}/login`)
    assert.deepEqual((await h.send(`${APP}/me`))[0]?.cookies, { sid: 'two' })
    await h.send(`${APP_ALT_PORT}/logout`)
    assert.deepEqual((await h.send(`${APP}/me`))[0]?.cookies, {})
  })

  test('an origin purge stays issuer-scoped: the other port keeps what it issued', async () => {
    const h = harness({
      ...login,
      [`${APP_ALT_PORT}/login`]: { setCookie: ['alt=two; Path=/'] },
    })
    await h.send(`${APP}/login`)
    await h.send(`${APP_ALT_PORT}/login`)
    const scope = { kind: 'run_origin', runId: runScopeKey(h.runId), origin: APP } as const
    h.broker.purgeSessionJars(scope, undefined)
    assert.deepEqual((await h.send(`${APP_ALT_PORT}/me`))[0]?.cookies, { alt: 'two' })
  })
})

describe('schemeful same-site and the cross-site redirect latch', () => {
  test('site = scheme + registrable domain (else exact host), never the port', () => {
    const same = (a: string, b: string) => isSchemefulSameSite(new URL(a), new URL(b))
    assert.equal(schemefulSite(new URL(APP_ALT_PORT)), 'https://shop.example')
    assert.equal(same(APP, API), true)
    assert.equal(same(APP, APP_ALT_PORT), true)
    assert.equal(same(LAB, LAB_PLAIN), false)
    assert.equal(same(APP, OTHER), false)
    assert.equal(same('http://127.0.0.1:1', 'http://127.0.0.1:2'), true)
    assert.equal(same('http://127.0.0.1:1', 'http://localhost:1'), false)
    assert.equal(same('https://a.github.io', 'https://b.github.io'), false)
  })

  const cookies = [
    'strict=s; Domain=shop.example; Path=/; SameSite=Strict',
    'lax=l; Domain=shop.example; Path=/; SameSite=Lax',
  ]
  const redirect = (location: string): Reply => ({ status: 302, location })

  test('A -> B -> A: the return hop stays cross-site and never regains the Strict cookie', async () => {
    const h = harness({
      [`${APP}/login`]: { setCookie: cookies },
      [`${APP}/go`]: redirect(`${OTHER}/bounce`),
      [`${OTHER}/bounce`]: redirect(`${APP}/back`),
      [`${APP}/back`]: redirect(`${APP}/home`),
    })
    await h.send(`${APP}/login`)
    assert.deepEqual(await h.send(`${APP}/go`, follow), [
      { url: `${APP}/go`, cookies: { strict: 's', lax: 'l' } },
      { url: `${OTHER}/bounce`, cookies: {} },
      { url: `${APP}/back`, cookies: { lax: 'l' } },
      { url: `${APP}/home`, cookies: { lax: 'l' } },
    ])
    // The latch belongs to the chain, not the jar: a fresh same-site request carries the cookie again.
    assert.deepEqual((await h.send(`${APP}/home`))[0]?.cookies, { strict: 's', lax: 'l' })
  })

  test('a scheme change alone is cross-site and latches', async () => {
    const hostOnly = ['strict=s; Path=/; SameSite=Strict', 'lax=l; Path=/; SameSite=Lax']
    const replies = {
      [`${LAB}/login`]: { setCookie: hostOnly },
      [`${LAB}/go`]: redirect(`${LAB_PLAIN}/plain`),
      [`${LAB_PLAIN}/plain`]: redirect(`${LAB}/back`),
    }
    const h = harness(replies, [], true)
    await h.send(`${LAB}/login`)
    const sent = (await h.send(`${LAB}/go`, follow)).map(hop => hop.cookies)
    assert.deepEqual(sent, [{ strict: 's', lax: 'l' }, { lax: 'l' }, { lax: 'l' }])
  })

  test('clean twin: a same-site cross-origin chain keeps the Strict cookie on every hop', async () => {
    const h = harness({
      [`${APP}/login`]: { setCookie: cookies },
      [`${APP}/go`]: redirect(`${API}/bounce`),
      [`${API}/bounce`]: redirect(`${APP}/back`),
    })
    await h.send(`${APP}/login`)
    const sent = await h.send(`${APP}/go`, follow)
    assert.equal(sent.length, 3)
    for (const hop of sent) assert.deepEqual(hop.cookies, { strict: 's', lax: 'l' }, hop.url)
  })
})

describe('a Path-scoped rotation supersedes the vault cookie of its own path', () => {
  const refresh = (setCookie: string) => ({ [`${APP}/auth/refresh`]: { setCookie: [setCookie] } })
  const post = { method: 'POST' }
  const apiToken: VaultCookie = { name: 'token', value: 'vault-token-v1', path: '/api' }

  test('POST /auth/refresh rotating Path=/api replaces the vault token it never carried', async () => {
    const h = harness(refresh('token=rotated-token-v2; Path=/api'), [apiToken])
    assert.deepEqual((await h.send(`${APP}/api/me`))[0]?.cookies, { token: 'vault-token-v1' })
    assert.deepEqual((await h.send(`${APP}/auth/refresh`, post))[0]?.cookies, {})
    assert.deepEqual((await h.send(`${APP}/api/me`))[0]?.cookies, { token: 'rotated-token-v2' })
  })

  test('the rotated path decides, not the same-named vault cookie the refresh request carried', async () => {
    const vault = [apiToken, { name: 'token', value: 'vault-auth-v1', path: '/auth' }]
    const h = harness(refresh('token=rotated-token-v2; Path=/api'), vault)
    await h.send(`${APP}/auth/refresh`, post)
    assert.deepEqual((await h.send(`${APP}/api/me`))[0]?.cookies, { token: 'rotated-token-v2' })
    assert.deepEqual((await h.send(`${APP}/auth/x`))[0]?.cookies, { token: 'vault-auth-v1' })
  })

  test('clean twin: a rotation of another path leaves the /api vault token in place', async () => {
    const h = harness(refresh('token=auth-only-v2; Path=/auth'), [apiToken])
    await h.send(`${APP}/auth/refresh`, post)
    assert.deepEqual((await h.send(`${APP}/api/me`))[0]?.cookies, { token: 'vault-token-v1' })
  })

  test('clean twin: neither the vault token nor its rotation crosses to another origin', async () => {
    const h = harness(
      {
        ...refresh('token=rotated-token-v2; Path=/api'),
        [`${APP}/api/out`]: { status: 302, location: `${API}/api/in` },
        [`${API}/api/in`]: {
          status: 302,
          location: `${OTHER}/api/in`,
          setCookie: ['token=sibling-token; Path=/api'],
        },
      },
      [apiToken],
    )
    await h.send(`${APP}/auth/refresh`, post)
    assert.deepEqual(await h.send(`${APP}/api/out`, follow), [
      { url: `${APP}/api/out`, cookies: { token: 'rotated-token-v2' } },
      { url: `${API}/api/in`, cookies: {} },
      { url: `${OTHER}/api/in`, cookies: {} },
    ])
    // The sibling's own host-only cookie never displaces the app's credential.
    assert.deepEqual((await h.send(`${APP}/api/me`))[0]?.cookies, { token: 'rotated-token-v2' })
  })
})

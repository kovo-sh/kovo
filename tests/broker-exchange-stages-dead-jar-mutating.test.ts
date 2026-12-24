/**
 * pmr-af799fad6474: a mutating exchange that rode a dead jar generation (session-end tripwire) and got a non-expiry
 * answer (e.g. `201`) may already have been applied by the target. It stays non-evidence (`stale_generation`) but is
 * never forced into a re-auth + replay: the write is sent exactly once. A later non-mutating hop heals the jar.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerHttpRequest,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'

const APP = 'https://app-a.test'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const GEN1 = 'sid=gen1-session-token-aaaa1111'
const GEN2 = 'sid=gen2-session-token-bbbb2222'

function loginPersona(): ResolvedPersona {
  return {
    id: 'persona-member_a',
    handle: 'member_a',
    roleLabel: 'member',
    originAllowlist: [APP],
    authKind: 'login',
    headerName: null,
    secret: 'pw',
    canaryMarkers: [],
    session: { headerType: 'cookie', value: GEN1, adapterUsed: 'json' },
  }
}

function grantOf(persona: ResolvedPersona): Grant {
  return {
    origin: APP,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: o => o === APP,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([[persona.handle, persona]]),
  }
}

const request = (
  pathAndQuery: string,
  extra: Partial<BrokerHttpRequest> = {},
): BrokerHttpRequest => ({
  hopCustody: 'host_choreography',
  egress: { plane: 'script_http', roundId: null } as const,
  origin: APP,
  method: 'GET',
  pathAndQuery,
  persona: 'member_a',
  ...extra,
})

test('dead-jar POST answered 201 is sent once (never re-authed + replayed); a later GET heals', async t => {
  const persona = loginPersona()
  const grant = grantOf(persona)
  const wire: string[] = []
  let reauths = 0
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    reauth: async () => {
      reauths += 1
      persona.session = { headerType: 'cookie', value: GEN2, adapterUsed: 'json' }
      return { kind: 'refreshed' }
    },
    transport: async (url, _addr, _signal, options): Promise<RawHttpResponse> => {
      const cookie =
        Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ??
        ''
      wire.push(
        `${options?.method ?? 'GET'} ${url.pathname}:${cookie.includes(GEN2) ? 'gen2' : cookie.includes(GEN1) ? 'gen1' : 'none'}`,
      )
      const ending: Record<string, string> =
        url.pathname === '/account/sign-out' ? { 'set-cookie': 'sid=; Path=/; Max-Age=0' } : {}
      const body = '{"ok":true}'
      return {
        status: url.pathname === '/api/items' ? 201 : 200,
        headers: { 'content-type': 'application/json', ...ending },
        body,
        bodyBytes: body.length,
      }
    },
  })
  t.after(() => broker.closeTransport())

  await broker.executeHttp(request('/account/sign-out'), grant, AbortSignal.timeout(5_000))
  const write = await broker.executeHttp(
    request('/api/items', {
      method: 'POST',
      body: '{"name":"x"}',
      headers: { 'content-type': 'application/json' },
    }),
    grant,
    AbortSignal.timeout(5_000),
  )
  assert.equal(write.status, 201)
  assert.equal(write.evidenceInvalid, 'stale_generation', 'a dead-jar answer is never evidence')
  assert.equal(reauths, 0, 'an applied write on a dead jar is never re-authed + replayed')
  assert.equal(wire.filter(w => w.includes('/api/items')).length, 1, 'the write is sent once')

  const me = await broker.executeHttp(request('/api/me'), grant, AbortSignal.timeout(5_000))
  assert.equal(me.evidenceInvalid, undefined)
  assert.equal(reauths, 1)
  assert.deepEqual(
    wire.slice(-2).map(w => w.replace(/^\S+ /, '')),
    ['/api/me:gen1', '/api/me:gen2'],
  )
})

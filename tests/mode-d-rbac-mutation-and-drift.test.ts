/**
 * Mode-D same-tenant RBAC (`oracle: 'intra_tenant_rbac_bfla'`) scripts that use `ctx.prove.mutation` /
 * `ctx.prove.isolation`: the submission class reaches the prove handlers (no silent `mass_assignment` claim), persona /
 * promoted-arm aliases bind the intended arm, and a 401 from a still-live persona is an access decision (not session
 * drift).
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  handleProveAccessBoundary,
  handleProvePersistedMutation,
  resolveMutationImpactClass,
} from '../src/server/verify/inline/verify-prove-handlers-boundary.ts'
import type { ProveHandlerHost } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

const SETTINGS = '/api/v1/admin/settings'
const RBAC = 'intra_tenant_rbac_bfla'

/** Loopback REST app: `p_high` is privileged, `p_low` is a same-tenant lower-privilege persona, no token = anon. */
type Twin = 'vulnerable' | 'deny401' | 'deny403' | 'public'
let twin: Twin = 'vulnerable'
let server: Server
let origin = ''

function statusFor(token: string | undefined, method: string): number {
  if (!token) return twin === 'public' ? 200 : 401
  if (token === 'tok-p_high' || method === 'GET' || twin === 'vulnerable' || twin === 'public')
    return 200
  return twin === 'deny401' ? 401 : 403
}

before(async () => {
  let value = 'initial'
  server = createServer((req, res) => {
    const token = (req.headers.authorization ?? '').replace(/^Bearer /, '') || undefined
    const status = statusFor(token, req.method ?? 'GET')
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      if (status === 200 && req.method === 'PUT')
        value = String(JSON.parse(raw || '{}').value ?? value)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(status === 200 ? { settings: { value } } : { message: 'denied' }))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => new Promise<void>(r => server.close(() => r())))

/** Prove host whose exchanges hit the loopback app; every exchange also lands in a host fact log. */
function loopbackHost(defaultVulnClass?: string) {
  const transcript = new TranscriptStore()
  const log = new HostFactLog()
  const sent: Record<string, unknown>[] = []
  const host: ProveHandlerHost = {
    runId: 'run-mode-d-rbac-mutation',
    transcript,
    defaultOrigin: origin,
    canaryBroker: undefined,
    ...(defaultVulnClass ? { defaultVulnClass } : {}),
    scrubRecord: v => v,
    async runOob() {
      return {}
    },
    async runRace() {
      return {}
    },
    async runHttpExchange(args, nonce) {
      sent.push(args)
      const method = String(args.method ?? 'GET').toUpperCase()
      const target = new URL(String(args.url ?? args.path ?? '/'), origin)
      const cap = args.capability as { handle?: string } | undefined
      const actor = (typeof args.persona === 'string' && args.persona) || cap?.handle || null
      const headers: Record<string, string> = actor ? { authorization: `Bearer tok-${actor}` } : {}
      const body = typeof args.body === 'string' ? args.body : undefined
      const res = await fetch(target, { method, headers, ...(body ? { body } : {}) })
      const text = await res.text()
      const pathAndQuery = target.pathname + target.search
      const rec = transcript.record({
        op: 'http',
        startedAt: 1_000 + sent.length * 10,
        durationMs: 5,
        request: {
          origin,
          method,
          pathAndQuery,
          headers,
          bodyBytes: 0,
          bodySha256: '0'.repeat(64),
          nonce,
          sessionRole: String(args.sessionGroupRole ?? 'probe'),
        },
        body: text,
        response: {
          status: res.status,
          headers: { 'content-type': 'application/json' },
          bodyBytes: Buffer.byteLength(text),
          bodySha256: '1'.repeat(64),
          mediaType: 'application/json',
          redirectOrigins: [],
        },
      })
      log.recordExchange({
        exchangeId: rec.exchangeId,
        origin,
        method,
        pathAndQuery,
        status: res.status,
        requestHeaders: headers,
        responseHeaders: { 'content-type': 'application/json' },
        rawResponseBody: text,
        actor,
        sessionRole: String(args.sessionGroupRole ?? 'probe'),
      } as Parameters<HostFactLog['recordExchange']>[0])
      return {
        exchangeId: rec.exchangeId,
        status: res.status,
        method,
        pathAndQuery,
        headers: { 'content-type': 'application/json' },
        body: text,
        bodyPreview: text.slice(0, 120),
        bodyBytes: Buffer.byteLength(text),
        bodySha256: '1'.repeat(64),
        durationMs: 5,
        personaHandle: actor,
      }
    },
  }
  return { host, sent, log }
}

type MutationOut = { claim: { impactClass: string; vulnClass?: string }; rejectedBy: string | null }
const mutate = (host: ProveHandlerHost, extra: Record<string, unknown> = {}) =>
  handleProvePersistedMutation(
    host,
    {
      readRoute: SETTINGS,
      mutation: { path: SETTINGS, method: 'PUT', body: JSON.stringify({ value: 'changed' }) },
      fieldPath: 'settings.value',
      ...extra,
    },
    'n-mut',
  ) as Promise<MutationOut>

describe('prove.mutation class threading', () => {
  it('an omitted impactClass resolves from the submission class (never a silent mass_assignment)', async () => {
    twin = 'vulnerable'
    const { host } = loopbackHost(RBAC)
    const out = await mutate(host, { controlPersona: 'p_high', probePersona: 'p_low' })
    assert.equal(out.claim.impactClass, 'bfla')
    assert.equal(out.claim.vulnClass, RBAC)
  })

  it('keeps mass_assignment as the default and lets an explicit impactClass win', () => {
    assert.deepEqual(resolveMutationImpactClass({}, undefined), {
      impactClass: 'mass_assignment',
      vulnClass: null,
    })
    assert.equal(resolveMutationImpactClass({}, 'mass_assignment').impactClass, 'mass_assignment')
    assert.equal(resolveMutationImpactClass({ impactClass: 'csrf' }, RBAC).impactClass, 'csrf')
    assert.equal(
      resolveMutationImpactClass({ vulnClass: 'bola' }, RBAC).impactClass,
      'authorization',
    )
    assert.equal(resolveMutationImpactClass({}, 'tenancy_canary').impactClass, 'authorization')
  })

  it('probePersona / controlPersona bind the mutate / read arms (never an anonymous write)', async () => {
    twin = 'vulnerable'
    const { host, sent } = loopbackHost(RBAC)
    await mutate(host, { controlPersona: 'p_high', probePersona: 'p_low' })
    assert.deepEqual(
      sent.map(a => a.persona),
      ['p_high', 'p_low', 'p_high'],
    )
  })

  it('prove.isolation without vulnClass inherits the submission class', async () => {
    twin = 'vulnerable'
    const { host } = loopbackHost(RBAC)
    const out = (await handleProveAccessBoundary(
      host,
      { route: SETTINGS, controlPersona: 'p_high', probePersona: 'p_low' },
      'n-iso',
    )) as { claim: { vulnClass?: string } }
    assert.equal(out.claim.vulnClass, RBAC)
  })
})

/**
 * Handshake-ledger custody for `external_flow`: every value a flow captures (bare json leaf, its `Bearer` header value,
 * the IdP id_token) joins the ledger secret set AT CAPTURE TIME, so no recorded hop carries it — not the issuing hop's
 * response body (recorded before the capture ran), not a later step's `authorization` request header, and not when the
 * flow fails after the capture (`capture_missing`, `id_token_unattested`). Hermetic in-memory wire, `$0`, <1s.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const TARGET = 'http://app.lab.test'
const IDP = 'http://idp.lab.test'
const ACCESS = 'opaque-access-token-custody-7731'
const b64 = (v: object | string): string =>
  Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url')
const ID_TOKEN = `${b64({ alg: 'RS256', kid: 'k1' })}.${b64({ sub: 'ext-9', email_verified: false })}.${b64('sig-bytes-custody')}`

const res = (status: number, body = ''): RuntimeHttpResponse => ({ status, headers: {}, body })
const tokenBody = JSON.stringify({ access_token: ACCESS, id_token: ID_TOKEN })

function round(routes: Record<string, (req: RuntimeHttpRequest) => RuntimeHttpResponse>) {
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: `custody-${randomUUID()}`,
    targetOrigin: TARGET,
    allowedOrigins: [TARGET, IDP],
    send: async (_persona, req) => {
      const url = new URL(req.url)
      const route = routes[`${req.method} ${url.origin}${url.pathname}`]
      return route ? route(req) : res(404)
    },
    endSession: () => {},
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  return { state, api: openRoundAuthHandshake(core, state, {}) }
}

const tokenStep = (url: string) => ({
  request: { method: 'POST', url, body: '{}' },
  capture: [
    { kind: 'json_leaf', path: ['access_token'], carrier: { kind: 'bearer' } },
    { kind: 'id_token', path: ['id_token'] },
  ],
})
const meStep = { request: { method: 'GET', url: '/me' } }

function assertNoCapturedValue(exchanges: readonly unknown[]): void {
  assert.ok(exchanges.length >= 1, 'the handshake hops were recorded')
  const recorded = JSON.stringify(exchanges)
  assert.ok(!recorded.includes(ACCESS), 'bare access token masked from every recorded hop')
  assert.ok(!recorded.includes(ID_TOKEN), 'id_token masked from every recorded hop')
}

describe('external_flow captures join the handshake ledger secret set at capture time', () => {
  it('success: issuing-hop body and later Bearer request header are masked', async () => {
    const r = round({
      [`POST ${IDP}/token`]: () => res(200, tokenBody),
      [`GET ${TARGET}/me`]: req =>
        req.headers?.['authorization'] === `Bearer ${ACCESS}` ? res(200, 'me') : res(401),
    })
    const out = await r.api.loginAs(
      { kind: 'external_flow', flow: { label: 'ok', steps: [tokenStep(`${IDP}/token`), meStep] } },
      r.state.signal,
    )
    assert.equal(out.id, 'auth-handshake:ok', JSON.stringify(out))
    assertNoCapturedValue(r.state.exchanges)
  })

  it('capture_missing after a capture: the failed flow leaves no live credential in the ledger', async () => {
    const r = round({
      [`POST ${IDP}/token`]: () => res(200, tokenBody),
      [`GET ${TARGET}/me`]: () => res(200, 'me'),
      [`GET ${TARGET}/csrf`]: () => res(200, '{}'),
    })
    const missing = {
      request: { method: 'GET', url: '/csrf' },
      capture: { kind: 'json_leaf', path: ['csrf'], carrier: { kind: 'header', name: 'x-csrf' } },
    }
    await assert.rejects(
      r.api.loginAs(
        {
          kind: 'external_flow',
          flow: { label: 'miss', steps: [tokenStep(`${IDP}/token`), meStep, missing] },
        },
        r.state.signal,
      ),
      { code: 'capture_missing' },
    )
    assertNoCapturedValue(r.state.exchanges)
  })

  it('id_token_unattested: the target-issued token captured before the reject stays masked', async () => {
    const r = round({ [`POST ${TARGET}/token`]: () => res(200, tokenBody) })
    await assert.rejects(
      r.api.loginAs(
        { kind: 'external_flow', flow: { label: 'unattested', steps: [tokenStep('/token')] } },
        r.state.signal,
      ),
      { code: 'id_token_unattested' },
    )
    assertNoCapturedValue(r.state.exchanges)
  })
})

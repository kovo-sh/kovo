/**
 * Tier-1 `server_page_gate` premises: route exclusivity is a witness fact. A page-denial witness that does not carry an
 * explicit `routeExclusiveVerified: true` never yields a premise (no transport-shape default), and the baseline harvest
 * predicate admits tenant-named arguments only when their VALUE is an attested caller-own scope.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { isCleanEmptyQueryGet } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const PAGE = '/admin/settings'

const rec = (
  id: string,
  persona: string,
  over: Partial<RecordedRequestExchange>,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: PAGE,
  persona,
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<html><body>settings</body></html>',
  timestampMs: 1,
  ...over,
})

const probe: IntraTenantRbacExchange = {
  exchangeId: 'probe',
  origin: ORIGIN,
  method: 'POST',
  path: PAGE,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: JSON.stringify({ title: 'renamed' }),
  status: 200,
  responseJson: { ok: true },
  actorPersona: 'member',
  actorTenant: 'tenant-a',
  actorRole: 'member',
}

const witness = (routeExclusiveVerified?: boolean): LiveDynamicDenialWitness => ({
  kind: 'page_denial',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: PAGE,
  tenant: 'tenant-a',
  ownerExchange: rec('owner-page', 'owner', {}),
  memberExchange: rec('member-page', 'member', {
    status: 403,
    responseBody: '<html>forbidden</html>',
  }),
  memberAliveExchange: rec('member-alive', 'member', {
    pathAndQuery: '/api/me',
    responseHeaders: { 'content-type': 'application/json' },
    responseJson: { userId: 'u_member_7' },
  }),
  // C50: the member's provisioning owner id is its custody anchor (no key names are read).
  memberCustody: ['u_member_7'],
  attestedAuthHeaders: [],
  aliveSameGeneration: true,
  ...(routeExclusiveVerified !== undefined ? { routeExclusiveVerified } : {}),
})

const resolve = (w: LiveDynamicDenialWitness) =>
  resolveLiveDynamicRolePremise({
    probe,
    probeReq: decodeProtocolRequest({
      origin: ORIGIN,
      method: probe.method,
      path: probe.path,
      headers: { 'content-type': 'application/json' },
      body: probe.requestBody,
    }),
    allExchanges: [probe],
    witnesses: [w],
    roleOf: p =>
      p === 'owner'
        ? { role: 'owner', roleRank: 3, tenant: 'tenant-a' }
        : p === 'member'
          ? { role: 'member', roleRank: 1, tenant: 'tenant-a' }
          : undefined,
    probeRank: 1,
    sameOriginExchanges: noSameOriginHops,
    tenant: 'tenant-a',
  })

test('page-denial witness without an explicit exclusivity fact yields no server_page_gate premise', () => {
  for (const flag of [undefined, false]) {
    const out = resolve(witness(flag))
    assert.equal(out.premise, null, `routeExclusiveVerified=${String(flag)}`)
    assert.notEqual(out.unresolved, null)
  }
})

test('page-denial witness with attested route exclusivity resolves a server_page_gate premise', () => {
  const out = resolve(witness(true))
  assert.equal(out.unresolved, null)
  assert.equal(out.premise?.kind, 'server_page_gate')
  if (out.premise?.kind === 'server_page_gate')
    assert.equal(out.premise.routeExclusiveVerified, true)
})

const trpcGet = (proc: string, input: Record<string, unknown>) =>
  `/api/trpc/${proc}?input=${encodeURIComponent(JSON.stringify({ json: input }))}`

test('tenant-named read arguments are not clean baselines unless the value is an attested own scope', () => {
  for (const key of ['orgId', 'tenant_id', 'workspace', 'account_id']) {
    const ex = { method: 'GET', path: trpcGet('widget.list', { [key]: 'scope-foreign-91' }) }
    assert.equal(isCleanEmptyQueryGet(ex), false, key)
    assert.equal(isCleanEmptyQueryGet(ex, new Set(['scope-own-12'])), false, key)
    assert.equal(isCleanEmptyQueryGet(ex, new Set(['scope-foreign-91'])), true, key)
  }
  assert.equal(isCleanEmptyQueryGet({ method: 'GET', path: trpcGet('widget.list', {}) }), true)
})

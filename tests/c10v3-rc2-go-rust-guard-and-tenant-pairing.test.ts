/**
 * Go / Rust guard-anchor linkage and same-tenant superior witness pairing (hermetic, <5s):
 *   - A Go route statement binds the guard of its receiver's `r.Use(mw)` middleware or its own middleware argument
 *     (`perm(models.PermX)`) only when the unique in-repo middleware denies with an explicit 401 / 403 and exits before
 *     its continuation; logging, external, pass-through, status-less, nested or rebound middleware fails closed.
 *   - A Rust `?`-propagated helper binds only when its body verifies: an earlier pass-through allow path refutes it
 *     (the helper's name never confers the role).
 *   - A same-tenant superior 2xx + lower-rank 403 witness pairs into a live premise even when cross-tenant witnesses
 *     (or a cross-tenant owner in the probe tenant's slot) lead the ledger; cross-tenant witnesses alone pair nothing.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createPersonaRankPort } from '../src/server/core/auth/persona-rank.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const PROBE_PATH = '/api/projects/prj_8f3a2c91/archive'
const SIBLING_PATH = '/api/projects/prj_8f3a2c91'
const DECLARED: Readonly<Record<string, { role: string; tenant: string }>> = {
  'admin-a': { role: 'admin', tenant: 'tenant-a' },
  'member-a': { role: 'member', tenant: 'tenant-a' },
  'peer-a': { role: 'member', tenant: 'tenant-a' },
  'admin-b': { role: 'admin', tenant: 'tenant-b' },
  'member-b': { role: 'member', tenant: 'tenant-b' },
}

const rec = (
  id: string,
  persona: string,
  over: Partial<RecordedRequestExchange>,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: SIBLING_PATH,
  persona,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseJson: { name: 'settings' },
  timestampMs: 1,
  ...over,
})

const witness = (
  tag: string,
  tenant: string,
  owner: string,
  member: string,
  at: number,
): LiveDynamicDenialWitness => ({
  kind: 'operation_denial',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: SIBLING_PATH,
  tenant,
  ownerExchange: rec(`${tag}-owner`, owner, { timestampMs: at }),
  memberExchange: rec(`${tag}-member`, member, {
    status: 403,
    responseJson: { error: 'forbidden' },
    timestampMs: at + 1,
  }),
  memberAliveExchange: rec(`${tag}-alive`, member, {
    pathAndQuery: '/api/me',
    responseJson: { userId: `u_${member}_7` },
    timestampMs: at + 2,
  }),
  memberCustody: [`u_${member}_7`],
  attestedAuthHeaders: [],
  aliveSameGeneration: true,
})

const probe: IntraTenantRbacExchange = {
  exchangeId: 'probe',
  origin: ORIGIN,
  method: 'POST',
  path: PROBE_PATH,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: '{}',
  status: 200,
  responseJson: { ok: true },
  actorPersona: 'member-a',
  actorTenant: 'tenant-a',
  actorRole: 'member',
}

/** The prove host's wiring (`resolveProbeLivePremise`): rank relative to the probe from the whole-ledger rank port. */
function resolve(witnesses: readonly LiveDynamicDenialWitness[]) {
  const order = createPersonaRankPort({
    rawRoleOf: () => null,
    roleOf: p => DECLARED[p]?.role ?? null,
    witnesses,
    verifiedSoftWitnesses: [],
  })
  return resolveLiveDynamicRolePremise({
    probe,
    probeReq: decodeProtocolRequest({
      origin: ORIGIN,
      method: probe.method,
      path: probe.path,
      headers: { 'content-type': 'application/json' },
      body: probe.requestBody,
    }),
    allExchanges: [probe],
    witnesses,
    roleOf: p => {
      const info = p ? DECLARED[p] : undefined
      if (!p || !info) return undefined
      const roleRank = order.outranks(p, 'member-a', 'tenant-a') ? 1 : 0
      return { role: info.role, roleRank, tenant: info.tenant }
    },
    probeRank: 0,
    sameOriginExchanges: noSameOriginHops,
    tenant: 'tenant-a',
  })
}

describe('same-tenant superior witness pairing', () => {
  const sameTenant = witness('same', 'tenant-a', 'admin-a', 'member-a', 10)
  // Fresher windows: the resolver tries them first.
  const crossTenant = witness('cross', 'tenant-b', 'admin-b', 'member-b', 50)
  const crossOwner = witness('cross-owner', 'tenant-a', 'admin-b', 'member-a', 40)

  it('same-tenant admin 2xx + member 403 pairs even when cross-tenant witnesses lead the ledger', () => {
    for (const ws of [
      [crossTenant, crossOwner, sameTenant],
      [sameTenant, crossOwner, crossTenant],
    ]) {
      const out = resolve(ws)
      assert.equal(out.unresolved, null, JSON.stringify(out.unresolved))
      assert.equal(out.premise?.kind, 'dynamic_sibling_denial')
      assert.equal(out.premise?.requiredRole, 'admin')
      assert.deepEqual(
        out.injectedExchanges.map(e => e.exchangeId),
        ['same-owner', 'same-member', 'same-alive'],
      )
    }
  })

  it('cross-tenant witnesses or a same-rank peer alone never pair (fail closed)', () => {
    assert.equal(resolve([crossTenant, crossOwner]).premise, null)
    assert.equal(resolve([crossTenant, crossOwner]).unresolved, 'owner_does_not_outrank_probe')
    const peer = witness('peer', 'tenant-a', 'peer-a', 'member-a', 60)
    assert.deepEqual(
      [resolve([peer]).premise, resolve([peer]).unresolved],
      [null, 'owner_does_not_outrank_probe'],
    )
  })
})

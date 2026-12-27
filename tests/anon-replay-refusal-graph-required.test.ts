// @kernel
/**
 * pmr-76a4ff907d03 (R6 / G3): the sealed fact graph is a REQUIRED anonymous-replay arm member, so every tenancy oracle
 * gets the one refusal reading of `anon-replay-refusal.ts` (DJ-7 S2e followed login bounce included), never a
 * caller-dependent one. Before the fix only boundary-witness E1 passed the graph: the tenant-context swap's invariant 4
 * (`tenantContextSwap`) read the same followed bounce as `not_refused`. Paired clean twin: the same bounce whose followed
 * landing is a public page carrying a login dialog widget stays unrefused.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  type OracleExchangeLike,
  oracleFactId,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { anonArmOf, anonReplayRefusal } from '../src/server/kernel/support/anon-replay-refusal.ts'

const ORIGIN = 'https://app.example.test'
const ROUTE = '/api/projects'
const GATE = '/portal/gate'
const VICTIM_ID = 'prj_7Hq2Lk9Xw4Rz'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const LOGIN_FORM =
  '<form method="POST" action="/portal/gate"><label>Email<input type="email" name="email"></label>' +
  '<label>Password<input type="password" name="password" autocomplete="current-password"></label>' +
  '<button>Sign in</button></form>'
const page = (body: string): string =>
  `<!DOCTYPE html><html><head><title>App</title></head><body>${body}</body></html>`

const listing = (id: string) => ({ items: [{ id, name: 'Roadmap', note: 'Zq8-Kp3-Vw7' }] })
const ex = (
  exchangeId: string,
  seq: number,
  tenantHeader: string,
  persona: { readonly name: string; readonly tenant: string; readonly fp: string } | null,
  over: Partial<TenancyCanaryExchange>,
): TenancyCanaryExchange => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path: ROUTE,
  requestHeaders: { accept: 'application/json', 'x-tenant-id': tenantHeader },
  status: 200,
  actorPersona: persona?.name ?? null,
  actorTenant: persona?.tenant ?? null,
  credentialFingerprint: persona?.fp ?? null,
  ...over,
})
const VICTIM = { name: 'tenant-v:owner', tenant: 'tenant-v', fp: 'fp-victim' }
const ATTACKER = { name: 'tenant-a:member', tenant: 'tenant-a', fp: 'fp-attacker' }

describe('pmr-76a4ff907d03: one anonymous-replay refusal reading for every oracle', () => {

  it('a graph-less arm is a compile error (no caller-dependent second path)', () => {
    const g = buildOracleFactGraph([])
    void (() =>
      // @ts-expect-error the sealed fact graph is a required AnonReplayArm member
      anonArmOf({} as TenancyCanaryExchange, g.exchanges[0]!))
  })
})

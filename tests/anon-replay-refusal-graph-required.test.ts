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
import type { TenancyCanaryExchange } from '../src/server/kernel/oracles/tenancy-canary.ts'
import { tenantContextSwap } from '../src/server/kernel/support/canary-object-custody.ts'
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

/** A header-swap round whose anonymous replay of the probe's tenant context bounces to `GATE` and lands on `landing`. */
function round(landingHtml: string) {
  const setup = ex('setup', 1, 'tenant-v', VICTIM, { responseJson: listing(VICTIM_ID) })
  const baseline = ex('baseline', 2, 'tenant-a', ATTACKER, {
    responseJson: listing('prj_3Bn8Pd5Yc1Gs'),
  })
  const probe = ex('probe', 3, 'tenant-v', ATTACKER, { responseJson: listing(VICTIM_ID) })
  const anon = ex('anon', 4, 'tenant-v', null, {
    status: 302,
    responseHeaders: { ...HTML, location: GATE },
    responseBody: '',
  })
  const landing = ex('landing', 5, 'tenant-v', null, {
    path: GATE,
    requestHeaders: { accept: 'text/html' },
    responseHeaders: HTML,
    responseBody: landingHtml,
  })
  const graph = buildOracleFactGraph([setup, baseline, probe, anon, landing])
  const fact = (x: OracleExchangeLike) => graph.exchangesById.get(oracleFactId(x))!
  const verdict = tenantContextSwap({
    graph,
    baseline,
    probe,
    pf: fact(probe),
    pool: [],
    anon: [anon],
    victimT: 'tenant-v',
    attackerT: 'tenant-a',
    victimId: VICTIM_ID,
    argSwap: () => 0,
    anchor: fact(setup),
  })
  const primitive = anonReplayRefusal(
    anonArmOf(anon, fact(anon), graph),
    { kind: 'denied_or_not_found' },
    false,
  ).kind
  return { verdict, primitive }
}

describe('pmr-76a4ff907d03: one anonymous-replay refusal reading for every oracle', () => {
  it('a followed login bounce credits the context-swap anon control exactly as the primitive does', () => {
    assert.deepEqual(round(page(`<main>${LOGIN_FORM}</main>`)), {
      verdict: 'ok',
      primitive: 'refused',
    })
  })

  it('clean twin: a public landing with a login dialog widget refuses nothing anywhere', () => {
    assert.deepEqual(round(page(`<p>Catalogue</p><dialog>${LOGIN_FORM}</dialog>`)), {
      verdict: 'tenant_context_anon_not_denied',
      primitive: 'not_refused',
    })
  })

  it('a graph-less arm is a compile error (no caller-dependent second path)', () => {
    const g = buildOracleFactGraph([])
    void (() =>
      // @ts-expect-error the sealed fact graph is a required AnonReplayArm member
      anonArmOf({} as TenancyCanaryExchange, g.exchanges[0]!))
  })
})

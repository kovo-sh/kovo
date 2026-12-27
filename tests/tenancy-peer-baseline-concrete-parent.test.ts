/**
 * BH49 (@kernel, R3-05): the same-tenant peer-isolation baseline must be the probe's own concrete parent collection, never
 * a template-equal sibling (numeric / UUID parent ids collapse to `:id`). A sibling project's task list trivially omits
 * the victim task, so it proves nothing about a team-shared project. Clean twin (concrete parent baseline) confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  responseHeaders: Record<string, string>
  requestJson?: unknown
  requestHeaders?: Record<string, string>
}
interface CorpusCase {
  side: string
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
}

const PIN = 'bh49-fp-tenancy-peer-baseline-sibling-parent'
const load = (): CorpusCase =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${PIN}.json`), 'utf8'),
  ) as CorpusCase
const exOf = (c: CorpusCase, id: string): CorpusEx => c.exchanges.find(e => e.id === id)!

function run(c: CorpusCase): string {
  const xs: TenancyCanaryExchange[] = c.exchanges.map((ex, i) => {
    const p = c.personas.find(x => x.handle === ex.persona)
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin: 'http://127.0.0.1:4400',
      method: ex.method,
      path: ex.pathAndQuery,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...ex.requestHeaders },
      ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      responseJson: JSON.parse(ex.body) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(get('setup').responseBody ?? '')![0]
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    peerIsolation: true,
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: get('setup'),
    attackerBaselineExchange: get('peer_list'),
    probeExchange: get('prb'),
    anonExchanges: [get('anon_same_object')],
    controlExchanges: [],
    transcript: xs.filter(x => !['setup', 'prb'].includes(x.exchangeId)),
  })
  return v.confirmed ? 'confirmed' : `authz_effect/${v.rejectedBy}`
}
const REJECT = 'tenancy_canary/missing_attacker_baseline_control'

test('BH49 peer baseline: a template-equal sibling parent collection never confirms a peer IDOR', () => {
  const c = load()
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(run(c), 'authz_effect/effect_policy_open')
  // UUID parents collapse to the same template too.
  const uuid = load()
  exOf(uuid, 'setup').pathAndQuery = '/api/projects/0f1e2d3c-4b5a-4968-8778-695a4b3c2d1e/tasks'
  exOf(uuid, 'prb').pathAndQuery = '/api/projects/0f1e2d3c-4b5a-4968-8778-695a4b3c2d1e/tasks/88213'
  exOf(uuid, 'anon_same_object').pathAndQuery = exOf(uuid, 'prb').pathAndQuery
  exOf(uuid, 'peer_list').pathAndQuery = '/api/projects/7e6d5c4b-3a29-4817-9605-f4e3d2c1b0a9/tasks'
  assert.equal(run(uuid), 'authz_effect/effect_policy_open')
})

test('BH49 R3-05 review: a sibling-ancestor or other-workspace-header baseline never confirms', () => {
  const ancestor = load()
  exOf(ancestor, 'setup').pathAndQuery = '/api/workspaces/2207/projects/4410/tasks'
  exOf(ancestor, 'prb').pathAndQuery = '/api/workspaces/2207/projects/4410/tasks/88213'
  exOf(ancestor, 'anon_same_object').pathAndQuery = exOf(ancestor, 'prb').pathAndQuery
  exOf(ancestor, 'peer_list').pathAndQuery = '/api/workspaces/3318/projects/4410/tasks'
  assert.equal(run(ancestor), 'authz_effect/effect_policy_open')
  const header = load()
  exOf(header, 'peer_list').pathAndQuery = '/api/projects/4410/tasks'
  exOf(header, 'peer_list').requestHeaders = { 'x-tenant-context': 'ws_peer_own' }
  assert.equal(run(header), 'authz_effect/effect_policy_open')
})

test('BH49 peer baseline clean twin: the probe’s own concrete parent collection still confirms', () => {
  const twin = load()
  exOf(twin, 'peer_list').pathAndQuery = '/api/projects/4410/tasks'
  assert.equal(run(twin), 'authz_effect/effect_policy_open')
  const slash = load()
  exOf(slash, 'peer_list').pathAndQuery = '/api/projects/4410/tasks/'
  assert.equal(run(slash), 'authz_effect/effect_policy_open')
})

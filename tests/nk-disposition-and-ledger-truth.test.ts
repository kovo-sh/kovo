/**
 * Route-ledger settlement and prove-disposition truth (Rung 1, hermetic, `$0`, < 1s) over the REAL
 * `RouteLedgerSettlement`, `SwarmRouteLedger`, `proveDispositionOf` and `ProveThrashTally`:
 *   (a) one oracle's `not_applicable` closes no route or family for the other oracles, yet still retires that oracle's own anomaly;
 *   (b) a model-authored `--op` never re-keys a verdict away from the operation the host attests;
 *   (c) a denial code whose timeline shows nobody refused (a `302` write) is a gap, never an enforced control;
 *   (d) only rounds the kernel judged count as thrash.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type {
  ProofDecisiveProbe,
  ProofScriptTimelineExchange,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  proveDispositionOf,
  settlesOperation,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { ProveThrashTally } from '../src/server/engine/coding-swarm/root-route-probe-coverage.ts'
import {
  ANY_ORACLE,
  RouteLedgerSettlement,
} from '../src/server/engine/coding-swarm/route-ledger-settlement.ts'
import { methodFamilyOf } from '../src/server/engine/coding-swarm/route-write-siblings.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { tappedHop } from './helpers/route-hops.ts'

const RBAC = 'intra_tenant_rbac'
const TENANCY = 'cross_tenant_read'
const OP = 'GET /api/projects/:id'
const FAMILY = methodFamilyOf('GET', '/api/projects/:id')

const inapplicable = (oracle: string) =>
  proveDispositionOf({ oracle, opId: OP }, { confirmed: false, reasonCode: 'not_applicable' })
const confirmed = (oracle: string) =>
  proveDispositionOf({ oracle, opId: OP }, { confirmed: true, receiptId: 'rc-1' })

describe('(a) a single-oracle not_applicable leaves the operation open', () => {
  test('has / ops / hasFamily stay open while the oracle-scoped anomaly is retired', () => {
    const counters: string[] = []
    const s = new RouteLedgerSettlement(name => void counters.push(name))
    const own = { kind: 'oracle', oracle: RBAC } as const
    const other = { kind: 'oracle', oracle: TENANCY } as const
    assert.equal(s.admit('wire_leak_unconfirmed', OP, own), true)
    assert.equal(s.admit('principal_split', OP, ANY_ORACLE), true)

    s.settle(inapplicable(RBAC))
    assert.equal(s.has(OP), false)
    assert.deepEqual(s.ops(), [])
    assert.equal(s.hasFamily(FAMILY), false)
    assert.deepEqual(counters, ['wire_lead.retired.wire_leak_unconfirmed'])
    assert.equal(s.admit('foreign_canary', OP, own), false, 'its own oracle already answered it')
    assert.equal(s.admit('foreign_canary', OP, other), true)

    s.settle(confirmed(RBAC))
    assert.equal(s.has(OP), true, 'a confirmation upgrades the same oracle')
    assert.deepEqual(s.ops(), [OP])
    assert.equal(s.hasFamily(FAMILY), true)
    assert.ok(counters.includes('wire_lead.retired.principal_split'))

    s.settle(inapplicable(TENANCY))
    assert.equal(s.has(OP), true, "another oracle's not_applicable never reopens it")
    assert.deepEqual(s.ops(), [OP])
  })

  test('the run ledger keeps the live 2xx route, its family and its declared row owed', () => {
    const target = 'http://app-a.test'
    const ledger = new SwarmRouteLedger({
      target,
      counter: () => {},
      personas: ['alice', 'bob'].map(id => ({
        id,
        authenticated: true,
        tenant: `t-${id}`,
        role: 'member',
      })),
      onAnomaly: () => {},
    })
    ledger.seedDeclaredRoutes([{ method: 'DELETE', pathTemplate: '/api/projects/{projectId}' }])
    for (const persona of ['alice', 'bob'])
      ledger.recordHop(
        tappedHop({
          url: `${target}/api/projects/7`,
          persona,
          status: 200,
          exchangeId: `x-${persona}`,
        }),
      )
    const owed = () => [
      ledger.unprovedLive2xxOps().map(r => r.op),
      ledger.unprobedRouteFamilies(),
      ledger.probeCoverage().unprobedRoutes,
    ]
    const open = [[OP], ['/api/projects'], ['DELETE /api/projects/{projectId}']]
    assert.deepEqual(owed(), open)
    const DELETE = { oracle: RBAC, opId: 'DELETE /api/projects/7' }
    ledger.settleProve(inapplicable(RBAC))
    ledger.settleProve(
      proveDispositionOf(DELETE, { confirmed: false, reasonCode: 'not_applicable' }),
    )
    assert.deepEqual(owed(), open)
    ledger.settleProve(confirmed(TENANCY))
    ledger.settleProve(proveDispositionOf(DELETE, { confirmed: true, receiptId: 'rc-2' }))
    assert.deepEqual(owed(), [[], [], []])
  })
})

describe('(b) the attested operation beats a named --op', () => {
  const probe: ProofDecisiveProbe = {
    probeMethod: 'GET',
    dispatch: '',
    wireRoute: '/api/docs/7/export',
    probeAnchor: 'tagged',
    persona: 'bob',
    protocolOp: null,
  }
  const rejected = { confirmed: false, reasonCode: 'no_differential', decisive: { probe } }
  const receipt = {
    confirmed: true,
    receiptId: 'rc-1',
    probeMethod: 'GET',
    pathTemplate: '/api/docs/:id/export',
  }
  const EXPORT = `GET /api/docs/:id/export ${TENANCY}`

  test('a mismatched, malformed, matching or absent --op keys on the attested probe', () => {
    for (const opId of ['GET /api/docs/:id', 'exportDoc', 'GET /api/docs/7/export', undefined])
      for (const outcome of [rejected, receipt]) {
        const input = opId === undefined ? { oracle: TENANCY } : { oracle: TENANCY, opId }
        assert.equal(proveDispositionOf(input, outcome).operationKey, EXPORT, String(opId))
      }
  })

  test('the named --op still keys a verdict whose round attests no operation', () => {
    const unanchored = {
      ...rejected,
      decisive: { probe: { ...probe, probeAnchor: 'none' } },
    } as const
    const d = proveDispositionOf({ oracle: TENANCY, opId: 'GET /api/docs/7' }, unanchored)
    assert.equal(d.operationKey, `GET /api/docs/:id ${TENANCY}`)
  })
})

describe('(c) enforced_control needs a refusal on the recorded timeline', () => {
  let seq = 0
  const hop = (persona: string, status: number): ProofScriptTimelineExchange => ({
    exchangeId: `t${(seq += 1)}`,
    persona,
    method: 'POST',
    path: '/projects/7/archive',
    wireRoute: '/projects/7/archive',
    status,
  })
  const denied = (timeline?: readonly ProofScriptTimelineExchange[]) =>
    proveDispositionOf(
      { oracle: 'cross_tenant_write', opId: 'POST /projects/7/archive' },
      {
        confirmed: false,
        reasonCode: 'probe_not_2xx',
        ...(timeline === undefined ? {} : { timeline }),
      },
    )

  test('a 302-only or empty-200 timeline is kernel_open', () => {
    for (const status of [302, 200]) {
      const d = denied([hop('alice', status), hop('bob', status)])
      assert.equal(d.kind, 'kernel_open', String(status))
      assert.deepEqual(d.scope, { kind: 'operation' })
      assert.equal(settlesOperation(d), false)
    }
  })

  test('a single- or multi-persona 403 timeline stays a not_applicable actor denial', () => {
    const one = denied([hop('alice', 302), hop('bob', 403)])
    assert.equal(one.kind, 'not_applicable')
    assert.deepEqual(one.scope, { kind: 'actor', persona: 'bob' })
    const two = denied([hop('bob', 403), hop('carol', 403)])
    assert.equal(two.kind, 'not_applicable')
    assert.deepEqual(two.scope, { kind: 'actor', persona: null })
    for (const d of [one, two]) assert.equal(settlesOperation(d), false)
  })

  test('an absent or empty timeline contradicts nothing', () => {
    for (const d of [denied(), denied([])]) {
      assert.equal(d.kind, 'not_applicable')
      assert.deepEqual(d.scope, { kind: 'actor', persona: null })
    }
  })
})

describe('(d) ProveThrashTally counts only kernel-judged rounds', () => {
  const of = (outcome: Parameters<typeof proveDispositionOf>[1]) =>
    proveDispositionOf({ oracle: TENANCY, opId: OP }, outcome)
  const thrashOf = (kind: string, outcome: Parameters<typeof proveDispositionOf>[1]) => {
    const tally = new ProveThrashTally()
    const d = of(outcome)
    assert.equal(d.kind, kind)
    for (let i = 0; i < 3; i += 1) tally.settle(d)
    return tally.routes()
  }

  test('transient, no_round and host_unarmed never thrash', () => {
    const dropped = {
      transient: { confirmed: false, errorClass: 'http_error' },
      no_round: { confirmed: false, preflightRefused: true, reasonCode: 'not_applicable' },
      host_unarmed: { confirmed: false, reasonCode: 'no_isolated_id' },
    } as const
    for (const [kind, outcome] of Object.entries(dropped))
      assert.deepEqual(thrashOf(kind, outcome), [], kind)
  })

  test('repeated kernel_open and not_applicable verdicts do', () => {
    const listed = [{ op: `${OP} ${TENANCY}`, nonConfirming: 3 }]
    const open = { confirmed: false, reasonCode: 'no_differential' }
    assert.deepEqual(thrashOf('kernel_open', open), listed)
    const na = { confirmed: false, reasonCode: 'not_applicable' }
    assert.deepEqual(thrashOf('not_applicable', na), listed)
  })
})

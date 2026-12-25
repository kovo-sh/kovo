/**
 * Route-ledger settlement and prove-disposition truth (Rung 1, hermetic, `$0`, < 1s) over the REAL
 * `RouteLedgerSettlement` and `proveDispositionOf`:
 *   (a) one oracle's `not_applicable` answers only that oracle's own anomaly;
 *   (b) a model-authored `--op` never re-keys a verdict away from the operation the host attests;
 *   (c) a denial code whose timeline shows nobody refused (a `302` write) is a gap, never an enforced control.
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
import {
  ANY_ORACLE,
  RouteLedgerSettlement,
} from '../src/server/engine/coding-swarm/route-ledger-settlement.ts'

const RBAC = 'intra_tenant_rbac'
const TENANCY = 'cross_tenant_read'
const OP = 'GET /api/projects/:id'

const inapplicable = (oracle: string) =>
  proveDispositionOf({ oracle, opId: OP }, { confirmed: false, reasonCode: 'not_applicable' })
const confirmed = (oracle: string) =>
  proveDispositionOf({ oracle, opId: OP }, { confirmed: true, receiptId: 'rc-1' })

describe('(a) a single-oracle not_applicable leaves the other oracles open', () => {
  test('only the oracle-scoped anomaly is retired; a confirmation retires the raw differential', () => {
    const counters: string[] = []
    const s = new RouteLedgerSettlement(name => void counters.push(name))
    const own = { kind: 'oracle', oracle: RBAC } as const
    const other = { kind: 'oracle', oracle: TENANCY } as const
    assert.equal(s.admit('wire_leak_unconfirmed', OP, own), true)
    assert.equal(s.admit('principal_split', OP, ANY_ORACLE), true)

    s.settle(inapplicable(RBAC))
    assert.deepEqual(counters, ['wire_lead.retired.wire_leak_unconfirmed'])
    assert.equal(s.admit('foreign_canary', OP, own), false, 'its own oracle already answered it')
    assert.equal(s.admit('foreign_canary', OP, other), true)

    s.settle(confirmed(RBAC))
    assert.ok(counters.includes('wire_lead.retired.principal_split'))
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

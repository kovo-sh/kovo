/**
 * Route-ledger settlement and prove-disposition truth (Rung 1, hermetic, `$0`, < 1s) over the REAL
 * `RouteLedgerSettlement` and `proveDispositionOf`:
 *   (a) one oracle's `not_applicable` answers only that oracle's own anomaly;
 *   (b) a model-authored `--op` never re-keys a verdict away from the operation the host attests;
 *   (c) a denial code whose timeline shows nobody refused (a `302` write) is a gap, never an enforced control.
 */
import { confirmedOn, decisiveOn } from './helpers/attested-operation.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type {
  ProofDecisiveProbe,
  ProofScriptTimelineExchange,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  dispositionKeyOf,
  proveDispositionOf,
  settlesOperation,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { RouteLedgerSettlement } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import {
  describeOracles,
  routeSettlesNonAuthz,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { operationKey } from './helpers/branded-seams.ts'

const RBAC = 'intra_tenant_rbac'
const TENANCY = 'cross_tenant_read'
const OP = 'GET /api/projects/:id'
const TARGET = toCanonicalOrigin('http://app-a.test')!
const OTHER = toCanonicalOrigin('http://svc-b.test')!

const inapplicable = (oracle: string) =>
  proveDispositionOf(
    { oracle },
    { confirmed: false, reasonCode: 'not_applicable', ...decisiveOn(OP) },
  )
const confirmed = (oracle: string) =>
  proveDispositionOf({ oracle }, confirmedOn(OP))

describe('(a) a single-oracle not_applicable leaves the other oracles open', () => {
  test('a not_applicable retires nothing; a confirmation retires the raw differential', () => {
    const counters: string[] = []
    const s = new RouteLedgerSettlement(TARGET, name => void counters.push(name))
    assert.equal(
      s.admit('principal_split', { origin: TARGET, route: operationKey(OP) }, ['x1']),
      true,
    )

    s.settle(inapplicable(RBAC))
    assert.equal(counters.length, 0, 'a single-oracle not_applicable retires nothing')

    s.settle(confirmed(RBAC))
    assert.ok(counters.includes('wire_lead.retired.principal_split'))
  })

  test('a confirmation retires only the anomaly on the origin its probe was recorded on', () => {
    const counters: string[] = []
    const s = new RouteLedgerSettlement(TARGET, name => void counters.push(name))
    const route = operationKey(OP)
    s.admit('principal_split', { origin: OTHER, route }, ['x1'])
    s.settle(confirmed(RBAC)) // attests no origin: the run's target stands in
    s.settle({ ...confirmed(RBAC), origin: TARGET })
    assert.deepEqual(counters, [])
    s.settle({ ...confirmed(RBAC), origin: OTHER })
    assert.deepEqual(counters, ['wire_lead.retired.principal_split'])
  })
})

describe('(a2) only an access-control confirmation answers a difference between personas', () => {
  const at = { origin: TARGET, route: operationKey(OP) }
  const SPLITS = ['authentication_split', 'principal_split', 'multi_persona_write'] as const
  const settlement = () => {
    const counters: string[] = []
    return { counters, s: new RouteLedgerSettlement(TARGET, name => void counters.push(name)) }
  }

  test('TP: another defect confirmed there neither retires nor suppresses it', () => {
    for (const oracle of ['query_differential', 'header_contract', 'xss_stored', 'not_an_oracle'])
      for (const kind of SPLITS) {
        const { counters, s } = settlement()
        s.settle(confirmed(oracle))
        assert.equal(s.admit(kind, at, ['x1']), true, `${oracle} ${kind}`)
        s.settle(confirmed(`${oracle}`))
        s.settle({ ...confirmed(oracle), oracle: 'compute_expr' })
        assert.deepEqual(counters, [], `${oracle} ${kind}`)
      }
  })

  test('clean twin: an access-control confirmation retires a posted one and suppresses a later one', () => {
    for (const oracle of [RBAC, TENANCY, 'missing_authentication'])
      for (const kind of SPLITS) {
        const { counters, s } = settlement()
        s.admit(kind, at, ['x1'])
        s.settle(confirmed('query_differential'))
        s.settle(confirmed(oracle))
        assert.deepEqual(counters, [`wire_lead.retired.${kind}`])
        const later = settlement()
        later.s.settle(confirmed(oracle))
        assert.equal(later.s.admit(kind, at, ['x1']), false)
        assert.deepEqual(later.counters, ['wire_lead.settled_before_post'])
      }
  })

  /** The AuthZ-tallied routes whose claim is no answer to who may reach the operation. */
  const OTHER_DEFECTS = [
    'auth_state_machine',
    'step_up_bypass',
    'anti_abuse_parity',
    'signed_url_upload_policy',
    'xff_ratelimit_bypass',
    'app_stated_limits',
    'browser_csrf',
    'browser_clickjacking',
    'browser_sso',
    'browser_cswsh',
  ]
  const authzRoutes = describeOracles().filter(r => !routeSettlesNonAuthz(r))

  test('TP: a rate-limit, CSRF or framing confirmation neither retires nor suppresses it', () => {
    for (const oracle of OTHER_DEFECTS)
      for (const kind of SPLITS) {
        const posted = settlement()
        posted.s.admit(kind, at, ['x1'])
        posted.s.settle(confirmed(oracle))
        assert.deepEqual(posted.counters, [], `${oracle} ${kind}`)
        const later = settlement()
        later.s.settle(confirmed(oracle))
        assert.equal(later.s.admit(kind, at, ['x1']), true, `${oracle} ${kind}`)
      }
  })

  test('clean twin: every other AuthZ route still answers it', () => {
    const answering = authzRoutes.filter(r => {
      const { s } = settlement()
      s.settle(confirmed(r.canonical))
      return !s.admit('principal_split', at, ['x1'])
    })
    assert.deepEqual(
      answering.map(r => r.canonical),
      authzRoutes.map(r => r.canonical).filter(name => !OTHER_DEFECTS.includes(name)),
    )
    assert.ok(answering.length > 0)
  })

  test('any confirmation answers an unexplored template; none answers a crossed canary', () => {
    const { counters, s } = settlement()
    s.admit('unexplored_template', at, ['x1'])
    for (const kind of ['foreign_canary', 'redirect_canary', 'vertical_canary'] as const)
      s.admit(kind, at, ['x1'])
    s.settle(confirmed('query_differential'))
    s.settle(confirmed(RBAC))
    assert.deepEqual(counters, ['wire_lead.retired.unexplored_template'])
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
    accessDecision: 'observed',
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
        assert.equal(dispositionKeyOf(proveDispositionOf(input, outcome)), EXPORT, String(opId))
      }
  })

  test('a named --op never keys a verdict whose round attests no operation', () => {
    const unanchored = {
      ...rejected,
      decisive: { probe: { ...probe, probeAnchor: 'none' } },
    } as const
    const named = { oracle: TENANCY, opId: 'GET /api/docs/7' }
    const d = proveDispositionOf(named, unanchored)
    assert.equal(dispositionKeyOf(d), null)
    assert.equal(settlesOperation(d), false)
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
      { oracle: 'cross_tenant_write' },
      {
        ...decisiveOn('POST /projects/7/archive'),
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

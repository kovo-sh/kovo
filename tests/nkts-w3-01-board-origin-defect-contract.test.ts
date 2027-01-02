/**
 * Rung-1 (<5s, `$0`): a protocol-state sub-oracle is a contract of its own, the origin of a board post survives its
 * hand-off, and no post is argued whatever origin it names.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { parseSourceOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import type { RuntimeSourceLead } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { WireAnomaly } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { Store } from '../src/server/store.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { confirmationCovers } from '../src/server/verify/leads/confirmed-operation.ts'
import { createConfirmedOperationLedger } from '../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  selectUnifiedReviewCandidates,
  type BoardLeadPost,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  factScopeOf,
  refutesQuestion,
  reviewedQuestionOf,
  settlesReviewOf,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { post } from './helpers/wire-veto-intake.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { sealedClaim } from './helpers/sealed-claim.ts'

const A = requireCanonicalOrigin('http://app-a.localhost')
const B = requireCanonicalOrigin('http://app-b.localhost')
const C = requireCanonicalOrigin('http://app-c.localhost')
const OP = 'GET /api/docs/:id'
const RBAC = 'intra_tenant_rbac'

test('a post gets no intake decision, whichever origin it names or leaves ambiguous', () => {
  const at = (origin: string) => ({ origin, method: 'GET', pathTemplate: '/api/docs/:id' })
  const claim = post(OP, null)
  const boardLeads: BoardLeadPost[] = [claim, ...[A, B, C].map(origin => ({ ...claim, origin }))]
  const decisions = selectUnifiedReviewCandidates(
    {
      leads: [],
      witnessesOf: () => assert.fail('no lead is stored'),
      settledChoices: new Map(),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: { ...NO_SOURCE_FACTS, routes: [at(A), at(B)], boardLeads },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.deepEqual(decisions, [])
})

describe('a protocol-state sub-oracle is its own contract', () => {
  /** Each defect route and the contract its reviews share: its own name, else the class its taxonomy entry declares. */
  const NAMED = {
    csrf_bypass: 'csrf',
    serial_twin_race: 'serial_twin_race',
    mixed_op_race: 'mixed_op_race',
    authority_twin_mass_assign: 'mass_assignment',
    prerequisite_omission: 'prerequisite_omission',
    forced_session_invalidation: 'forced_session_invalidation',
    credential_redemption: 'credential_redemption',
  }
  const meets = (a: string, b: string) => [
    refutesQuestion(reviewedQuestionOf(a), reviewedQuestionOf(b)),
    settlesReviewOf(a, b),
  ]

  test('each defect route names its own contract, and the family name alone names none', () => {
    for (const [route, id] of Object.entries(NAMED))
      assert.deepEqual(reviewedQuestionOf(route), { kind: 'defect', id }, route)
    assert.deepEqual(reviewedQuestionOf('protocol_state'), { kind: 'unspecified' })
  })

  const CHECKS = ['jwt_oauth_bypass', 'step_up_bypass']

  test('every access-control route of the family declares its credential check', () => {
    const authz = describeOracles().filter(
      r => r.settlement === 'protocol_state' && !r.spec.nonAuthz,
    )
    assert.deepEqual(authz.map(r => r.canonical).toSorted(), CHECKS)
    for (const r of authz) assert.equal(r.spec.provesCredentialCheck, true, r.canonical)
  })

  test('a forged token and a skipped factor each name their own check, argued on the access-control facts', () => {
    for (const id of CHECKS) {
      assert.deepEqual(reviewedQuestionOf(id), { kind: 'credential_check', id }, id)
      assert.equal(factScopeOf(id), 'access_control', id)
    }
  })

  test('TP twin: no tenancy, role or other-check verdict closes a credential check, nor the reverse', () => {
    const others = ['bola', 'cross_tenant_write', 'bfla', 'intra_tenant_rbac', ...CHECKS]
    for (const check of CHECKS)
      for (const other of others.filter(o => o !== check)) {
        assert.deepEqual(meets(other, check), [false, false], `${other} -> ${check}`)
        assert.deepEqual(meets(check, other), [false, false], `${check} -> ${other}`)
      }
    assert.equal(settlesReviewOf('jwt_forgery', 'step_up_bypass'), false)
  })

  test('clean twin: the confirm of a check, under its own or its kernel class, closes its lead', () => {
    for (const check of CHECKS) assert.deepEqual(meets(check, check), [true, true], check)
    assert.equal(settlesReviewOf('auth_bypass', 'step_up_bypass'), true)
    assert.equal(settlesReviewOf('jwt_forgery', 'jwt_oauth_bypass'), true)
  })

  test('a committed finding covers the check lead of its operation only when it proved that check', () => {
    const covers = (confirmed: string, lead: string) => {
      const ledger = createConfirmedOperationLedger()
      ledger.observe(A, 'POST', '/api/docs/7/rotate', undefined, confirmed)
      const operationKey = 'POST /api/docs/:id/rotate'
      const operations = ledger.operations()
      assert.equal(operations.length, 1)
      return operations.some(c =>
        confirmationCovers(c, { origin: c.origin, operationKey }, sealedClaim(lead)),
      )
    }
    for (const check of CHECKS) assert.equal(covers('bola', check), false, check)
    assert.equal(covers('jwt_forgery', 'step_up_bypass'), false)
    // Clean twins: the operation does match, and a proof of the check itself closes its lead.
    assert.equal(covers('bola', 'cross_tenant_write'), true)
    assert.equal(covers('auth_bypass', 'step_up_bypass'), true)
    assert.equal(covers('jwt_forgery', 'jwt_oauth_bypass'), true)
  })

  test('a defect route meets itself alone, and never an access-control route or the family name', () => {
    const defects = Object.keys(NAMED)
    const all = [...defects, 'step_up_bypass', 'jwt_oauth_bypass', 'protocol_state']
    for (const a of defects)
      for (const b of all) assert.deepEqual(meets(a, b), Array(2).fill(a === b), `${a} -> ${b}`)
  })
})

describe('the origin of a lead survives its hand-off', () => {
  test('the store keeps a posted origin, reads a legacy row as none, and drops one redaction alters', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-board-origin-'))
    const store = new Store(dir)
    t.after(() => {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { runId } = await setupApprovedRun(store, { seeds: [A] })
    const secrets = [{ value: 'synthetic-host-7f3a', placeholder: '[persona:a:token]' }]
    const persist = bindSwarmLeadPersistence(store, store.run(runId), secrets)
    const base = {
      source: 'board_lead',
      ...{ workerId: 'w1', mode: 'child', area: 'src' },
      ...{ targetArea: null, attachedFrom: null, routePath: null, oracle: RBAC, text: 'claim' },
    } as const
    const origins = [B, null, requireCanonicalOrigin('http://synthetic-host-7f3a.localhost')]
    for (const [i, origin] of origins.entries())
      persist({ ...base, origin, route: OP, boardSeq: i + 1 })
    persist({ ...base, origin: null, route: null, boardSeq: 4 })
    persist({ ...base, origin: B, route: OP, boardSeq: 5, attachedFrom: 4 })
    assert.deepEqual(
      store.listBoardLeads(runId).map(l => l.origin),
      [B, null, null, B],
    )
  })
})

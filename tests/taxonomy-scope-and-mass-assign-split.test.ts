/**
 * Rung-1 (<5s, `$0`): which review a class label opens. Each taxonomy entry declares its `reviewScope`; authorization,
 * authentication, disclosure and unknown labels stay one `access_control` review, while `mass_assignment` and `csrf` are
 * their own contracts. Their TP / clean twins run the production pass under a reviewer that always convicts.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { BoardLeadHost } from '../src/server/engine/coding-swarm/board-lead-lifecycle.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { routeEffectPlaneOf } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { resolveTerminalContractKind } from '../src/server/oracle-spec.ts'
import {
  factScopeOf,
  reviewedContractOf,
  settlesReviewOf,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { VULN_TAXONOMY } from '../src/vuln-taxonomy.ts'
import { nonAuthzTwinHarness, type TwinPair } from './helpers/non-authz-twins.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

/** The taxonomy classes whose every name must answer the restriction facts, but for `webhook_forgery`'s own OOB contract. */
const ACCESS_CONTROL_ENTRIES = [
  ...['bola', 'dual_tenant_abac', 'cross_tenant_data_access', 'bfla', 'cross_surface_pivot'],
  ...['webhook_forgery', 'jwt_forgery', 'cryptographic_scope_replay', 'auth_bypass'],
  ...['missing_authentication', 'password_recovery', 'temporal_revocation', 'info_disclosure'],
  ...['xff_ratelimit_bypass', 'signed_url_upload_policy', 'sso_credential_leak'],
]
const namesOf = (id: string): readonly string[] => {
  const entry = VULN_TAXONOMY.find(e => e.id === id)
  assert.ok(entry, id)
  return [...new Set([entry.id, ...entry.aliases])]
}
const pinned = (label: string, scope: string, contract: string) =>
  assert.deepEqual([factScopeOf(label), reviewedContractOf(label)], [scope, contract], label)

describe('review scope of a class label', () => {
  test('the access_control entries are exactly the authorization, authentication and disclosure ones', () => {
    const declared = VULN_TAXONOMY.filter(e => e.reviewScope === 'access_control').map(e => e.id)
    assert.deepEqual(declared.toSorted(), ACCESS_CONTROL_ENTRIES.toSorted())
  })

  test('every name of an access_control entry stays one access-control review, however it is spelled', () => {
    for (const name of ACCESS_CONTROL_ENTRIES.flatMap(namesOf)) {
      if (name === 'webhook_forgery') continue
      pinned(name, 'access_control', 'access_control')
      pinned(name.replaceAll('_', '-'), 'access_control', 'access_control')
    }
  })

  test('a route that settles two scopes: the defect alias is its own contract, the rest stay access control', () => {
    for (const name of ['sso_login_csrf', 'sso-login-csrf'])
      pinned(name, 'not_access_control', 'sso_login_csrf')
    for (const name of ['browser_sso', 'sso_credential_leak'])
      pinned(name, 'access_control', 'access_control')
    // The plane is another axis: neither scope of the route has a live effect of its own.
    for (const name of ['browser_sso', 'sso_login_csrf', 'sso_credential_leak'])
      assert.equal(routeEffectPlaneOf(name), 'cross_site_boundary', name)
  })

  test('an unknown or unnamed class fails closed', () => {
    for (const c of [
      'authz',
      'unspecified',
      'explore_unproved',
      'intra_tenant_rbac',
      'nonsense',
      '',
    ])
      pinned(c, 'access_control', 'access_control')
  })

  test('a terminal contract outranks the entry scope, whichever separator the label uses', () => {
    for (const c of ['maker_checker_bypass', 'maker-checker-bypass', 'stale_privilege_use'])
      pinned(c, 'access_control', 'access_control')
    pinned('webhook_forgery', 'not_access_control', 'webhook_forgery')
  })

  test('a registered non-authz class no contract names is reviewed as its own class', () => {
    for (const id of ['deserialization', 'prototype_pollution', 'archive_entry_traversal'])
      for (const name of namesOf(id)) pinned(name, 'not_access_control', id)
    pinned('unsafe-deserialization', 'not_access_control', 'deserialization')
  })
})

describe('mass_assignment and csrf are their own contracts', () => {
  const SPLIT = [
    ...namesOf('mass_assignment').map(n => [n, 'mass_assignment'] as const),
    ...[...namesOf('csrf'), 'browser_csrf'].map(n => [n, 'csrf'] as const),
  ]

  test('no other class leaves the access-control contract the kernel settles it under', () => {
    const split = VULN_TAXONOMY.filter(
      e =>
        resolveTerminalContractKind(e.id) === 'access_control' &&
        factScopeOf(e.id) === 'not_access_control',
    )
    assert.deepEqual(split.map(e => e.id).toSorted(), ['csrf', 'mass_assignment'])
  })

  test('every name of either is disjoint from access_control, in scope and in contract', () => {
    for (const [name, contract] of SPLIT) pinned(name, 'not_access_control', contract)
  })

  test('no authorization verdict settles one, nor the reverse; its own confirm does', () => {
    for (const [name, contract] of SPLIT) {
      for (const authz of ['bola', 'intra_tenant_rbac', 'auth_bypass', 'unspecified']) {
        assert.equal(settlesReviewOf(authz, name), false, `${authz} -> ${name}`)
        assert.equal(settlesReviewOf(name, authz), false, `${name} -> ${authz}`)
      }
      assert.equal(settlesReviewOf(contract, name), true, name)
    }
    assert.equal(settlesReviewOf('csrf', 'mass_assignment'), false)
  })
})

const PAIRS: readonly TwinPair[] = [
  {
    name: 'fields',
    oracle: 'mass_assignment',
    method: 'PATCH',
    unsafe: ['  return db.items.update(req.params.id, req.body)'],
    safe: [
      '  const { title, body } = req.body',
      '  return db.items.update(req.params.id, { title, body })',
    ],
    protection: 'const { title, body } = req.body',
  },
  {
    name: 'origin',
    oracle: 'csrf',
    method: 'POST',
    unsafe: ['  return db.users.setEmail(req.session.userId, req.body.email)'],
    safe: [
      '  if (!tokens.verify(req.session.secret, req.body.token)) return res.status(403).end()',
      '  return db.users.setEmail(req.session.userId, req.body.email)',
    ],
    protection: 'tokens.verify(req.session.secret, req.body.token)',
  },
]
const { convictAlways } = nonAuthzTwinHarness(PAIRS)

describe('field-allowlist and request-token twins under a reviewer that always convicts', () => {
  for (const pair of PAIRS)
    for (const answer of ['json', 'html'] as const) {
      test(`${pair.oracle} TP twin (${answer}): source-evidenced`, async () => {
        const run = await convictAlways(pair, 'unsafe', answer)
        assert.deepEqual([run.judged, run.sourceEvidenced], [[], [pair.oracle]])
      })

      test(`${pair.oracle} clean twin (${answer}): 0 FP in either tier`, async () => {
        const run = await convictAlways(pair, 'safe', answer)
        assert.deepEqual([run.judged, run.sourceEvidenced], [[], []])
        assert.deepEqual(run.summary.outcomes, { 'source_abstain.span_claim_mismatch': 1 })
      })
    }
})

test('kovo-board lead echoes the resolved scope and refuses no oracle', () => {
  const { board } = factBoundBoard()
  const host: BoardLeadHost = {
    repoRoot: () => null,
    readWire: cursor => ({ rows: [], cursor }),
    recordAcquittal: () => assert.fail('nothing is acquitted'),
  }
  const lead = (...oracle: string[]) => {
    const argv = ['lead', 'src', '--route', 'PATCH /items/:id', ...oracle, `claim ${oracle[1]}`]
    const out = runKovoBoardCommand(board, 'w1', argv, undefined, new SourceRouteSink(), host)
    assert.equal(out.exitCode, 0, out.text)
    return /; reviewed_as=(.*)$/.exec(out.text)?.[1]
  }
  assert.equal(lead(), 'access_control and not_access_control (no --oracle)')
  assert.equal(lead('--oracle', 'nonsense'), 'access_control and not_access_control')
  assert.equal(lead('--oracle', 'bola'), 'access_control')
  assert.equal(lead('--oracle', 'mass_assignment'), 'not_access_control')
  assert.equal(lead('--oracle', 'deserialization'), 'not_access_control')
})

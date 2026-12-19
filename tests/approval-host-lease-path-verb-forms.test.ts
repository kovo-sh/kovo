/**
 * The host_nondestructive / prefix lease path gate (`isHighRiskOrExternalMutationPath`) judges path verbs with the
 * SAME shared destructive-verb predicate (`hasDestructiveActionToken`) as lease body scans and JSON-RPC admission:
 * glued single-case segments, inflected forms, and ABBR+Pascal splits fail closed; benign paths stay lease-eligible.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import ts from 'typescript-v6'
import {
  evaluateClientApprovalLeaseEligibility,
  hasDestructiveActionToken,
  isHighRiskOrExternalMutationPath,
} from '../src/domain/approval.ts'
import { evaluateLeaseEligibility } from '../src/server/approval-pattern.ts'
import { inspectJsonRpcPayload } from '../src/server/boundary/transport/request-admission-mutation.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'

const JSON_CT = { 'content-type': 'application/json' }

const DESTRUCTIVE_PATHS = [
  '/api/users/42/impersonate',
  '/api/jobs/7/execute',
  '/api/account/deleteall',
  '/api/projects/7/deletion',
  '/api/HTTPDelete',
  '/api/tickets/7/escalate',
  '/api/workers/3/kill',
  '/api/cluster/shutdown',
  '/api/data/nuke',
  '/api/users/9/disable',
  '/api/accounts/9/suspend',
]

const BENIGN_PATHS = [
  '/api/items/42',
  '/api/profile',
  '/api/orders/123/notes',
  '/_actions/courses/redeemReferralAwardAction',
  '/api/v1/comments',
]

function leaseEligible(scope: 'host_nondestructive' | 'any', pathAndQuery: string): boolean {
  return evaluateLeaseEligibility({
    scope,
    method: 'POST',
    pathAndQuery,
    body: '{}',
    headers: JSON_CT,
  }).eligible
}

describe('host lease path gate: destructive verb forms', () => {
  for (const path of DESTRUCTIVE_PATHS) {
    test(`${path} is high-risk and never host/any lease-eligible`, () => {
      assert.equal(isHighRiskOrExternalMutationPath(path), true)
      assert.equal(leaseEligible('host_nondestructive', path), false)
      assert.equal(leaseEligible('any', path), false)
      const client = evaluateClientApprovalLeaseEligibility({
        scope: 'host_nondestructive',
        method: 'POST',
        pathAndQuery: path,
        riskLevel: 'low',
      })
      assert.equal(client.eligible, false)
    })
  }

  test('exact /delete segment stays refused', () => {
    assert.equal(isHighRiskOrExternalMutationPath('/api/users/delete'), true)
    assert.equal(leaseEligible('host_nondestructive', '/api/users/delete'), false)
  })

  for (const path of BENIGN_PATHS) {
    test(`clean twin ${path} stays host-lease eligible`, () => {
      assert.equal(isHighRiskOrExternalMutationPath(path), false)
      assert.equal(leaseEligible('host_nondestructive', path), true)
    })
  }

  for (const path of ['/api/OAuth/callback', '/api/APIKeys', '/api/ACLs', '/api/XMLBilling']) {
    test(`acronym subject ${path} stays high-risk under both tokenizations`, () => {
      assert.equal(isHighRiskOrExternalMutationPath(path), true)
      assert.equal(leaseEligible('host_nondestructive', path), false)
    })
  }

  test('every path verb the gate flags is also a shared destructive-action token', () => {
    for (const path of DESTRUCTIVE_PATHS) {
      assert.equal(hasDestructiveActionToken(path), true, path)
    }
  })
})

describe('approval/admission verb classifiers share one predicate', () => {
  const config = loadResolverConfig(process.cwd())
  // Probe corpus spanning every predicate branch: glued single-case, all-caps, inflected, ABBR+Pascal, camel, benign.
  const PROBES = [
    'terminateall',
    'DEACTIVATEUSER',
    'unregistered',
    'regenerating',
    'XMLWipe',
    'rotateKeys',
    'withdrawals',
    'broadcasting',
    'reissued',
    'evaluate',
    'dropdownOptions',
    'undeleteDraft',
    'profile',
    'notes',
    'redeemAward',
  ]

  for (const probe of PROBES) {
    test(`${probe}: path gate, lease body scan, and JSON-RPC admission agree with the shared predicate`, () => {
      const destructive = hasDestructiveActionToken(probe)
      assert.equal(isHighRiskOrExternalMutationPath(`/api/v1/${probe}`), destructive, 'path gate')
      const body = evaluateLeaseEligibility({
        scope: 'host_nondestructive',
        method: 'POST',
        pathAndQuery: '/api/v1/items',
        body: JSON.stringify({ action: probe }),
        headers: JSON_CT,
      })
      assert.equal(body.eligible, !destructive, `lease body scan: ${body.reason ?? ''}`)
      const rpc = inspectJsonRpcPayload(
        JSON.stringify({ jsonrpc: '2.0', id: 1, method: probe }),
        JSON_CT,
      )
      assert.equal(rpc.hasDestructiveMethod, destructive, 'JSON-RPC admission')
    })
  }

  test('lease and admission classifiers import the domain predicate (no private verb module)', () => {
    const valueTargets = (file: string) =>
      extractResolvedImports(file, config)
        .filter(edge => edge.kind === 'value')
        .map(edge => edge.resolved)
    assert.ok(valueTargets('src/server/approval-pattern.ts').includes('src/domain/approval.ts'))
    assert.ok(
      valueTargets('src/server/boundary/transport/request-admission-mutation.ts').includes(
        'src/server/approval-pattern.ts',
      ),
    )
    assert.ok(
      valueTargets('src/server/core/scope/policy-request-guards.ts').includes(
        'src/domain/approval.ts',
      ),
      'readOnlyPrivileged side-effect GET guard must judge verbs via the domain predicate',
    )
  })

  test('no private destructive-verb list anywhere in src/server', () => {
    const files = execFileSync('git', ['ls-files', 'src/server/**/*.ts'], { encoding: 'utf8' })
      .split('\n')
      .filter(Boolean)
    const offenders: string[] = []
    for (const file of files) {
      const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
      const visit = (node: ts.Node): void => {
        if (ts.isArrayLiteralExpression(node)) {
          const strings = node.elements.filter(ts.isStringLiteralLike).map(e => e.text)
          const verbs = strings.filter(s => /^[a-z]+$/.test(s) && hasDestructiveActionToken(s))
          // A verb list: >= 3 destructive verbs making up at least half the literal's strings.
          if (verbs.length >= 3 && verbs.length * 2 >= strings.length) {
            const line = sf.getLineAndCharacterOfPosition(node.getStart()).line + 1
            offenders.push(`${file}:${line} [${verbs.join(', ')}]`)
          }
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    assert.deepEqual(offenders, [], 'use hasDestructiveActionToken (src/domain/approval.ts)')
  })
})

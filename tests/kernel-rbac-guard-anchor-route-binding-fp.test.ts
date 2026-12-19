/**
 * RBAC-GUARD-ANCHOR-ROUTE-BINDING-FP (@kernel, hermetic, <5s): a `target` white-box guard anchor binds ONLY the probed
 * operation's own registration chain. A bare middleware definition (`requireAdmin` in `middleware/auth.ts`) or another
 * route's registration never lends its guard to a route open to every role (`GET /api/v1/users`), and the kernel
 * vetoes a read restriction claim when a below-required-role control was served 2xx on the probed operation. The
 * R3-05 corpus case `r305-rbac-guard-anchor-route-binding-fp` carries the oracle-level FP pin + its clean twin.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { type IntraTenantRbacInput } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'

const disposers: Array<() => void> = []
after(() => {
  for (const fn of disposers.reverse()) fn()
})

const FILES: Readonly<Record<string, readonly string[]>> = {
  'middleware/auth.ts': [
    'export function requireAuth(req: any, res: any, next: () => void) {',
    '  if (!req.user) return res.status(401).end()',
    '  next()',
    '}',
    'export function requireAdmin(req: any, res: any, next: () => void) {', // 5
    "  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' })", // 6
    '  next()',
    '}',
  ],
  'routes/index.ts': [
    "import { Router } from 'express'",
    "import { requireAuth, requireAdmin } from '../middleware/auth'",
    'export const router = Router()',
    '// open to every role',
    "router.get('/api/v1/users', requireAuth, (req: any, res: any) => res.json([]))", // 5
    "router.get('/api/v1/retention', requireAuth, requireAdmin, (req: any, res: any) => res.json({}))", // 6
    "router.delete('/api/v1/teams/:id', requireAdmin, (req: any, res: any) => res.status(204).end())", // 7
  ],
}

function fixtureRepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'rbac-anchor-route-'))
  disposers.push(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, lines] of Object.entries(FILES)) {
    mkdirSync(join(root, dirname(rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}

describe('target guard anchor binds the probed route chain only', () => {
  const root = fixtureRepo()
  const verify = (anchor: string, operationKey: string) =>
    verifyCamGuardAnchor(root, { anchor, operationKey, scope: 'target' })

  it('rejects a bare middleware definition and an unrelated route guard for the open route', () => {
    for (const anchor of ['middleware/auth.ts:5', 'middleware/auth.ts:6', 'routes/index.ts:6'])
      assert.deepEqual(verify(anchor, 'GET /api/v1/users'), {
        verified: false,
        reason: 'operation_unbound',
      })
    // The open route's own chain carries no role guard at all.
    assert.equal(verify('routes/index.ts:5', 'GET /api/v1/users').verified, false)
  })

  it('verifies the guarded route for its own operation (clean twin), method and template bound', () => {
    const own = verify('routes/index.ts:6', 'GET /api/v1/retention')
    assert.ok(own.verified && own.requiredRole === 'admin', JSON.stringify(own))
    assert.ok(verify('routes/index.ts:7', 'DELETE /api/v1/teams/t_42').verified)
    assert.ok(verify('routes/index.ts:7', 'DELETE /api/v1/teams/{id}').verified)
    for (const key of [
      'GET /api/v1/teams/t_42',
      'DELETE /api/v1/teams/t_42/members',
      'DELETE /api/v1/teams',
      'POST /api/v1/retention',
    ])
      assert.deepEqual(
        verify(key.includes('retention') ? 'routes/index.ts:6' : 'routes/index.ts:7', key),
        {
          verified: false,
          reason: 'operation_unbound',
        },
      )
  })
})

type Pin = {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}

type CorpusCase = { side: string; expected: { confirmed: boolean }; kernelPins: Pin[] }
const loadCase = (id: string): CorpusCase =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as CorpusCase

describe('R3-05 corpus kernel pins (@kernel)', () => {
  const corpus = loadCase('r305-rbac-guard-anchor-route-binding-fp')

  // R3-05 review near-miss: paged (different concrete request, same operationKey), post-probe, non-canonical role label.
  for (const id of [
    'r305-rbac-guard-anchor-route-binding-fp',
    'r305-rbac-guard-anchor-lower-role-paged-control-fp',
  ])
    it(`${id}: the lower-role served FP rejects with public_operation_veto; the denied twin confirms`, () => {
      const c = loadCase(id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.kernelPins.some(p => p.side === 'fp') && c.kernelPins.some(p => p.side === 'tp'))
      for (const p of c.kernelPins) {
        const v = evaluateIntraTenantRbac(p.input)
        if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
        else {
          assert.equal(v.confirmed, false, p.id)
          assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
        }
      }
    })

  it('the veto is read-only and whitebox-scoped: the probe actor itself never counts as a control', () => {
    const tp = corpus.kernelPins.find(p => p.side === 'tp')!.input
    // The probe re-listed as a control is not a lower-role CONTROL served 2xx.
    const selfCtl = evaluateIntraTenantRbac({
      ...tp,
      controlExchanges: [...(tp.controlExchanges ?? []), tp.probeExchange],
    })
    assert.equal(selfCtl.confirmed, true, `${selfCtl.rejectedBy} ${selfCtl.reason}`)
  })
})

/**
 * RBAC role lattice + guard-anchor AST counterexamples (Rung 1, hermetic, <5s):
 *   (a) declared persona ranks are SUBTRACTIVE: a declaration only vetoes, a same-tenant denial witness alone promotes,
 *       and only on clean asymmetric dominance (bidirectional / unprobed horizontal capabilities never order);
 *   (b) the guard-anchor verifier treats roles as opaque constants under a dominating live deny exit: a custom
 *       `@Roles('maintainer')` verifies, while vacuous `if (false)` / non-dominating exits and per-owner / request
 *       entity-ID bindings reject;
 *   (c) the principal topology and the C21 privilege-tier ladder read the ONE canonical `core/auth/persona-rank` order.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  createPersonaRankPort,
  DECLARED_ROLE_LADDER,
  rankRole,
  type PersonaDenialWitness,
} from '../src/server/core/auth/persona-rank.ts'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { privilegeTierOf } from '../src/server/discovery/audit/privilege-tier-lattice.ts'
import { rankOfRole } from '../src/server/engine/principal-topology.ts'

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repoWith(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c50-lattice-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const witness = (owner: string, member: string, path: string): PersonaDenialWitness => ({
  tenant: 'tenant-a',
  origin: 'http://127.0.0.1:9',
  method: 'POST',
  pathAndQuery: path,
  ownerExchange: { persona: owner },
  memberExchange: { persona: member },
})

describe('subtractive declared-rank persona lattice', () => {
  it('equal declared member vs member behind a feature-flag 200/403 never promotes', () => {
    const port = createPersonaRankPort({
      roleOf: () => 'member',
      witnesses: [witness('flagged', 'plain', '/api/beta/export')],
    })
    assert.equal(port.outranks('flagged', 'plain', 'tenant-a'), false, 'equal declared rank vetoes')
    assert.equal(port.outranks('plain', 'flagged', 'tenant-a'), false)
  })

  it('a declared order never promotes without behavioral evidence, and a lower rank never inverts it', () => {
    const roles: Record<string, string> = { boss: 'owner', staffer: 'member' }
    const roleOf = (p: string) => roles[p] ?? null
    const bare = createPersonaRankPort({ roleOf, witnesses: [] })
    assert.equal(bare.outranks('boss', 'staffer', 'tenant-a'), false)
    const inverted = createPersonaRankPort({
      roleOf,
      witnesses: [witness('staffer', 'boss', '/api/a')],
    })
    assert.equal(inverted.outranks('staffer', 'boss', 'tenant-a'), false, 'declared veto')
    const witnessed = createPersonaRankPort({
      roleOf,
      witnesses: [witness('boss', 'staffer', '/api/a')],
    })
    assert.equal(witnessed.outranks('boss', 'staffer', 'tenant-a'), true)
  })

  it('horizontal undeclared reviewer vs billing_auditor: bidirectional or unprobed exclusives reject dominance', () => {
    const roles: Record<string, string> = {
      rev: 'clinical_reviewer',
      bill: 'billing_auditor',
      intern: 'intern',
    }
    const roleOf = (p: string) => roles[p] ?? null
    assert.equal(rankRole('clinical_reviewer'), -1, 'undeclared roles stay opaque')
    const bidirectional = createPersonaRankPort({
      roleOf,
      witnesses: [witness('rev', 'bill', '/api/charts'), witness('bill', 'rev', '/api/invoices')],
    })
    assert.equal(bidirectional.outranks('rev', 'bill', 'tenant-a'), false)
    assert.equal(bidirectional.outranks('bill', 'rev', 'tenant-a'), false)
    // `bill` holds an exclusive capability over `intern` that was never probed against `rev`.
    const unprobed = createPersonaRankPort({
      roleOf,
      witnesses: [
        witness('rev', 'bill', '/api/charts'),
        witness('bill', 'intern', '/api/invoices'),
      ],
    })
    assert.equal(unprobed.outranks('rev', 'bill', 'tenant-a'), false)
    const covered = createPersonaRankPort({
      roleOf,
      witnesses: [
        witness('rev', 'bill', '/api/charts'),
        witness('bill', 'intern', '/api/invoices'),
        witness('rev', 'intern', '/api/invoices'),
      ],
    })
    assert.equal(covered.outranks('rev', 'bill', 'tenant-a'), true, 'clean asymmetric dominance')
    assert.equal(covered.outranks('rev', 'bill', 'tenant-b'), false, 'tenant-scoped')
  })
})

const GUARDS = [
  "import { ForbiddenException } from '@nestjs/common'",
  'function Roles(...roles: string[]) {',
  '  return (_t: unknown, _k: string, d: PropertyDescriptor) => {',
  '    const run = d.value',
  '    d.value = function (user: { role: string }, ...rest: unknown[]) {',
  '      if (!roles.includes(user.role)) throw new ForbiddenException()',
  '      return run.call(this, user, ...rest)',
  '    }',
  '  }',
  '}',
  'export class ReleasesController {', // 11
  "  @Roles('maintainer')",
  '  async publish(user: { role: string }) {', // 13
  '    return 1',
  '  }',
  '}',
  'export async function vacuous(user: { role: string }) {', // 17
  "  if (false) throw new ForbiddenException('403')",
  '  return 1',
  '}',
  'export async function ownerOnly(user: { id: string }, entity: { ownerId: string }) {', // 21
  '  if (entity.ownerId !== user.id) throw new ForbiddenException()',
  '  return 1',
  '}',
  'export async function nonDominating(user: { role: string }, debug: boolean) {', // 25
  "  if (user.role !== 'admin') { if (debug) throw new ForbiddenException() }",
  '  return 1',
  '}',
  "router.patch('/api/docs/:id', async (req: any, res: any) => {", // 29
  '  const doc = await db.docs.find(req.params.id)',
  "  if (doc.visibility !== 'team') return res.status(403).end()",
  '  res.json(doc)',
  '})',
  'export const appRouter = router({', // 34
  '  archive: t.procedure.mutation(async ({ input, ctx }: any) => {', // 35
  '    const project = await db.projects.get(input.id)',
  "    if (ctx.user.role !== 'admin' && project.ownerId !== ctx.user.id) throw new Error('FORBIDDEN')",
  '    return 1',
  '  }),',
  '})',
  'export async function staffGate(user: { role: string }) {', // 41
  "  if (user.role !== 'staff') throw new ForbiddenException()",
  '  return 1',
  '}',
  '',
].join('\n')

describe('guard-anchor verifier: opaque roles under a dominating live deny exit', () => {
  const root = repoWith({ 'src/releases.ts': GUARDS })
  const verify = (anchor: string) =>
    verifyCamGuardAnchor(root, { anchor, operationKey: 'POST /api/x', scope: 'target' })

  it('a custom @Roles("maintainer") resolving to a live deny exit verifies (never role_not_privileged)', () => {
    const res = verify('src/releases.ts:13')
    assert.ok(res.verified, JSON.stringify(res))
    assert.equal(res.requiredRole, 'maintainer')
    assert.equal(res.symbol, 'ReleasesController.publish')
    const staff = verify('src/releases.ts:41')
    assert.ok(staff.verified && staff.requiredRole === 'staff', JSON.stringify(staff))
  })

  it('rejects vacuous, non-dominating, per-owner and request entity-ID guards', () => {
    const cases: Array<[string, string]> = [
      ['src/releases.ts:17', 'vacuous_guard'],
      ['src/releases.ts:21', 'entity_binding_guard'],
      ['src/releases.ts:25', 'no_role_guard_ast'],
      ['src/releases.ts:29', 'entity_binding_guard'],
      ['src/releases.ts:35', 'entity_binding_guard'],
    ]
    for (const [anchor, reason] of cases)
      assert.deepEqual(verify(anchor), { verified: false, reason }, anchor)
  })

  it('a caller-named role must be one the guard actually admits', () => {
    const named = (requiredRole: string) =>
      verifyCamGuardAnchor(root, {
        anchor: 'src/releases.ts:13',
        operationKey: 'POST /api/x',
        requiredRole,
      })
    assert.ok(named('Maintainer').verified)
    assert.deepEqual(named('admin'), { verified: false, reason: 'role_not_guarded' })
  })
})

describe('one canonical role order across host callers', () => {
  it('principal topology and the privilege-tier ladder read core/auth/persona-rank', () => {
    for (const role of ['viewer', 'member', 'editor', 'admin', 'owner', 'superadmin'])
      assert.equal(rankOfRole(role), rankRole(role), role)
    assert.equal(rankOfRole('Tenant Admin'), rankRole('admin'))
    assert.equal(rankOfRole('maintainer'), -1, 'undeclared roles stay opaque, never invented')
    const tier = (token: string) => privilegeTierOf([{ kind: 'role', token }], DECLARED_ROLE_LADDER)
    assert.equal(tier('owner'), 'tenant_admin_or_owner')
    assert.equal(tier('admin'), 'tenant_admin_or_owner')
    assert.equal(tier('editor'), 'tenant_member')
    assert.equal(tier('member'), 'tenant_member')
  })
})

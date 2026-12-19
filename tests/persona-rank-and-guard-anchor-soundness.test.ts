/**
 * Canonical ascending persona rank + `--guard-anchor` soundness (Rung 1, hermetic, 127.0.0.1 loopback):
 *   (a) `core/auth/persona-rank.ts` is the host's ASCENDING nomination ladder (superadmin > owner > admin > manager >
 *       member > viewer/guest, opaque = -1; WRU-K4c: kernel RBAC keeps no role-name ladder) and the persona order
 *       never reads a handle spelling;
 *   (b) the source guard-anchor verifier accepts structural guards (TS handler / resolved Express middleware / tRPC procedure,
 *       Python decorator, Ruby before_action, Go in-body check, Java @PreAuthorize) and rejects comments, string
 *       literals, `if (false)`, authn-only, `isOwner(user, doc)`, defanged local guards and path traversal (0 FP);
 *   (c) `kovo-run --prove intra_tenant_rbac --guard-anchor` through the hosted runtime's real port wiring confirms a
 *       target and a non-self sibling guard on the vulnerable twin, and rejects the clean twin, a self-mutation and a
 *       GET sibling probe.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { createPersonaRankPort, rankRole } from '../src/server/core/auth/persona-rank.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import {
  parseKovoRunArgv,
  proveGuardAnchorOf,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

function repoWith(files: Readonly<Record<string, string>>): string {
  const outer = mkdtempSync(join(tmpdir(), 'kovo-guard-anchor-'))
  disposers.push(() => rmSync(outer, { recursive: true, force: true }))
  const root = join(outer, 'repo') // `../x` fixtures land beside the repo, inside the disposed temp dir
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

/** The host's declared ladder, pinned literally (the retired kernel `ROLE_RANK` table it once mirrored is gone). */
const HOST_ROLE_RANK: Readonly<Record<string, number>> = {
  guest: 0,
  readonly: 0,
  viewer: 0,
  member: 1,
  user: 1,
  editor: 2,
  manager: 2,
  billing: 2,
  admin: 3,
  owner: 4,
  superadmin: 5,
}

describe('canonical ascending persona rank (host nomination order)', () => {
  it('pins every declared rank case-folded, ascends superadmin > ... > guest, and ranks opaque roles -1', () => {
    for (const [role, rank] of Object.entries(HOST_ROLE_RANK)) {
      assert.equal(rankRole(role), rank, role)
      assert.equal(rankRole(role.toUpperCase()), rank, role)
    }
    const ladder = ['superadmin', 'owner', 'admin', 'manager', 'member', 'viewer']
    for (let i = 1; i < ladder.length; i++)
      assert.ok(rankRole(ladder[i - 1]) > rankRole(ladder[i]), `${ladder[i - 1]} > ${ladder[i]}`)
    assert.ok(rankRole('guest') <= rankRole('viewer') && rankRole('guest') >= 0)
    for (const opaque of ['', 'auditor', 'operator', 'org_admin_alice', null, undefined])
      assert.equal(rankRole(opaque), -1, String(opaque))
  })

  it('orders personas only by asymmetric witnesses; declared ranks veto, never promote; handles confer nothing', () => {
    const roles: Record<string, string | null> = {
      boss: 'owner',
      reader: 'member',
      reader2: 'member',
      superadmin_bob: null,
      aud: null,
    }
    const witness = (o: string, m: string, path = '/api/x') => ({
      tenant: 't',
      origin: 'http://127.0.0.1:9',
      method: 'PATCH',
      pathAndQuery: path,
      ownerExchange: { persona: o },
      memberExchange: { persona: m },
    })
    const port = createPersonaRankPort({
      roleOf: p => roles[p] ?? null,
      witnesses: [
        witness('boss', 'reader'),
        witness('reader', 'boss', '/api/y'),
        witness('boss', 'reader2'),
        witness('aud', 'superadmin_bob'),
      ],
    })
    assert.equal(port.outranks('boss', 'reader2', 't'), true, 'witnessed, declared order agrees')
    assert.equal(port.outranks('reader2', 'boss', 't'), false, 'unwitnessed declared pair')
    assert.equal(port.outranks('boss', 'reader', 't'), false, 'bidirectional witnesses never order')
    assert.equal(port.outranks('reader', 'boss', 't'), false, 'declared veto + bidirectional')
    assert.equal(port.outranks('superadmin_bob', 'reader', 't'), false, 'handle confers nothing')
    assert.equal(port.outranks('aud', 'superadmin_bob', 't'), true, 'witnessed undeclared pair')
    assert.equal(port.outranks('aud', 'superadmin_bob', 'other'), false, 'witness is tenant-scoped')
    assert.equal(port.outranks('boss', 'boss', 't'), false)
    const declaredOnly = createPersonaRankPort({ roleOf: p => roles[p] ?? null, witnesses: [] })
    assert.equal(
      declaredOnly.outranks('boss', 'reader', 't'),
      false,
      'a declaration never promotes',
    )
  })
})

const TS_GUARDS = [
  '// guard-anchor fixture (line numbers annotated below)',
  "import { Router } from 'express'",
  "import { requireAuth } from './auth'",
  'export const router = Router()',
  "router.patch('/api/members/:id/role', requireRole('admin'), async (req, res) => {", // 5
  '  res.json({ ok: true })',
  '})',
  'export async function settings(user: { role: string }) {', // 8
  "  if (!['admin', 'owner'].includes(user.role)) throw new Error('forbidden')",
  '  return 1',
  '}',
  'export async function commented(user: { role: string }) {', // 12
  "  // if (user.role !== 'admin') throw new Error('forbidden')",
  '  const note = "requireAdmin(user); if (user.role !== \'admin\') throw x"',
  '  return note',
  '}',
  'export async function dead(user: { role: string }) {', // 17
  "  if (false) { if (user.role !== 'admin') throw new Error('dead') }",
  '  return 1',
  '}',
  'export async function authnOnly(user: { id: string } | null) {', // 21
  "  if (!user) throw new Error('unauthorized')",
  '  return 1',
  '}',
  'export async function ownerOnly(user: { id: string }, doc: { ownerId: string }) {', // 25
  "  if (!isOwner(user, doc)) throw new Error('forbidden')",
  '  return 1',
  '}',
  'function requireAdmin(user: unknown) {', // 29
  '  console.log(user)',
  '}',
  'export async function defanged(user: unknown) {', // 32
  '  requireAdmin(user)',
  '  return 1',
  '}',
  'export async function grantsOnly(user: { id: string }) {', // 36
  '  if (isAdmin(user)) return { secret: 1 }',
  '  return 1',
  '}',
  "router.get('/api/me', requireAuth, (req, res) => res.json({}))", // 40
  'export const appRouter = router({', // 41
  '  removeMember: adminProcedure.input(z.string()).mutation(async ({ input }) => input),', // 42
  '  listMine: publicProcedure.query(() => []),', // 43
  '})',
  'function requireRole(role: string) {', // 45: resolved guard bodies (a guard name confers no role)
  '  return (req: any, res: any, next: () => void) => {',
  '    if (req.user.role !== role) return res.status(403).end()',
  '    next()',
  '  }',
  '}',
  'const adminProcedure = t.procedure.use(({ ctx, next }: any) => {',
  "  if (ctx.user.role !== 'admin') throw new TRPCError({ code: 'FORBIDDEN' })",
  '  return next()',
  '})',
  '',
].join('\n')

const POLYGLOT = {
  'app/views.py': [
    'from fastapi import Depends',
    '',
    '@router.delete("/teams/{tid}/members/{uid}")',
    '@require_role("admin")',
    'def remove_member(tid, uid, user=Depends(get_user)):', // 5
    '    return {"ok": True}',
    '',
    '# @require_role("admin")',
    'def commented(tid, user=Depends(get_user)):', // 9
    '    return 2',
    '',
  ].join('\n'),
  'app/controllers/members_controller.rb': [
    'class MembersController < ApplicationController',
    '  before_action :require_admin!, only: [:destroy]',
    '  def destroy', // 3
    '    head :ok',
    '  end',
    '  def show', // 6
    '    head :ok',
    '  end',
    'end',
    '',
  ].join('\n'),
  'internal/handlers/members.go': [
    'package handlers',
    '',
    'func RemoveMember(w http.ResponseWriter, r *http.Request) {', // 3
    '\tif !auth.HasRole(r, "admin") {',
    '\t\thttp.Error(w, "forbidden", 403)',
    '\t\treturn',
    '\t}',
    '\tw.WriteHeader(204)',
    '}',
    '',
  ].join('\n'),
  'src/main/java/app/MemberController.java': [
    'package app;',
    'public class MemberController {',
    '  @PreAuthorize("hasRole(\'ADMIN\')")',
    '  @DeleteMapping("/members/{id}")',
    '  public void remove(@PathVariable String id) {', // 5
    '  }',
    '}',
    '',
  ].join('\n'),
}

describe('guard-anchor verifier (structural, polyglot, 0 FP)', () => {
  const root = repoWith({ 'src/routes.ts': TS_GUARDS, ...POLYGLOT, '../outside.ts': TS_GUARDS })
  // Role extraction only (`sibling` skips the target operation binding pinned in kernel-rbac-guard-anchor-route-binding-fp).
  const verify = (anchor: string) =>
    verifyCamGuardAnchor(root, { anchor, operationKey: 'PATCH /api/x', scope: 'sibling' })

  it('accepts router middleware, includes() role checks, tRPC builders and polyglot guards', () => {
    const cases: Array<[string, string]> = [
      ['src/routes.ts:5', 'admin'],
      ['src/routes.ts:9', 'admin'], // ascending: least privileged admitted role, never owner
      ['src/routes.ts:42', 'admin'],
      ['app/views.py:5', 'admin'],
      ['app/controllers/members_controller.rb:3', 'admin'],
      ['internal/handlers/members.go:3', 'admin'],
      ['src/main/java/app/MemberController.java:5', 'admin'],
    ]
    for (const [anchor, role] of cases) {
      const res = verify(anchor)
      assert.ok(res.verified, `${anchor}: ${JSON.stringify(res)}`)
      assert.equal(res.requiredRole, role, anchor)
      assert.ok(res.guardPattern.toLowerCase().includes(role), anchor)
    }
  })

  it('rejects comments, strings, dead branches, authn-only, ownership, defanged, grants and traversal', () => {
    const cases: Array<[string, string]> = [
      ['src/routes.ts:12', 'no_role_guard_ast'],
      ['src/routes.ts:17', 'vacuous_guard'],
      ['src/routes.ts:21', 'no_role_guard_ast'],
      ['src/routes.ts:25', 'no_role_guard_ast'],
      ['src/routes.ts:32', 'vacuous_guard'],
      ['src/routes.ts:36', 'no_role_guard_ast'],
      ['src/routes.ts:40', 'no_role_guard_ast'],
      ['src/routes.ts:43', 'no_role_guard_ast'],
      ['app/views.py:9', 'no_role_guard_ast'],
      ['app/controllers/members_controller.rb:6', 'no_role_guard_ast'],
      ['../outside.ts:5', 'outside_repo'],
      ['src/../../outside.ts:5', 'outside_repo'],
    ]
    for (const [anchor, reason] of cases) {
      const res = verify(anchor)
      assert.deepEqual(res, { verified: false, reason }, anchor)
    }
  })

  it('kovo-run --guard-anchor / --guard-scope parse and validate fail closed', () => {
    const argsOf = (...a: string[]) => {
      const p = parseKovoRunArgv(['--prove', 'intra_tenant_rbac', ...a])
      assert.equal(typeof p, 'object', String(p))
      return proveGuardAnchorOf(p as Exclude<typeof p, string>)
    }
    assert.deepEqual(argsOf('--guard-anchor', 'src/a.ts:4', '--guard-scope', 'sibling'), {
      guardAnchor: { anchor: 'src/a.ts:4', scope: 'sibling' },
    })
    assert.deepEqual(argsOf('--guard-anchor=src/a.ts:4'), {
      guardAnchor: { anchor: 'src/a.ts:4', scope: 'target' },
    })
    assert.deepEqual(argsOf(), {})
    for (const bad of [
      ['--guard-scope', 'sibling'],
      ['--guard-anchor', 'src/a.ts:4', '--guard-scope', 'route'],
      ['--guard-anchor', 'src/a.ts'],
      ['--guard-anchor', 'src/a.ts:0'],
    ])
      assert.equal(typeof argsOf(...bad), 'string', bad.join(' '))
  })
})

describe('kovo-run --prove intra_tenant_rbac --guard-anchor (hosted runtime, loopback)', () => {
  async function startApp(secure: { on: boolean }) {
    const state = { role: 'member', title: 'seed' }
    const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(c as Buffer))
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        const auth = String(req.headers['x-session'] ?? '')
        const json = (status: number, v: unknown) =>
          res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(v))
        if (!auth) return json(401, { error: 'unauthorized' })
        const url = new URL(req.url ?? '/', 'http://loopback')
        const privileged = auth === 'tok-admin'
        // WRU-K4c: an admin-only read (never toggled) gives the prove script a wire separating pair.
        if (url.pathname === '/api/admin/audit')
          return privileged
            ? json(200, { entries: [{ id: 'ev_1', action: 'role_change' }] })
            : json(403, {})
        if (/^\/api\/(?:members\/m1\/role|teams\/\d+\/members\/[\w-]+)$/.test(url.pathname)) {
          if (req.method === 'PATCH') {
            if (secure.on && !privileged) return json(403, { error: 'admin_required' })
            Object.assign(state, JSON.parse(body || '{}'))
          }
          return json(200, state)
        }
        json(404, { error: 'not_found' })
      })
    })
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
    const addr = srv.address()
    assert.ok(addr && typeof addr !== 'string')
    disposers.push(() => new Promise<void>(r => srv.close(() => r())))
    return `http://127.0.0.1:${addr.port}`
  }

  const repo = repoWith({
    'src/routes.ts': TS_GUARDS,
    'src/teams.ts': [
      '// team routes',
      "router.delete('/api/teams/:tid/projects/:pid', requireRole('admin'), async (req, res) => {", // 2
      '  res.status(204).end()',
      '})',
      'function requireRole(role: string) {',
      '  return (req: any, res: any, next: () => void) => {',
      '    if (req.user.role !== role) return res.status(403).end()',
      '    next()',
      '  }',
      '}',
      '',
    ].join('\n'),
  })

  const script = (path: string, method = 'PATCH') => `
    const m = kovo.mint('mutationCanary');
    afterEach(async () => { await kovo.http('admin_a', { method: 'PATCH', url: '${path}', json: { title: 'seed' } }); });
    await kovo.http('admin_a', { method: 'GET', url: '/api/admin/audit' });
    await kovo.http('member_a', { method: 'GET', url: '/api/admin/audit' });
    kovo.bind({ privilegedControl: await kovo.http('admin_a', { method: 'PATCH', url: '${path}', json: { title: 'seed' } }) });
    kovo.bind({ beforeRead: await kovo.http('admin_a', { method: 'GET', url: '${path}' }) });
    await kovo.diff({ probe: () => kovo.http('member_a', { method: '${method}', url: '${path}', json: { title: m } }) });
    kovo.bind({ afterRead: await kovo.http('admin_a', { method: 'GET', url: '${path}' }) });
  `

  it('confirms target + non-self sibling guards on the vulnerable twin; 0 FP on clean twin, self and GET', async () => {
    const secure = { on: false }
    const origin = await startApp(secure)
    const rt = await createSeamScanRuntime({
      target: origin,
      repoDir: repo,
      personas: {
        admin_a: { headers: { 'x-session': 'tok-admin' }, tenant: 'tenant-a', role: 'admin' },
        member_a: { headers: { 'x-session': 'tok-member' }, tenant: 'tenant-a', role: 'member' },
      },
    })
    disposers.push(() => rt.dispose())
    const prove = (input: Omit<ProofScriptInput, 'oracle'>) =>
      rt.kernel.runProofScript!({ oracle: 'intra_tenant_rbac', ...input })

    const target = { anchor: 'src/routes.ts:5', scope: 'target' as const }
    const sibling = { anchor: 'src/teams.ts:2', scope: 'sibling' as const }
    const teamPath = '/api/teams/101/members/2001'

    const noAnchor = await prove({ script: script('/api/members/m1/role') })
    assert.equal(noAnchor.confirmed, false, 'no premise without an anchor or witness')
    const t = await prove({ script: script('/api/members/m1/role'), guardAnchor: target })
    assert.equal(t.confirmed, true, JSON.stringify(t))
    const s = await prove({ script: script(teamPath), guardAnchor: sibling })
    assert.equal(s.confirmed, true, JSON.stringify(s))

    const self = await prove({
      script: script('/api/teams/101/members/member_a'),
      guardAnchor: sibling,
    })
    assert.equal(self.confirmed, false, `self-mutation: ${JSON.stringify(self)}`)
    assert.equal(self.reasonCode, 'invalid_whitebox_guard_premise', 'kernel non-self subject veto')
    const read = await prove({ script: script(teamPath, 'GET'), guardAnchor: sibling })
    assert.equal(read.confirmed, false, JSON.stringify(read))
    // C56 M1: a rejected anchor is advisory; the round falls through and the stage rides as telemetry.
    assert.equal(read.reasonCode, 'missing_role_restriction_premise', JSON.stringify(read))
    assert.equal(read.failedStage, 'guard_anchor_sibling_read_probe')
    const fake = await prove({
      script: script('/api/members/m1/role'),
      guardAnchor: { anchor: 'src/routes.ts:17', scope: 'target' },
    })
    assert.equal(fake.confirmed, false, JSON.stringify(fake))
    assert.equal(fake.reasonCode, 'missing_role_restriction_premise', JSON.stringify(fake))
    assert.equal(fake.failedStage, 'guard_anchor_vacuous_guard', JSON.stringify(fake))

    secure.on = true
    for (const [p, g] of [
      ['/api/members/m1/role', target],
      [teamPath, sibling],
    ] as const) {
      const clean = await prove({ script: script(p), guardAnchor: g })
      assert.equal(clean.confirmed, false, `clean twin ${p}: ${JSON.stringify(clean)}`)
      assert.equal(clean.reasonCode, 'probe_not_ok')
    }
  })
})

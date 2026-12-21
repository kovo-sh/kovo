/**
 * Canonical ascending persona rank + named guard-anchor soundness (Rung 1, hermetic, 127.0.0.1 loopback):
 *   (a) `core/auth/persona-rank.ts` is the host's ASCENDING nomination ladder (superadmin > owner > admin > manager >
 *       member > viewer/guest, opaque = -1; WRU-K4c: kernel RBAC keeps no role-name ladder) and the persona order
 *       never reads a handle spelling;
 *   (b) a named `intra_tenant_rbac` guard anchor bound through a stubbed `ProveGuardAnchorPort` (the static AST
 *       verifier is retired) confirms a target and a non-self sibling guard on the vulnerable twin, and rejects the
 *       clean twin, a self-mutation (kernel non-self subject veto), a GET sibling probe and an unverified anchor; the
 *       real hosted runtime mounts the retired `unavailable` port, so a named anchor there never binds.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveGuardAnchorPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createPersonaRankPort, rankRole } from '../src/server/core/auth/persona-rank.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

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
      verifiedSoftWitnesses: [],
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
    const declaredOnly = createPersonaRankPort({
      roleOf: p => roles[p] ?? null,
      witnesses: [],
      verifiedSoftWitnesses: [],
    })
    assert.equal(
      declaredOnly.outranks('boss', 'reader', 't'),
      false,
      'a declaration never promotes',
    )
  })
})

describe('intra_tenant_rbac named guard anchors (prove host over a stubbed guard port, loopback)', () => {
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

  const GUARD_PORT: ProveGuardAnchorPort = {
    kind: 'mounted',
    verify: ({ anchor }) =>
      anchor === 'src/routes.ts:5'
        ? {
            verified: true,
            file: 'src/routes.ts',
            line: 5,
            symbol: 'router.patch /api/members/:id/role',
            requiredRole: 'admin',
            guardPattern: "requireRole('admin')",
          }
        : anchor === 'src/teams.ts:2'
          ? {
              verified: true,
              file: 'src/teams.ts',
              line: 2,
              symbol: 'router.delete /api/teams/:tid/projects/:pid',
              requiredRole: 'admin',
              guardPattern: "requireRole('admin')",
            }
          : { verified: false, reason: 'vacuous_guard' },
    resolve: () => ({ kind: 'unresolved', reason: 'no_verified_route_guard' }),
    list: () => [],
  }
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
      personas: {
        admin_a: { headers: { 'x-session': 'tok-admin' }, tenant: 'tenant-a', role: 'admin' },
        member_a: { headers: { 'x-session': 'tok-member' }, tenant: 'tenant-a', role: 'member' },
      },
    })
    disposers.push(() => rt.dispose())
    // A prove host sends through the seam's isolated prove send (`hopCustody: 'isolated_prove'`), as production does:
    // the agent's shared `broker.send` is a recon hop, so the local-lab grant refuses its role PATCH.
    const { proveSend } = createSeamSend(
      {
        runId: 'persona-rank-guard-anchor',
        seam: rt.cell.seam,
        counters: new Map(),
        refusals: new Map(),
        visited: new Set(),
        bump: () => {},
      } as never,
      new Map(rt.personas.map(p => [p.id, p.tenant ?? null] as const)),
      () => {},
      rt.cell.seam.v9Transport!,
    )
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      guardAnchors: GUARD_PORT,
      runId: 'persona-rank-guard-anchor',
      targetOrigin: origin,
      send: proveSend,
      personas: rt.personas.map(p => ({ ...p, routingHeaders: {} })),
    })
    const prove = (input: Omit<ProofScriptInput, 'oracle'>) =>
      host.runProofScript({ oracle: 'intra_tenant_rbac', ...input })

    const target = { anchor: 'src/routes.ts:5', scope: 'target' as const }
    const sibling = { anchor: 'src/teams.ts:2', scope: 'sibling' as const }
    const teamPath = '/api/teams/101/members/2001'

    const noAnchor = await prove({ script: script('/api/members/m1/role') })
    assert.equal(noAnchor.confirmed, false, 'no premise without an anchor or witness')
    // Production: the hosted runtime mounts the retired (`unavailable`) guard port, so a named anchor never binds.
    const retired = await rt.kernel.runProofScript!({
      oracle: 'intra_tenant_rbac',
      script: script('/api/members/m1/role'),
      guardAnchor: { anchor: 'src/routes.ts:5', scope: 'target' },
    })
    assert.equal(retired.confirmed, false, JSON.stringify(retired))
    assert.equal(retired.failedStage, 'guard_anchor_unavailable', JSON.stringify(retired))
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

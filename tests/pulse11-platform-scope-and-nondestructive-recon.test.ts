/**
 * PULSE11-P0 (<5s, `$0`, loopback): two local-lab seams.
 *
 * 1. `platformScope` ingress: an operator's `platformScope: true` on a `@bundle` entry AND on a per-file persona JSON
 *    survives `loadPersonaSpecs` -> `cliPersonaCreateInput` -> SQLite vault -> `declaredGridRoleOf` ->
 *    `holdsPlatformScope`, so a platform admin is never a cross-tenant auto-matrix prober (0 FP), while a tenant admin
 *    with no declared platform scope stays a valid cross-tenant probe against `team-b` (TP kept).
 * 2. Non-destructive recon: in local-lab a `shared_explore` hop's destructive state change (an RPC-style org delete, a
 *    `DELETE`) is refused before the wire with a typed `shared_recon_destructive_refused` reason, while an
 *    `isolated_prove` round's identical delete reaches the wire unrestricted; a benign recon create still passes.
 *
 * Synthetic app (`app-a` style entries API), synthetic personas and tokens only.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { cliPersonaCreateInput, loadPersonaSpecs } from '../scripts/lib/cli-persona-file.ts'
import type { HttpMethod } from '../src/domain.ts'
import {
  createProjectPersona,
  listProjectPersonas,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { authorizeStateChange } from '../src/server/boundary/transport/approval-judge.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import {
  type ReconIsolatedAlternative,
  sharedReconDestructiveRefused,
  STATE_CHANGE_APPROVED,
  tier3ApprovalRequired,
} from '../src/server/boundary/transport/request-admission.ts'
import { declaredGridRoleOf } from '../src/server/core/auth/declared-grid-role.ts'
import type { HopCustody } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { projectV9Principals } from '../src/server/engine/live-bootstrap.ts'
import { reconIsolatedAlternativeOf } from '../src/server/engine/live-seam-helpers.ts'
import { toBrokerRequest } from '../src/server/engine/live-egress.ts'
import { loadPersonaBundleFile } from '../src/server/runtime/lab/persona-bundle.ts'
import {
  holdsPlatformScope,
  sweepProbesOf,
} from '../src/server/verify/coding-prove/prove-auto-matrix.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas } from './helpers/prove-host-test-ports.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { refusedAtS0 } from './helpers/forkable-at-s0.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const LAB_ORIGIN = 'http://127.0.0.1:4012'

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const PERSONAS = [
  { handle: 'global', tenantRef: 'team-a', privilege: 'admin', platformScope: true },
  { handle: 'admin_a', tenantRef: 'team-a', privilege: 'admin' },
  { handle: 'member_b', tenantRef: 'team-b', privilege: 'member' },
] as const

function vaultProject(t: TestContext) {
  const storage = openPrimedStore(scratch(t, 'kovo-p11-pscope-store-'))
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Pulse11 platform scope ingress',
    seeds: [LAB_ORIGIN],
    environment: 'local-lab',
  })
  return { storage, projectId }
}

/** SQLite vault -> live grid projection -> prove persona view: `global` is platform scope, `admin_a` a prober. */
function assertPlatformScopeSurvives(
  storage: ReturnType<typeof openPrimedStore>,
  projectId: string,
): void {
  const ids = listProjectPersonas(storage, projectId).map(p => p.id)
  const resolved = [...resolveRunPersonas(storage, projectId, ids).values()]
  const { principals } = projectV9Principals(new Map(resolved.map(p => [p.handle, p])))
  const personas = attestedPersonas(
    principals
      .filter(p => p.privilegeTier !== 'anon')
      .map(p => ({
        id: p.id,
        tenant: p.tenantId,
        role: p.role,
        authenticated: true,
        routingHeaders: {},
      })),
  )
  const global = resolved.find(p => p.handle === 'global')!
  assert.equal(global.platformScope, true)
  assert.equal(declaredGridRoleOf(global, false), 'superadmin')
  const scopedAdmin = resolved.find(p => p.handle === 'admin_a')!
  assert.notEqual(scopedAdmin.platformScope, true)
  assert.notEqual(declaredGridRoleOf(scopedAdmin, false), 'superadmin')
  assert.equal(holdsPlatformScope(personas.find(p => p.id === 'global')!), true)
  assert.equal(holdsPlatformScope(personas.find(p => p.id === 'admin_a')!), false)
  const core = {
    personaMap: new Map(personas.map(p => [p.id, p])),
    hostPersonaSessions: new Map(),
    disposablePool: { vaultUsers: new Map() },
  } as unknown as ProveHostCore
  const probes = sweepProbesOf(
    core,
    {} as RoundState,
    personas.find(p => p.id === 'member_b')!,
  )
  assert.ok(!probes.includes('global'), probes.join(','))
  assert.ok(probes.includes('admin_a'), probes.join(','))
}

describe('platformScope survives @bundle and per-file persona ingress', () => {
  it('a 0600 @bundle entry carries platformScope into the vault and the prove persona view', t => {
    const { storage, projectId } = vaultProject(t)
    const path = join(scratch(t, 'kovo-p11-pscope-bundle-'), 'bundle.json')
    const personas = PERSONAS.map(p => ({
      ...p,
      roleLabel: p.privilege,
      authKind: 'header',
      headerName: 'X-Custom-Session',
      originAllowlist: [LAB_ORIGIN],
      secret: `tok-${p.handle}-b7c1`,
    }))
    writeFileSync(path, JSON.stringify({ version: 1, personas }), { mode: 0o600 })
    const entries = loadPersonaBundleFile(path)
    assert.equal(entries.find(e => e.handle === 'global')!.platformScope, true)
    assert.equal(entries.find(e => e.handle === 'admin_a')!.platformScope, undefined)
    const parsed = loadPersonaSpecs(`@${path}`, [LAB_ORIGIN], true)
    assert.equal(parsed.find(p => p.handle === 'global')!.platformScope, true)
    for (const p of parsed) createProjectPersona(storage, cliPersonaCreateInput(p, projectId))
    assertPlatformScopeSurvives(storage, projectId)
  })

  it('a non-boolean @bundle platformScope rejects the whole bundle', t => {
    const path = join(scratch(t, 'kovo-p11-pscope-bad-'), 'bundle.json')
    const entry = {
      handle: 'global',
      authKind: 'bearer',
      originAllowlist: [LAB_ORIGIN],
      secret: 'tok-bad-b7c1',
      platformScope: 'yes',
    }
    writeFileSync(path, JSON.stringify([entry]), { mode: 0o600 })
    assert.throws(() => loadPersonaBundleFile(path), /entry 0 is invalid \(platformScope:/)
  })

  it('a per-file persona JSON carries platformScope into the vault and the prove persona view', t => {
    const { storage, projectId } = vaultProject(t)
    const dir = scratch(t, 'kovo-p11-pscope-file-')
    for (const { handle, ...rest } of PERSONAS) {
      const path = join(dir, `${handle}.json`)
      writeFileSync(
        path,
        JSON.stringify({ ...rest, roleLabel: rest.privilege, secret: `tok-${handle}-f2a9` }),
        {
          mode: 0o600,
        },
      )
      const [parsed] = loadPersonaSpecs(`${handle}:${path}`, [LAB_ORIGIN], true)
      createProjectPersona(storage, cliPersonaCreateInput(parsed!, projectId))
    }
    assertPlatformScopeSurvives(storage, projectId)
  })
})

describe('local-lab shared explore/recon hops never destroy seeded world state', () => {
  async function labBroker(t: TestContext) {
    const hits: string[] = []
    const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
      req.resume()
      req.on('end', () => {
        hits.push(`${req.method} ${req.url}`)
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end('{"ok":true}')
      })
    })
    const origin = listener.origin
    const grant: Grant = {
      origin,
      tier: 3,
      allowLocalLab: true,
      maxRpsPerOrigin: 1000,
      canRead: o => new URL(o).origin === origin,
      audit: () => undefined,
      // The production grant shape: the local-lab auto-approval flag is decided by the host, custody rides the context.
      isStateChangeApproved: (o, method, pathAndQuery, context) => {
        const verdict = authorizeStateChange({
          origin: o,
          method,
          pathAndQuery,
          context,
          localLabAutoApproval: true,
        })
        if (verdict.approved) return STATE_CHANGE_APPROVED
        return verdict.refusal
          ? sharedReconDestructiveRefused(method, pathAndQuery, verdict.refusal, 'prove_or_fork')
          : tier3ApprovalRequired(o, method, pathAndQuery, context)
      },
    }
    const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
    t.after(() => broker.closeTransport())
    const send = (
      method: HttpMethod,
      pathAndQuery: string,
      hopCustody: HopCustody,
      body?: string,
    ) => {
      const req: BrokerHttpRequest = {
        origin,
        method,
        pathAndQuery,
        headers: body !== undefined ? { 'content-type': 'application/json' } : {},
        ...(body !== undefined ? { body } : {}),
        hopCustody,
        egress: { plane: 'script_http', roundId: null },
      }
      return broker.executeHttp(req, grant, AbortSignal.timeout(4_000))
    }
    return { origin, hits, send }
  }

  it('refuses a shared explore org delete and DELETE before the wire; an isolated prove round sends both', async t => {
    const { hits, send } = await labBroker(t)
    await assert.rejects(
      send('POST', '/api/rpc/organisation.delete', 'shared_explore', '{"id":"org_1"}'),
    )
    await assert.rejects(send('DELETE', '/api/entries/7', 'shared_explore'))
    assert.deepEqual(hits, [], 'no destructive recon write may reach the seeded lab app')
    const del = await send('DELETE', '/api/entries/7', 'isolated_prove')
    assert.equal(del.status, 200)
    const rpc = await send(
      'POST',
      '/api/rpc/organisation.delete',
      'isolated_prove',
      '{"id":"org_1"}',
    )
    assert.equal(rpc.status, 200)
    const create = await send('POST', '/api/entries', 'shared_explore', '{"title":"recon"}')
    assert.equal(create.status, 200, 'a non-destructive recon write stays auto-approved')
    assert.deepEqual(hits, [
      'DELETE /api/entries/7',
      'POST /api/rpc/organisation.delete',
      'POST /api/entries',
    ])
  })

  it('names the refusal with a typed reason and leaves isolated prove and undeclared hops unrestricted', () => {
    const origin = 'http://127.0.0.1:4013'
    const decide = (hopCustody: HopCustody | undefined) =>
      authorizeStateChange({
        origin,
        method: 'DELETE',
        pathAndQuery: '/api/entries/7',
        context: hopCustody !== undefined ? { hopCustody } : {},
        localLabAutoApproval: true,
      })
    const refused = decide('shared_explore')
    assert.equal(refused.approved, false)
    assert.equal(refused.via, 'local_lab_recon_refused')
    assert.equal(refused.refusal?.code, 'shared_recon_destructive_refused')
    assert.equal(refused.refusal?.eligibilityCode, 'structural_mutation')
    assert.deepEqual(decide('isolated_prove'), { approved: true, via: 'local_lab' })
    assert.deepEqual(decide(undefined), { approved: true, via: 'local_lab' })
  })

  it('recommends kovo.fork() only when the run binds a lab fork universe (prove_or_fork vs prove_only)', () => {
    const verdict = authorizeStateChange({
      origin: LAB_ORIGIN,
      method: 'DELETE',
      pathAndQuery: '/api/entries/7',
      context: { hopCustody: 'shared_explore' },
      localLabAutoApproval: true,
    })
    assert.ok(verdict.refusal)
    const refusal = verdict.refusal
    const messageOf = (alternative: ReconIsolatedAlternative): string => {
      const decision = sharedReconDestructiveRefused(
        'delete',
        '/api/entries/7',
        refusal,
        alternative,
      )
      assert.equal(decision.kind, 'denied')
      assert.equal(decision.reason, 'shared_recon_destructive_refused')
      return decision.message
    }
    const forkable = messageOf('prove_or_fork')
    assert.match(forkable, /DELETE \/api\/entries\/7 is structural_mutation/)
    assert.match(
      forkable,
      /`kovo-run --prove` round or a `kovo\.fork\(\)` probe fork so the seeded world/,
    )
    const unforkable = messageOf('prove_only')
    assert.match(
      unforkable,
      /Re-send it inside an isolated `kovo-run --prove` round so the seeded world state/,
    )
    assert.doesNotMatch(unforkable, /fork/)

    const fork = async () => ({
      kind: 'unavailable' as const,
      reason: 'engine_unforkable' as const,
    })
    const port = { forkability: refusedAtS0('engine_unforkable'), fork }
    assert.equal(reconIsolatedAlternativeOf({ kind: 'bound', port }), 'prove_or_fork')
    assert.equal(
      reconIsolatedAlternativeOf({ kind: 'unavailable', reason: 'run_no_lab_runner' }),
      'prove_only',
    )
  })

  it('live egress forwards the host-stamped hop custody onto the broker request', () => {
    const egress = {
      run: { id: 'run-p11', scopeRevision: 1 },
      assignmentId: 'asg-p11',
      grant: { personas: new Map() },
      secrets: [],
      wireCatalog: undefined,
    } as unknown as Parameters<typeof toBrokerRequest>[0]
    for (const hopCustody of ['shared_explore', 'isolated_prove'] as const) {
      const { brokerReq } = toBrokerRequest(
        egress,
        {
          ...{ origin: LAB_ORIGIN, method: 'DELETE', path: '/api/entries/7', headers: {} },
          ...{ round: { kind: 'no_round', reason: 'test' }, hopCustody },
        },
        () => undefined,
      )
      assert.equal(brokerReq.hopCustody, hopCustody)
    }
  })
})

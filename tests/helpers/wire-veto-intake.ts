/**
 * One synthetic public object, the vetoes the real selector leaves on it, and board posts through the real board, emitter
 * and store.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { bindSwarmLeadPersistence } from '../../src/server/engine/live-adapters.ts'
import { SourceLeadEmitter } from '../../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmBoard } from '../../src/server/engine/coding-swarm/swarm-board.ts'
import type { MinimalSwarmRuntime } from '../../src/server/engine/coding-swarm/worker-loop.ts'
import { Store } from '../../src/server/store.ts'
import { selectWireLeads } from '../../src/server/verify/leads/lead-admission.ts'
import type { BoardLeadPost } from '../../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { hostOnlyPlaneOf } from '../../src/server/engine/coding-swarm/run-artifacts.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'

export const ORIGIN = 'http://app-a.localhost'
const RBAC = 'intra_tenant_rbac'

/** The reject code that shows the target safe only on the object the owner was seen to hold ({@link ownerSighted}). */
export const CANARY_ABSENT = 'canary_absent_from_probe_data'
const OWNER_CANARY = 'kovo-owner-canary-4f9a1c7e'

/** SYNTHETIC: `round`, before whose probe the object's owner sent the very same request and was served their canary. */
export function ownerSighted<R extends Pick<KernelInputSnapshotV1, 'facts' | 'claims'>>(
  round: R,
): R {
  const probe = round.facts.find(f => f.exchangeId === round.claims.probe)
  assert.ok(probe)
  const seq = probe.seq ?? 1
  const { responseJson: _json, isAnonymous: _anon, ...request } = probe
  const owner: KisFact = {
    ...{ ...request, exchangeId: `${probe.exchangeId}-owner`, seq: seq - 1, status: 200 },
    ...{ actorPersona: 'owner_b', actorTenant: 'team-b' },
    responseBody: JSON.stringify({ id: 7, note: OWNER_CANARY }),
  }
  return {
    ...round,
    facts: [...round.facts.map(f => (f === probe ? { ...f, seq } : f)), owner],
    claims: { ...round.claims, victimCanary: OWNER_CANARY },
  }
}

/** SYNTHETIC: a rejected round on `path`, whose object an anonymous caller was served too. */
export function publicObject(path: string, over: Partial<KisFact> = {}): KernelInputSnapshotV1 {
  const body = { id: 1, title: 'Published plan' }
  const probe: KisFact = {
    exchangeId: 'p',
    seq: null,
    origin: ORIGIN,
    method: 'GET',
    path,
    requestHeaders: {},
    status: 200,
    actorPersona: 'member_a',
    actorTenant: 'team-a',
    responseBody: JSON.stringify(body),
    responseJson: body,
    ...over,
  }
  const anonymous = { ...probe, exchangeId: 'anon', actorPersona: null, isAnonymous: true }
  return {
    schemaVersion: 1,
    oracle: RBAC,
    opId: null,
    outcome: 'rejected',
    reasonCode: 'missing_role_restriction_premise',
    failedStage: null,
    facts: [probe, { ...anonymous, actorTenant: null }],
    personas: [],
    claims: { probe: 'p', anonControls: [], controls: [], transcript: ['p', 'anon'] },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }
}

export const vetoesOf = (...snapshots: KernelInputSnapshotV1[]) =>
  selectWireLeads({
    rows: snapshots.map((snapshot, i) => ({ id: `kis-${i}`, snapshot })),
    confirmed: [],
  }).wireVetoes

export const post = (route: string, routePath: string | null, id = 'post-1'): BoardLeadPost => ({
  ...{ id, area: 'src', origin: null, route, routePath },
  ...{ oracle: RBAC, text: `No role check (${id}).` },
})

/** `kovo-board lead` through the real board, emitter and store; the posts the intake reads back. */
export async function postedLeads(t: TestContext, routes: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-object-veto-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(store, { seeds: [ORIGIN] })
  const postSourceLead = bindSwarmLeadPersistence(store, store.run(runId), [])
  const emitter = new SourceLeadEmitter({
    rt: { kernel: { postSourceLead } } as unknown as MinimalSwarmRuntime,
    board: new SwarmBoard(() => assert.fail('nothing is cut')),
    workerId: 'w1',
    area: 'src',
    role: { kind: 'subworker', duty: 'prover', brief: 'read handlers' },
    plane: hostOnlyPlaneOf(dir),
    ledger: { sourceRoutes: new SourceRouteSink() },
  })
  const replies = routes.map(route => {
    const argv = ['lead', 'src', '--route', route, '--oracle', RBAC, 'No role check.']
    const out = emitter.runBoardCommand(argv, undefined)
    assert.equal(out.exitCode, 0, out.text)
    return out.text
  })
  return { replies, boardLeads: store.listBoardLeads(runId) }
}

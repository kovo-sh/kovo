/**
 * Board posts beside a wire refutation, decided by the real board, emitter, store, selector and intake: one synthetic
 * public object, the vetoes it leaves, and what the intake does with every post.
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
import type { StoredVerificationLead } from '../../src/server/storage/repos/verification-leads.ts'
import { Store } from '../../src/server/store.ts'
import { selectWireLeads } from '../../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf } from '../../src/server/verify/policy-corroboration/host-draw.ts'
import type { SealedEffectSource } from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  canonicalLeadOperationKey,
  splitLeadOperationKey,
} from '../../src/server/core/url/lead-operation-key.ts'
import { NO_RUN_AUTHORITY } from '../../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  selectUnifiedReviewCandidates,
  type BoardLeadPost,
  type SourceReviewFactsOfRun,
} from '../../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { hostOnlyPlaneOf } from '../../src/server/engine/coding-swarm/run-artifacts.ts'
import { leadWitness } from './lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './review-offer.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'

export const ORIGIN = 'http://app-a.test'
const RBAC = 'intra_tenant_rbac'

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
  ...{ id, area: 'src', route, routePath },
  ...{ oracle: RBAC, text: `No role check (${id}).` },
})

/** The decision on every board post: an exclusion reason, or the claims its one source review argues. */
export function boardOf(
  source: Partial<SourceReviewFactsOfRun>,
  refusedLead: readonly KernelInputSnapshotV1[] = [],
  effects: SealedEffectSource = WIRE_ONLY,
): readonly (string | readonly string[])[] {
  const { method, path } = refusedLead[0]?.facts[0] ?? { method: 'GET', path: '/api/docs/:id' }
  const operationKey = canonicalLeadOperationKey(method, path)
  const pathTemplate = splitLeadOperationKey(operationKey).path
  const lead = {
    ...{ id: 'lead-1', origin: ORIGIN, method, pathTemplate },
    ...{ operationKey, vulnClass: RBAC, kisSnapshotId: 'kis-0' },
    ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
  } as Partial<StoredVerificationLead> as StoredVerificationLead
  return selectUnifiedReviewCandidates(
    {
      leads: refusedLead.length === 0 ? [] : [lead],
      witnessesOf: () => ({
        readable: refusedLead.map((snapshot, i) => leadWitness(lead, snapshot, `kis-${i}`)),
        complete: true,
      }),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects,
      secrets: [],
      source: { ...NO_SOURCE_FACTS, approvedOrigins: [ORIGIN], ...source },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  ).flatMap(e => {
    if (e.kind === 'excluded') return [e.reason]
    if (e.kind === 'source_review' && e.case.origin.kind === 'board_lead')
      return [e.case.origin.claims]
    assert.equal(e.kind, 'refused')
    return []
  })
}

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
    role: { kind: 'subworker', brief: 'read handlers', coverage: null },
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

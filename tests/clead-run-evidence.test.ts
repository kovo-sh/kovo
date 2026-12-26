/**
 * Rung-1 (<5s, no network, no LLM): one close reads its recorded evidence once, and every witness is settled under it.
 *   1. one capsule listing and one exchange stream serve the settlement, the vetoes, the flips and the capsules, and no
 *      body reader outlives them; an unreadable capsule admits no lead and keeps the readable vetoes;
 *   2. a polluted witness keeps the lead out of Tier 2 whatever its own refusal, and an alternate is argued under its own
 *      provenance;
 *   3. an exact-target flip and a denial binding tell the calls of one multiplexed endpoint apart, and a slug binds under
 *      its declared route;
 *   4. two source-only cases of one operation and question are argued once.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { alternateWitnessRefsOf, ownWitnessRefOf } from '../src/lead.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { readRunEvidence, type RunEvidenceStore } from '../src/server/orchestration/run-evidence.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  createConfirmedOperationLedger,
  selectWireLeads,
} from '../src/server/verify/leads/lead-admission.ts'
import type { WireRow } from '../src/server/verify/leads/run-wire-rows.ts'
import { runTier2JudgedPass } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  probeObjectSiblingDenied,
  routedCaseLeadOf,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  namesSameObject,
  requestObjectOf,
} from '../src/server/verify/policy-corroboration/denial-object-binding.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  authorityFlipReader,
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
  type RunAuthority,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { settleWitnessEffect } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  g4OriginOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { kx, ORIGIN, ROTATE, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { servedOnlyCapsule } from '../scripts/lib/g4-source-only.mts'
import { bodylessExchange, wireSummariesOf } from './helpers/run-wire-summaries.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const stripped = JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1
const publicTwin: KernelInputSnapshotV1 = {
  ...stripped,
  facts: stripped.facts.map(f =>
    f.exchangeId === 'denied'
      ? { ...kx('denied', 6, 'POST', ROTATE, null, 200, { ok: true }), seq: 6 }
      : f,
  ),
}

/** The evidence of a run holding `capsules`, over a store that counts every scan and open body reader. */
function countedEvidence(capsules: readonly string[]) {
  const seen = { listings: 0, streams: 0, readers: 0, open: 0 }
  const storage = {
    listKernelInputSnapshots: () => {
      seen.listings += 1
      return capsules.map((snapshotJson, i) => ({ id: `kis-${i}`, snapshotJson }))
    },
    findingsRepo: {
      listRunBrokerOriginRows: () => {
        seen.streams += 1
        return []
      },
    },
    getExchange: bodylessExchange,
    createKisExchangeReader: () => {
      seen.readers += 1
      seen.open += 1
      return { read: () => null, dispose: () => void (seen.open -= 1) }
    },
  } as unknown as RunEvidenceStore
  const trace = createSeamTrace()
  const evidence = readRunEvidence({ storage, trace }, 'run-1', createConfirmedOperationLedger())
  return { evidence, seen, trace }
}

describe('1. one scan per close', () => {
  test('nothing is read until asked, then each table once, and no reader stays open', () => {
    const { evidence, seen, trace } = countedEvidence([JSON.stringify(stripped)])
    assert.deepEqual(seen, { listings: 0, streams: 0, readers: 0, open: 0 })
    const [wire] = evidence.sealed().selection.leads
    assert.ok(wire)
    const lead = storedLeadOf('run-1', wire)
    evidence.explore()
    evidence.wire()
    assert.deepEqual(evidence.authority.sealedTaints, [])
    const snapshot = evidence.snapshotOf(lead, ownWitnessRefOf(lead), new Map())
    assert.ok(snapshot)
    settleWitnessEffect(snapshot, WIRE_ONLY, evidence.authority)
    assert.deepEqual([seen.listings, seen.streams], [1, 1])
    assert.equal(trace.get('seam.evidence.index_built'), 1)
    evidence.release()
    assert.equal(seen.open, 0)
  })

  test('an unreadable capsule admits no lead and keeps the vetoes of the readable ones', () => {
    const { evidence, seen } = countedEvidence(['{not json', JSON.stringify(publicTwin)])
    const { selection, unreadable } = evidence.sealed()
    assert.equal(unreadable, 1)
    assert.deepEqual([selection.leads, evidence.explore().leads], [[], []])
    assert.deepEqual(
      selection.wireVetoes.map(v => v.operationKey),
      [`POST ${ROTATE}`],
    )
    assert.deepEqual(
      evidence.authority.sealedTaints.map(t => t.kind),
      ['run_wide'],
    )
    assert.equal(seen.open, 0)
  })
})

const DOC = '/api/docs/7'
const fact = (
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  json: unknown,
): KisFact =>
  ({
    ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status, requestHeaders: {} },
    ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
    ...{ responseBody: JSON.stringify(json), responseJson: json },
  }) as KisFact
const capsuleOf = (
  facts: readonly KisFact[],
  over: Partial<KernelInputSnapshotV1> = {},
): KernelInputSnapshotV1 =>
  ({
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    ...{ facts, personas: [], canaries: [], policyPremise: null },
    claims: {
      probe: 'p',
      anonControls: [],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
    },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
    ...over,
  }) as KernelInputSnapshotV1
const PROBE = fact('p', 'member_a', 'GET', DOC, 200, { id: 7, title: 'Plan' })
const PEER = fact('peer', 'member_c', 'GET', DOC, 403, { error: 'no' })

const recorded = (
  who: string,
  method: string,
  pathAndQuery: string,
  status: number,
  over: Partial<WireRow> & { readonly id?: string } = {},
) => ({
  ...{ origin: ORIGIN, method, pathAndQuery, personaHandle: who, status, forkId: 'canonical' },
  ...over,
})
const WRITE = recorded('owner_a', 'PATCH', '/api/users/3', 200)
const flippedOn = (...rows: Parameters<typeof wireSummariesOf>[0]): RunAuthority => ({
  ...NO_RUN_AUTHORITY,
  flips: authorityFlipReader(wireSummariesOf(rows)),
})

describe('2. one settlement per witness', () => {
  const lead = {
    ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/{id}' },
    ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac', kisSnapshotId: 'k1' },
    ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
    ...{ exchangeIds: [], evidence: {} },
  } as unknown as StoredVerificationLead
  const ROUND = [PROBE, PEER, ...rankedAbove(PEER, PROBE)]
  const clean = capsuleOf(ROUND)
  /** SYNTHETIC: the actor's own mint in the body, in a round the kernel vetoed on an authority change. */
  const own = capsuleOf(ROUND, {
    reasonCode: 'intervening_role_mutation',
    canaries: [{ value: 'Plan', ownerPersona: 'member_a', ownerTenant: 'team-a' }],
  } as unknown as Partial<KernelInputSnapshotV1>)
  const decide = (
    witnesses: readonly KernelInputSnapshotV1[],
    authority: RunAuthority = NO_RUN_AUTHORITY,
  ) =>
    selectUnifiedReviewCandidates(
      {
        leads: [lead],
        witnessesOf: () =>
          leadWitnessesOf(witnesses.map((s, i) => leadWitness(lead, s, `k${i + 1}`))),
        ...{ observedDenialsOf: () => [], authority, effects: WIRE_ONLY, secrets: [] },
        source: { ...NO_SOURCE_FACTS, approvedOrigins: [ORIGIN] },
      },
      hostDrawOf({ kind: 'seeded', seed: 1 }),
    )[0]

  test('CLEAN: a witness refused as its own object still reports the pollution beside it', () => {
    const { wire, pollution } = settleWitnessEffect(own, WIRE_ONLY, NO_RUN_AUTHORITY)
    assert.equal(wire.kind === 'refused' && wire.reason, 'own_object_disclosed')
    assert.equal(pollution?.code, 'intervening_role_mutation')
    for (const witnesses of [
      [own, clean],
      [clean, own],
    ])
      assert.equal(decide(witnesses)?.kind, 'source_review')
    assert.equal(decide([clean])?.kind, 'review', 'TP twin: the clean witness alone is argued live')
  })

  test('CLEAN: a run flip demotes the lead, names the raw event and never marks the capsule', () => {
    const before = JSON.stringify(clean)
    const entry = decide(
      [clean],
      flippedOn(
        recorded('member_a', 'GET', DOC, 403),
        WRITE,
        recorded('member_a', 'GET', DOC, 200),
      ),
    )
    assert.ok(entry?.kind === 'source_review' && entry.case.origin.kind === 'kernel_reject')
    const { interference, snapshot } = entry.case.origin
    assert.ok(interference.kind === 'state_changed')
    assert.deepEqual(interference.events, [
      `GET ${DOC} answered one persona 403, then 200, across a served write`,
    ])
    assert.ok(entry.case.unproved.includes(PERSONA_AUTHORITY_CHANGED))
    assert.equal(JSON.stringify(snapshot), before)
  })

  test('an alternate carries the provenance of its own attempt; a row without one lends its own', () => {
    const refs = (evidence: Record<string, unknown>) =>
      alternateWitnessRefsOf({ ...lead, evidence })?.map(
        r => r.kind === 'sealed' && [r.kisSnapshotId, r.admitClass, r.rejectCode],
      )
    const alternate = {
      ...{ kind: 'sealed', kisSnapshotId: 'k2', admitClass: 'structural_block' },
      ...{ rejectCode: 'markup_readback_unbound', missingFact: null },
    }
    assert.deepEqual(refs({ witnessRefs: [alternate] }), [
      ['k2', 'structural_block', 'markup_readback_unbound'],
    ])
    assert.deepEqual(refs({ alternateKisSnapshotIds: ['k2'] }), [
      ['k2', 'premise_gap', 'missing_role_restriction_premise'],
    ])
    assert.equal(refs({ witnessRefs: [{ kind: 'sealed' }] }), undefined)
  })
})

describe('3. calls and objects stay apart', () => {
  const rpc = (method: string, id: number, status: number, row = 'x') =>
    recorded('member_a', 'POST', '/rpc', status, {
      id: row,
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: { id } }),
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"jsonrpc":"2.0","id":1,"result":{"id":7}}',
    })
  const reach = (probed: ReturnType<typeof rpc>) =>
    authorityFlipReader(
      wireSummariesOf([rpc('doc.get', 7, 404, 'a'), WRITE, rpc('doc.get', 7, 200, 'b'), probed]),
    )([fact('p', 'member_a', 'POST', '/rpc', 200, {})]).kind

  test('a 404 -> 2xx on one call reaches that call on that object alone', () => {
    assert.equal(reach(rpc('doc.get', 7, 200, 'p')), 'flipped')
    assert.equal(reach(rpc('team.get', 7, 200, 'p')), 'none')
    assert.equal(reach(rpc('doc.get', 8, 200, 'p')), 'none')
    // An exchange the run never recorded is told apart by its path alone (fail closed).
    assert.equal(reach(rpc('doc.get', 8, 200, 'other')), 'flipped')
  })

  test('an argument of one GraphQL call names no object of another; an RPC namespace still does', () => {
    const same = (a: string, b: string) => {
      const query = `variables=${encodeURIComponent('{"id":"7"}')}`
      const objectOf = (t: string) => requestObjectOf(t, `${t.split('#')[0]}?${query}`)
      return namesSameObject(objectOf(a), objectOf(b))
    }
    assert.equal(same('/graphql#gql:query:project', '/graphql#gql:query:user'), false)
    assert.equal(same('/graphql#gql:query:project', '/graphql#gql:query:project'), true)
    assert.equal(same('/api/trpc/doc.get', '/api/trpc/doc.history'), true)
  })

  test('a slug binds under the declared route, so its sibling denial is on the probed object', () => {
    const probe = fact('p', 'member_a', 'GET', '/files/quarterly-plan', 200, { a: 1 })
    const snapshot = capsuleOf([probe])
    const lead = { origin: ORIGIN, method: 'GET', pathTemplate: '/files/quarterly-plan' }
    const party = (handle: string) => ({ handle, role: 'member', tenantRef: 'team-a' })
    const denialOf = (slug: string): ObservedDenialFact => ({
      ...{ method: 'GET', routeTemplate: '/files/{slug}/history' },
      refused: {
        persona: party('member_a'),
        path: `/files/${slug}/history`,
        status: 403,
        universe: { kind: 'unattested' },
      },
      served: {
        persona: party('owner_a'),
        path: `/files/${slug}/history`,
        status: 200,
        universe: { kind: 'unattested' },
      },
    })
    const denied = (slug: string, templates: readonly string[]) =>
      probeObjectSiblingDenied(
        [denialOf(slug)],
        snapshot,
        routedCaseLeadOf(
          lead,
          snapshot,
          templates.map(pathTemplate => ({ origin: ORIGIN, method: 'GET', pathTemplate })),
        ),
      )
    assert.equal(denied('quarterly-plan', ['/files/{slug}']), true)
    assert.equal(denied('other-plan', ['/files/{slug}']), false, 'CLEAN: another file')
    assert.equal(denied('quarterly-plan', []), false, 'no declared route binds nothing')
  })
})

test('4. two source-only cases of one operation and question are argued once', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-evidence-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const item = loadG4Cases().find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')!
  const snapshot = g4SnapshotOf(item)
  const [wire] = selectWireLeads({ rows: [{ id: item.id, snapshot }], confirmed: [] }).leads
  const base = storedLeadOf('evidence', wire!)
  const repo = await stageAppRepo(item.app, dir)
  const argue = async (classes: readonly string[], label: string, lanes: number) => {
    const summary = await runTier2JudgedPass({
      timeline: UNRECORDED_REVIEW,
      onAbstain: () => undefined,
      repo,
      leads: classes.map((vulnClass, i) => ({ ...base, id: `lead-${i}`, vulnClass })),
      snapshotOf: () => servedOnlyCapsule(snapshot),
      ...{ observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY, effects: WIRE_ONLY },
      source: { ...NO_SOURCE_FACTS, approvedOrigins: [g4OriginOf(item.app)] },
      attorney: {
        spanClaims: SCRIPTED_SPAN_CLAIMS,
        argue: async () => ({
          kind: 'submitted',
          args: {
            ...{ violationCase: 'No check.', steelmanDefense: 'Members may call it.', label },
            ...{ platformGlobalAuthority: 'none', restrictionBasis: 'none', citations: [] },
            ...{ executedBranchData: 'tenant_private_or_state_change' },
            ...{ executedBranchPolicy: 'unspecified', requirementBasis: 'none_found' },
          },
        }),
      },
      record: () => assert.fail('nothing convicts'),
      ...{ liveness: LEXICAL_SPAN_LIVENESS, random: { kind: 'seeded', seed: 1 }, secrets: [] },
      ...{ lanes, signal: new AbortController().signal },
    })
    return [summary.argued, summary.outcomes['source_excluded.already_source_reviewed'] ?? 0]
  }
  const OPEN = 'INTENTIONALLY_OPEN_OR_UNSPECIFIED'
  const same = ['access_control', 'intra_tenant_rbac']
  for (const lanes of [1, 4]) {
    assert.deepEqual(await argue(same, OPEN, lanes), [1, 1])
    // TP twins: an undecided review settles nothing, and a cross-tenant question is its own.
    assert.deepEqual(await argue(same, 'INSUFFICIENT_EVIDENCE', lanes), [2, 0])
    assert.deepEqual(await argue(['bola', 'intra_tenant_rbac'], OPEN, lanes), [2, 0])
  }
})

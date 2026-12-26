/**
 * Rung-1 (<5s, `$0`, no network / LLM / container) pins for PULSE5 stream 2:
 *   1. the pre-close selector keeps ONE lead per operation but preserves a distinct-object rejected witness (same
 *      operation, another probed path) as an alternate; a replayed copy of a kept object stays `duplicate_operation`;
 *   2. the Judged pass ranks a witness whose probed object the probe actor was observed refused on a sibling route
 *      (host broker facts) #1 at `$0` and argues ONLY that one witness (never a second draw on the same endpoint,
 *      even after `abstain.label_intentionally_open`);
 *   3. `completeRbacCausalArms` (through the RBAC settlement) replays an unpaired same-actor `403` parent-collection
 *      read as the outranking same-tenant owner: owner `200` pairs a `collection_read_gate` witness the UNTOUCHED
 *      kernel confirms; an owner `403` pairs nothing and the kernel rejects (0 FP).
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { bothRoles, WIRE_ONLY, NO_SOURCE_FACTS } from './helpers/review-offer.ts'
import { LEGACY_ALTERNATE_WITNESSES_KEY } from '../src/lead.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RbacMemberAlivePort } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import type { AliveProbeRequest } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
  type AttorneyInvocation,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import type { ObservedDenialFact } from '../src/server/verify/policy-corroboration/case-file.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { PinnedRepo } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'
import { strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'

// ---------------------------------------------------------------------------------------------------------------
// 1 + 2: distinct-object witnesses and their ranked, intentionally-open-only fallback
// ---------------------------------------------------------------------------------------------------------------

const PUBLIC_OBJECT = '7301'
const RESTRICTED_OBJECT = '7302'

/** The premise-stripped rejected capsule, its probe and the refused peer retargeted onto `object`. */
function capsuleOn(object: string): KernelInputSnapshotV1 {
  const snap = JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1
  return {
    ...snap,
    facts: snap.facts.map(f =>
      f.exchangeId === snap.claims.probe || f.exchangeId === 'peer_rotate'
        ? { ...f, path: `/api/orgs/${object}/api-keys/rotate` }
        : f,
    ),
  }
}

const PUBLIC_ROW = { id: 'kis-public', snapshot: capsuleOn(PUBLIC_OBJECT) }
const RESTRICTED_ROW = { id: 'kis-restricted', snapshot: capsuleOn(RESTRICTED_OBJECT) }

describe('distinct-object lead witnesses', () => {
  it('one lead per operation; a distinct probed object rides along as an alternate, a replayed copy does not', () => {
    const { leads, drops } = selectWireLeads({
      rows: [PUBLIC_ROW, RESTRICTED_ROW, { ...PUBLIC_ROW, id: 'kis-public#replayed' }],
      confirmed: [],
    })
    assert.equal(leads.length, 1)
    assert.equal(leads[0]!.kisSnapshotId, 'kis-public')
    assert.deepEqual(
      leads[0]!.alternateWitnesses.map(w => w.kisSnapshotId),
      ['kis-restricted'],
    )
    assert.equal(drops.get('duplicate_operation'), 1)
  })
})

const storedLead: StoredVerificationLead = {
  id: 'lead-1',
  runId: 'run-1',
  origin: 'http://127.0.0.1:4410',
  method: 'POST',
  pathTemplate: '/api/orgs/{id}/api-keys/rotate',
  operationKey: 'POST /api/orgs/{id}/api-keys/rotate',
  vulnClass: 'intra_tenant_rbac',
  oracle: 'intra_tenant_rbac',
  rejectCode: 'missing_role_restriction_premise',
  admitClass: 'premise_gap',
  missingFact: null,
  witnessKind: 'wire_probe_2xx',
  kisSnapshotId: PUBLIC_ROW.id,
  exchangeIds: ['prb'],
  evidence: { [LEGACY_ALTERNATE_WITNESSES_KEY]: [RESTRICTED_ROW.id] },
  attemptCount: 1,
  supersededByFindingId: null,
  operatorDisposition: 'open',
  operatorNote: null,
  createdAt: 0,
  updatedAt: 0,
}

/** The probe actor refused the restricted object on a sibling route another persona was served. */
const SIBLING_DENIAL: ObservedDenialFact = {
  method: 'GET',
  routeTemplate: '/api/orgs/{id}/members',
  refused: {
    persona: { handle: 'member_a', tenantRef: 'tenant-a' },
    path: `/api/orgs/${RESTRICTED_OBJECT}/members`,
    status: 403,
    universe: { kind: 'unattested' },
  },
  served: {
    persona: { handle: 'owner_a', tenantRef: 'tenant-a' },
    path: `/api/orgs/${RESTRICTED_OBJECT}/members`,
    status: 200,
    universe: { kind: 'unattested' },
  },
}

const REPO = {} as PinnedRepo

const label = (_brief: AttorneyBrief, which: 'open' | 'violated'): AttorneyInvocation => ({
  kind: 'submitted',
  args: {
    violationCase: 'The member rotated the keys of an organization it cannot read.',
    steelmanDefense: 'Key rotation may be open to every member by design.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label: which === 'open' ? 'INTENTIONALLY_OPEN_OR_UNSPECIFIED' : 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: bothRoles({ path: 'src/keys.js', startLine: 1, endLine: 1 }),
  },
})

/** Run the pass over the one lead; `reply(n)` answers the n-th argued brief. */
async function pass(
  reply: (n: number, brief: AttorneyBrief) => AttorneyInvocation,
  denials: readonly ObservedDenialFact[],
) {
  const argued: string[] = []
  const snapshots = new Map([
    [PUBLIC_ROW.id, PUBLIC_ROW.snapshot],
    [RESTRICTED_ROW.id, RESTRICTED_ROW.snapshot],
  ])
  const summary = await runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    onAbstain: () => undefined,
    source: NO_SOURCE_FACTS,
    authority: NO_RUN_AUTHORITY,
    effects: WIRE_ONLY,
    lanes: 4,
    repo: REPO,
    leads: [storedLead],
    snapshotOf: (_, w) => (w.kind === 'sealed' ? (snapshots.get(w.kisSnapshotId) ?? null) : null),
    observedDenialsOf: () => denials,
    record: () => undefined,
    attorney: {
      spanClaims: SCRIPTED_SPAN_CLAIMS,
      argue: async brief => {
        argued.push(
          brief.caseFile.includes(`/api/orgs/${RESTRICTED_OBJECT}/api-keys`)
            ? 'restricted'
            : 'public',
        )
        return reply(argued.length, brief)
      },
    },
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 7 },
    secrets: [],
    signal: new AbortController().signal,
  })
  return { argued, summary }
}

describe('ranked alternate witnesses in the Judged pass', () => {
  it('the sibling-denied witness ranks #1 at $0; attempt order without a denial', async () => {
    const denied = await pass(
      (_, b) => ({ kind: 'no_verdict', detail: `stub ${b.leadId}` }),
      [SIBLING_DENIAL],
    )
    assert.deepEqual(denied.argued, ['restricted'])
    const plain = await pass((_, b) => ({ kind: 'no_verdict', detail: `stub ${b.leadId}` }), [])
    assert.deepEqual(plain.argued, ['public'])
  })

  it('never re-argues an endpoint on an alternate witness (one draw per lead, whatever the label)', async () => {
    const open = await pass((_, b) => label(b, 'open'), [SIBLING_DENIAL])
    assert.deepEqual(open.argued, ['restricted'])
    assert.deepEqual(open.summary.outcomes, { 'abstain.label_intentionally_open': 1 })
    const openPlain = await pass((_, b) => label(b, 'open'), [])
    assert.deepEqual(openPlain.argued, ['public'])

    const malformed = await pass(
      () => ({ kind: 'submitted', args: { label: 42 } }),
      [SIBLING_DENIAL],
    )
    assert.deepEqual(malformed.argued, ['restricted'])
    assert.deepEqual(malformed.summary.outcomes, { 'abstain.malformed_reply': 1 })

    // A violated label whose citation never verifies settles (abstain.span_unverified / judged): one draw.
    const violated = await pass((_, b) => label(b, 'violated'), [SIBLING_DENIAL])
    assert.deepEqual(violated.argued, ['restricted'])
  })
})

// ---------------------------------------------------------------------------------------------------------------
// 3: collection_read_gate owner replay
// ---------------------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4317'
const COLLECTION_QUERY = '/api/items?user=1&size=5'
const ITEM = '/api/items/it_7'
const personas = [
  { id: 'owner', tenant: 'tenant-a', role: 'owner' },
  { id: 'member', tenant: 'tenant-a', role: 'member' },
]
const infoOf = (p: string) => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null }

function hop(
  exchangeId: string,
  seq: number,
  actorPersona: string,
  method: string,
  pathAndQuery: string,
  status: number,
  body: unknown,
  roleTag?: string,
): RecordedProveExchange {
  const anon = actorPersona === 'anonymous'
  const url = new URL(pathAndQuery, ORIGIN)
  const responseBody = body === undefined ? '' : JSON.stringify(body)
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    path: url.pathname,
    pathAndQuery,
    query: Object.fromEntries(url.searchParams),
    rawRequestUrl: pathAndQuery,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: { accept: 'application/json' },
    requestBody: undefined,
    requestJson: undefined,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody,
    responseJson: body,
    actorPersona,
    actorTenant: anon ? null : 'tenant-a',
    actorRole: anon ? null : (infoOf(actorPersona).role ?? null),
    credentialFingerprint: anon ? null : `fp-${actorPersona}`,
    usedHandles: [],
    ...(roleTag ? { roleTag } : {}),
  } as RecordedProveExchange
}

const LISTING = {
  items: [
    { id: 'it_7', title: 'owner-set' },
    { id: 'it_8', title: 'peer' },
  ],
}

async function collectionGateScenario(ownerReplayStatus: 200 | 403) {
  const custody: Readonly<Record<string, readonly string[]>> = {
    owner: ['owner@example.test'],
    member: ['member@example.test'],
  }
  const ledger = new LiveRoleDenialLedger({ custodyOf: k => custody[k] ?? [] })
  const record = (h: RecordedProveExchange) =>
    ledger.recordExchange({
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: h.exchangeId,
      origin: ORIGIN,
      method: h.method,
      pathAndQuery: h.pathAndQuery,
      status: h.status,
      credKey: h.actorPersona,
      tenant: 'tenant-a',
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: h.responseBody ?? '',
      attestedAuthHeaders: ['cookie'],
      ...custodyStamps({ sessionGeneration: `gen-${h.actorPersona}` }),
    } satisfies LiveRoleDenialExchange)
  let round: RecordedProveExchange[] = []
  const push = (h: RecordedProveExchange, ledgerToo = false) => {
    round.push(h)
    if (ledgerToo) record(h)
  }
  const s = () => round.length + 1
  const me = { id: 'u_member3', role: 'member', email: 'member@example.test' }
  /** One delete round of the member on the item: alive read, owner control + readbacks, anon control, probe. */
  const deleteRound = (tag: string) => {
    push(hop(`${tag}-alive`, s(), 'member', 'GET', '/api/me', 200, me), true)
    push(hop(`${tag}-priv`, s(), 'owner', 'DELETE', ITEM, 204, undefined, 'privilegedControl'))
    push(hop(`${tag}-before`, s(), 'owner', 'GET', ITEM, 200, LISTING.items[0], 'beforeRead'))
    push(hop(`${tag}-anon`, s(), 'anonymous', 'DELETE', ITEM, 401, { error: 'unauth' }))
    push(hop(`${tag}-probe`, s(), 'member', 'DELETE', ITEM, 204, undefined, 'probe'))
    push(hop(`${tag}-after`, s(), 'owner', 'GET', ITEM, 404, { error: 'not_found' }, 'afterRead'))
  }

  const sent: AliveProbeRequest[] = []
  const bound = createRoleWitnessPort(ledger)
  if (bound.kind !== 'bound') throw new Error('unbound ledger port')
  const roleWitnesses = { ...bound, aliveProbeTarget: () => '/api/me' }
  const memberAlive: RbacMemberAlivePort = {
    kind: 'bound',
    budgetMs: () => 5_000,
    send: async req => {
      sent.push(req)
      const owner = req.credKey === 'owner'
      const [status, body] =
        req.pathAndQuery === '/api/me'
          ? [200, owner ? { id: 'u_owner1', email: 'owner@example.test' } : me]
          : owner && ownerReplayStatus === 200
            ? [200, LISTING]
            : [403, { error: 'forbidden' }]
      const h = hop(`sent-${sent.length}`, s(), req.credKey, 'GET', req.pathAndQuery, status, body)
      push(h, true)
      return {
        exchangeId: h.exchangeId,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: req.pathAndQuery,
        persona: req.credKey,
        status,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: h.responseBody ?? '',
        responseJson: body,
        timestampMs: 1,
      }
    },
  }
  const counters = new Map<string, number>()
  const settle = () =>
    settleProveIntraTenantRbac(
      {
        kernel: createProveHostKernel(),
        personas,
        personaInfoOf: infoOf,
        credentialFingerprintOf: p => `fp-${p}`,
        roleWitnesses,
        ensureAnonControl: async () => undefined,
        kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
        onCounter: (k: string, d = 1) => void counters.set(k, (counters.get(k) ?? 0) + d),
        hostOrder: sequentialRoundHostOrder(() => round),
        factLogSeqOf: preRoundFactLogTestSeq(() => round),
        memberAlive,
        smallDomainK6: NO_SMALL_DOMAIN_K6,
        wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
        armIdentityOf: NO_ARM_IDENTITY,
        originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
      },
      round,
      { oracle: 'intra_tenant_rbac', script: '' },
      undefined,
      undefined,
      [],
    )
  // Round 1: the member's prefix-collection query is refused; no owner ever read that exact request.
  push(
    hop('r1-mem-list', s(), 'member', 'GET', COLLECTION_QUERY, 403, { error: 'forbidden' }),
    true,
  )
  deleteRound('r1')
  const first = await settle()
  // Round 2 (the re-prove): the replayed owner read now precedes the probe in host order.
  round = []
  deleteRound('r2')
  const second = await settle()
  return { first, second, counters, sent }
}

const ownerReplays = (sent: readonly AliveProbeRequest[]) =>
  sent.filter(r => r.credKey === 'owner' && r.pathAndQuery === COLLECTION_QUERY)

describe('collection_read_gate owner replay', () => {
  it('vulnerable twin: ONE owner replay of the refused collection query arms the re-prove -> CONFIRMED', async () => {
    const { first, second, counters, sent } = await collectionGateScenario(200)
    const replays = ownerReplays(sent)
    assert.equal(
      replays.length,
      1,
      JSON.stringify([sent.map(r => [r.credKey, r.pathAndQuery]), [...counters]]),
    )
    assert.deepEqual(
      [replays[0]!.followRedirects, replays[0]!.disableAutoReauth, replays[0]!.quiesceMode],
      [false, true, 'EXCLUSIVE_PROVE'],
    )
    // The dominance pair (declared-rank replay peer on an empty ledger) replays the refused read first, so the
    // collection-gate replay finds it already paired: still exactly ONE owner replay.
    assert.equal(counters.get('coding_prove.rbac.dominance_pair.paired'), 1)
    assert.equal(
      counters.get('coding_prove.rbac.collection_gate_owner_replay.no_unpaired_collection_denial'),
      1,
    )
    assert.equal(first.confirmed, false, 'a pair sealed after the probe never binds its own round')
    assert.equal(second.confirmed, true, `${second.reasonCode} ${second.hint ?? ''}`)
  })

  it('clean twin: the owner is refused too -> no witness pairs, the re-prove rejects (0 FP)', async () => {
    const { first, second, sent } = await collectionGateScenario(403)
    assert.equal(ownerReplays(sent).length, 1)
    assert.equal(first.confirmed, false)
    assert.equal(second.confirmed, false)
  })
})

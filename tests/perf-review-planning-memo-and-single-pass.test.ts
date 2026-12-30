/**
 * Rung-1 (<5s, `$0`): the planning of one post-loop review settles each lead once and decodes each recorded exchange
 * once, and decides exactly what it decided when it did both over and over.
 *   1. the witness choice the dedup settled is the one the briefs are built from, through a real close and by itself;
 *   2. a fact is decoded once however many pairs it is compared in;
 *   3. the run evidence keeps a read exchange and capsule until `release`, and nothing after it;
 *   4. the digit-run scan that picks the lossless JSON decode matches a plain scan on every boundary.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { ownWitnessRefOf } from '../src/lead.ts'
import { brandPhase2AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { openReviewWall } from '../src/server/orchestration/pinned-repo-reviewer.ts'
import { readRunEvidence, type RunEvidence } from '../src/server/orchestration/run-evidence.ts'
import {
  sealedEffectsOf,
  startTier2JudgedPass,
  type Tier2JudgedPlan,
} from '../src/server/orchestration/run-session-judged.ts'
import { planTier2JudgedPass } from '../src/server/orchestration/tier2-judged-plan.ts'
import { parseJsonSafe } from '../src/server/protocol/json-path-helpers.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import type { ObservedDenialFact } from '../src/server/verify/policy-corroboration/case-file.ts'
import { NO_DECLARED_ROUTES } from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  evidenceScopeClauseOf,
  forkScopeClauseOf,
  NO_OWN_STATE,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  pinRepoIntake,
  releaseRepoIntake,
} from '../src/server/verify/policy-corroboration/intake-pin.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { recordedPrincipalIdsOf } from '../src/server/verify/policy-corroboration/prober-recipient.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  oneReviewPerProbeExchange,
  selectUnifiedReviewCandidates,
  type UnifiedIntakeInput,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { isSameOperation } from '../src/server/verify/policy-corroboration/wire-request.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, probedBy, stripped, type RecordedHit } from './helpers/close-scan.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const DOC = '/api/docs/7'

const fact = (
  exchangeId: string,
  who: string,
  method: string,
  status: number,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path: DOC, status },
  stateUniverse: { kind: 'canonical' },
  ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
  ...over,
})

/** The prober reads a record a higher-ranked peer is refused. */
const attempt = (oracle: string, probeId: string): KernelInputSnapshotV1 => {
  const probe = fact(probeId, 'prober', 'GET', 200, { responseBody: '{"id":7,"title":"Plan"}' })
  const refused = fact('peer', 'reviewer', 'GET', 403)
  const anchor = fact('anchor', 'author', 'PUT', 200, { requestBody: { title: 'Plan' } })
  return {
    ...{ schemaVersion: 1, oracle, opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    facts: [anchor, probe, refused, ...rankedAbove(refused, probe)],
    personas: [],
    claims: {
      ...{ probe: probeId, anchor: 'anchor', anonControls: [], controls: [] },
      ...{ transcript: ['anchor', probeId, 'peer'], priorRunGrants: [] },
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }
}

const leadOf = (id: string): StoredVerificationLead =>
  ({
    ...{ id, origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/{id}' },
    ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac' },
    ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
    ...{ kisSnapshotId: `kis-${id}`, operatorDisposition: 'open' },
  }) as StoredVerificationLead

const SIBLING_DENIAL: ObservedDenialFact = {
  ...{ kind: 'object_denial', method: 'GET', routeTemplate: '/api/docs/{id}/history' },
  refused: {
    persona: { handle: 'prober', tenantRef: 'team-a' },
    ...{ path: `${DOC}/history`, status: 403, universe: { kind: 'canonical' } },
  },
  served: {
    persona: { handle: 'author', tenantRef: 'team-a' },
    ...{ path: `${DOC}/history`, status: 200, universe: { kind: 'canonical' } },
  },
}

describe('1. one settlement per lead', () => {
  test('the intake decides from the settled choices what it decides without them, and reads nothing again', () => {
    const attempts = new Map([
      ['a', [attempt('intra_tenant_rbac', 'ex1')]],
      ['b', [attempt('tenancy_canary', 'ex1')]], // folded into `a`
      ['c', [attempt('intra_tenant_rbac', 'ex2'), attempt('intra_tenant_rbac', 'ex3')]],
      ['d', []], // unreadable
    ])
    const reads: string[] = []
    const settling = {
      witnessesOf: (lead: StoredVerificationLead) => {
        reads.push(`witnesses ${lead.id}`)
        return leadWitnessesOf(
          attempts.get(lead.id)!.map((s, i) => leadWitness(lead, s, `kis-${lead.id}-${i}`)),
        )
      },
      observedDenialsOf: (lead: StoredVerificationLead) => {
        reads.push(`denials ${lead.id}`)
        return [SIBLING_DENIAL]
      },
      ...{ authority: NO_RUN_AUTHORITY, effects: WIRE_ONLY },
    }
    const { leads, duplicates, settledChoices } = oneReviewPerProbeExchange(
      { ...settling, source: NO_SOURCE_FACTS, isAcquitted: () => false, isConvicted: () => false },
      ['a', 'b', 'c', 'd'].map(leadOf),
    )
    assert.deepEqual(
      duplicates.map(d => d.lead.id),
      ['b'],
    )
    const settledOnce = [
      ...['witnesses a', 'denials a', 'witnesses b', 'denials b'],
      ...['witnesses c', 'denials c', 'witnesses d'],
    ]
    assert.deepEqual(reads, settledOnce)
    assert.deepEqual([...settledChoices.keys()], leads, 'a folded lead holds no capsule')
    assert.deepEqual(
      [...settledChoices.values()].map(s => s.witnessesRead),
      [1, 2, 0],
    )

    const decide = (choices: UnifiedIntakeInput['settledChoices']) =>
      selectUnifiedReviewCandidates(
        { ...settling, leads, settledChoices: choices, secrets: [], source: NO_SOURCE_FACTS },
        hostDrawOf({ kind: 'seeded', seed: 7 }),
      )
    const settled = decide(settledChoices)
    assert.deepEqual(reads, settledOnce, 'the intake settles no lead again')
    assert.deepEqual(
      settled.map(e => e.kind),
      ['review', 'review', 'snapshot_unresolved'],
    )
    assert.deepEqual(
      settled.flatMap(e => (e.kind === 'review' ? [e.case.doc.observedDenials.length] : [])),
      [1, 1],
      'the denial the choice was settled on is shown',
    )
    assert.deepEqual(decide(new Map()), settled)
  })

  test('a real close plans and briefs from one settlement, byte for byte, then drops it', async t => {
    const s = await closeScan(t)
    s.seal(stripped())
    s.seal(probedBy(stripped(), 'viewer_a'))
    s.seal({ ...probedBy(stripped(), 'viewer_a'), oracle: 'bola' })
    s.seal({ ...stripped(), oracle: 'tenancy_canary' })
    await s.close(s.open(), 'complete')
    const open = s.leads()
    assert.equal(open.length, 3)

    const session = s.open()
    const signal = brandPhase2AbortSignal(new AbortController().signal)
    const intake = await pinRepoIntake(session.repoDir!, session.intakeSnapshotParent, signal)
    t.after(() => releaseRepoIntake(intake))
    assert.ok(intake.kind === 'pinned')
    const { repo } = intake
    const asked: string[] = []
    const counted = (): RunEvidence => {
      const evidence = readRunEvidence(session.graph, s.runId, session.confirmedOperations)
      return {
        ...evidence,
        snapshotOf: witness => {
          asked.push(witness.kisSnapshotId!)
          return evidence.snapshotOf(witness)
        },
      }
    }
    const planned = (): Promise<Tier2JudgedPlan> =>
      planTier2JudgedPass(
        session,
        {
          leadSet: { kind: 'reconciled', leads: open },
          evidence: counted(),
          timeline: UNRECORDED_REVIEW,
        },
        open,
        intake,
      )

    const plan = await planned()
    const whilePlanning = asked.length
    assert.equal(whilePlanning, 4, 'three leads, one of them witnessed twice')
    assert.equal(plan.settledChoices.size, plan.leads.length)

    /** The briefs and counts of one pass over `plan`, on a fixed host draw. */
    const review = async (settledChoices: Tier2JudgedPlan['settledChoices']) => {
      const briefs: AttorneyBrief[] = []
      const { outcomes, witnessesSettled, leads } = await runTier2JudgedPass({
        ...{ repo, leads: plan.leads, settledChoices, timeline: UNRECORDED_REVIEW },
        snapshotOf: (_lead, witness) => plan.evidence.snapshotOf(witness),
        ...{ observedDenialsOf: () => [], authority: plan.evidence.authority },
        source: { ...NO_SOURCE_FACTS, routes: session.routes },
        attorney: {
          argue: async brief => {
            briefs.push(brief)
            return { kind: 'no_verdict', detail: 'scripted abstain' }
          },
          spanClaims: SCRIPTED_SPAN_CLAIMS,
        },
        ...{ record: () => undefined, onAbstain: () => undefined, secrets: [], lanes: 1 },
        ...{ liveness: LEXICAL_SPAN_LIVENESS, random: { kind: 'seeded', seed: 3 } },
        effects: sealedEffectsOf(session),
        onProviderStrain: () => () => undefined,
        signal: new AbortController().signal,
      })
      return { briefs, outcomes, witnessesSettled, leads }
    }
    const once = await review(plan.settledChoices)
    assert.equal(asked.length, whilePlanning, 'building the briefs reads no capsule again')
    const again = await review(new Map())
    assert.ok(asked.length > whilePlanning, 'without the choices every lead is settled again')
    assert.ok(once.briefs.length > 0)
    assert.deepEqual(once, again)

    /** The production pass over `own`: what is still held when the first conversation opens, and afterwards. */
    const start = async (own: Tier2JudgedPlan, bound: boolean): Promise<number[]> => {
      const held: number[] = []
      const wall = openReviewWall({ signal, runtime: session.graph.runtime }, own.maxWallMs)
      const argue = async () => {
        held.push(own.settledChoices.size)
        return { kind: 'no_verdict', detail: 'scripted abstain' } as const
      }
      await startTier2JudgedPass(session, own, intake, wall, () =>
        bound
          ? {
              ...{ kind: 'bound', model: 'scripted', spendUsd: () => 0 },
              port: { argue, spanClaims: SCRIPTED_SPAN_CLAIMS },
              close: async () => undefined,
            }
          : { kind: 'unavailable', reason: 'attorney_off' },
      )
      wall.end()
      return [...held, own.settledChoices.size]
    }
    asked.length = 0
    const held = await start(await planned(), true)
    assert.equal(asked.length, whilePlanning, 'the whole production pass settles each lead once')
    assert.ok(held.length > 1)
    assert.deepEqual([...new Set(held)], [0], 'no capsule is held through the conversations')
    assert.deepEqual(
      await start(await planned(), false),
      [0],
      'nor once no reviewer could be bound',
    )
  })
})

/** `f` counting every read of `field`. */
function countingReads(f: KisFact, field: 'requestBody' | 'responseBody') {
  const { [field]: value, ...rest } = f
  const seen = { reads: 0 }
  Object.defineProperty(rest, field, {
    enumerable: true,
    get: () => {
      seen.reads += 1
      return value
    },
  })
  return { fact: rest as KisFact, seen }
}

/** Runs `use` once, then again and again: the later runs return the same and read `field` no more. */
function assertDecodedOnce<T>(seen: { readonly reads: number }, use: () => T): T {
  const first = use()
  const { reads } = seen
  assert.ok(reads > 0, 'the first use decodes')
  for (let i = 0; i < 3; i += 1) assert.deepEqual(use(), first)
  assert.equal(seen.reads, reads)
  return first
}

describe('2. one decode per fact', () => {
  const TOKEN = 'k3v9q2x7m4w8z1t6'
  const onFork = (id: string, over: Partial<KisFact>): KisFact =>
    fact(id, 'author', 'POST', 200, { stateUniverse: { kind: 'fork', forkId: id }, ...over })
  const presenting = (id: string, token: string): KisFact =>
    onFork(id, { path: '/api/redeem', requestBody: JSON.stringify({ token }) })

  test('a grant and the reads it is compared with', () => {
    const grant = countingReads(
      onFork('fork-a', { responseBody: JSON.stringify({ invite: `/join/${TOKEN}` }) }),
      'responseBody',
    )
    const redeems = countingReads(presenting('fork-b', TOKEN), 'requestBody')
    const other = countingReads(presenting('fork-c', 'p5n8r2c6h9j3d7f4'), 'requestBody')
    const clause = (read: KisFact) => () =>
      forkScopeClauseOf(grant.fact, [read], NO_DECLARED_ROUTES, NO_OWN_STATE)
    assert.equal(assertDecodedOnce(redeems.seen, clause(redeems.fact)), 'shown_value_presented')
    const { reads } = grant.seen
    assert.equal(assertDecodedOnce(other.seen, clause(other.fact)), null)
    assert.equal(grant.seen.reads, reads, 'another read decodes the grant no more')
  })

  test('a form page its sender opened', () => {
    const page = countingReads(
      onFork('fork-a', {
        ...{ method: 'GET', responseHeaders: { 'content-type': 'text/html' } },
        responseBody: '<form action="/save" method="post"><input name="title" value="Plan"></form>',
      }),
      'responseBody',
    )
    const read = presenting('fork-b', TOKEN)
    const clause = () => evidenceScopeClauseOf(page.fact, read, NO_DECLARED_ROUTES, NO_OWN_STATE)
    assert.equal(assertDecodedOnce(page.seen, clause), null)
  })

  test('an identity read', () => {
    const me = countingReads(
      fact('me', 'author', 'GET', 200, {
        path: '/api/me',
        responseBody: '{"id":"usr_41","login":"author"}',
      }),
      'responseBody',
    )
    const base = attempt('intra_tenant_rbac', 'ex1')
    const snapshot = {
      ...base,
      personas: [{ handle: 'author', role: 'member', tenantRef: 'team-a' }],
    } as unknown as KernelInputSnapshotV1
    const ids = assertDecodedOnce(me.seen, () => recordedPrincipalIdsOf(snapshot, [me.fact]))
    assert.deepEqual([...ids.get('author')!], ['usr_41'])
  })

  test('the operation of a request, under each capsule id it is read with', () => {
    const rpc = (id: string, method: string) =>
      countingReads(
        fact(id, 'author', 'POST', 200, {
          ...{ path: '/rpc', requestHeaders: { 'content-type': 'application/json' } },
          requestBody: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: { id: 7 } }),
        }),
        'requestBody',
      )
    const [a, b, c] = [rpc('a', 'doc.get'), rpc('b', 'doc.get'), rpc('c', 'team.get')]
    assert.equal(
      assertDecodedOnce(a.seen, () => isSameOperation(a.fact, b.fact, null)),
      true,
    )
    assert.equal(
      assertDecodedOnce(c.seen, () => isSameOperation(a.fact, c.fact, null)),
      false,
    )
    // A request that names no operation takes the capsule's: one key never answers for another id.
    const plain = fact('plain', 'author', 'POST', 200, { path: '/rpc' })
    const fresh = () => ({ ...plain })
    for (const opId of ['doc.get', 'team.get', null, 'doc.get'])
      for (const { fact: named } of [a, c])
        assert.equal(
          isSameOperation(plain, named, opId),
          isSameOperation(fresh(), { ...named }, opId),
          `${opId}`,
        )
  })
})

test('3. an exchange and a capsule are read once until `release`, and again after it', async t => {
  const s = await closeScan(t)
  const hit: RecordedHit = {
    ...{ who: 'owner_a', status: 200, method: 'GET', path: '/api/me' },
    response: '{"id":"usr_1","login":"owner_a"}',
  }
  const [id] = s.record([hit])
  s.seal(stripped())
  await s.close(s.open(), 'complete')
  const session = s.open()
  const { storage } = session.graph
  const seen = { exchanges: 0, readers: 0, open: 0 }
  const counting = {
    listKernelInputSnapshots: storage.listKernelInputSnapshots.bind(storage),
    readBlob: storage.readBlob.bind(storage),
    findingsRepo: storage.findingsRepo,
    getExchange: (...args: Parameters<typeof storage.getExchange>) => {
      seen.exchanges += 1
      return storage.getExchange(...args)
    },
    createKisExchangeReader: (runId: string) => {
      const reader = storage.createKisExchangeReader(runId)
      seen.readers += 1
      seen.open += 1
      return {
        read: reader.read,
        dispose: () => {
          seen.open -= 1
          reader.dispose()
        },
      }
    },
  }
  const evidence = readRunEvidence(
    { storage: counting, trace: session.graph.trace },
    s.runId,
    session.confirmedOperations,
  )
  const witness = ownWitnessRefOf(s.leads()[0]!)!
  evidence.wire()
  const pass = () => {
    const before = seen.exchanges
    const exchange = evidence.readExchange(id!)
    assert.equal(exchange?.responseBody, hit.response)
    assert.equal(seen.exchanges, before + 1, 'read when first asked')
    const snapshot = evidence.snapshotOf(witness)
    assert.ok(snapshot)
    const read = { ...seen }
    assert.equal(evidence.readExchange(id!), exchange)
    assert.equal(evidence.snapshotOf(witness), snapshot)
    assert.equal(evidence.readExchange('never-recorded'), null)
    assert.equal(evidence.snapshotOf({ kisSnapshotId: 'never-sealed' }), null)
    assert.deepEqual(seen, read, 'a repeat, or an id the run never held, reads nothing')
    return { exchange, snapshot }
  }
  const first = pass()
  evidence.release()
  assert.equal(seen.open, 0)
  evidence.wire()
  const second = pass()
  assert.notEqual(second.exchange, first.exchange, 'no body outlives the release')
  assert.notEqual(second.snapshot, first.snapshot)
  assert.deepEqual(second, first)
  evidence.release()
  assert.equal(seen.open, 0)
})

test('4. the lossless decode is picked by the same digit runs as a plain scan', t => {
  const plainScan = (v: string): boolean => {
    let run = 0
    for (const unit of v.split('')) {
      run = unit >= '0' && unit <= '9' ? run + 1 : 0
      if (run >= 16) return true
    }
    return false
  }
  const parse = t.mock.method(JSON, 'parse')
  /** Whether `text` was decoded with the reviver that keeps long integers as sent. */
  const isLossless = (text: string): boolean => {
    parse.mock.resetCalls()
    parseJsonSafe(text)
    return parse.mock.calls[0]!.arguments.length === 2
  }
  const digits = (n: number): string => '1234567890'.repeat(3).slice(0, n)
  const ARABIC_INDIC = '١'.repeat(20)
  const FULLWIDTH = '１'.repeat(20)
  const cases: [string, boolean][] = [
    ...[1, 5, 6, 15].map((n): [string, boolean] => [digits(n), false]),
    ...[16, 17, 30].map((n): [string, boolean] => [digits(n), true]),
    ['0'.repeat(16), true],
    ['9'.repeat(16), true],
    [`${digits(15)}.${digits(15)}`, false],
    [`"${digits(15)}/${digits(15)}:${digits(15)}"`, false], // `/` and `:` flank `0`-`9`
    [`"a${digits(16)}"`, true],
    [`"${digits(8)}a${digits(16)}b"`, true],
    [`"${ARABIC_INDIC}"`, false],
    [`"${FULLWIDTH}${digits(15)}"`, false],
    [`"${FULLWIDTH}${digits(16)}"`, true],
  ]
  for (const [text, expected] of cases) {
    assert.equal(plainScan(text), expected, text)
    assert.equal(isLossless(text), expected, text)
  }
  // Every placement of a run just below, at and above the length, between runs that nearly reach it.
  for (let before = 0; before < 34; before += 1)
    for (const length of [14, 15, 16, 17])
      for (const pad of ['x', `${digits(15)}x`]) {
        const text = `"${pad.repeat(2)}${'y'.repeat(before)}${digits(length)}z${digits(3)}"`
        assert.equal(isLossless(text), plainScan(text), text)
      }
})

/**
 * Rung 1 (`<5s`, `$0`, unmocked): what the host witnessed decides what a Tier 2 conviction may claim. The exchanges are
 * served by a real loopback app, and go through the production intake, verdict conversation, host gate and run close.
 *   - CLEAN: a request answered `200` that changes nothing and renders a prefilled foreign label backs no write claim;
 *   - TP: a `POST` search that leaks a foreign mint still convicts as a disclosure; an attested change, as a write;
 *   - COLLAPSE: a `GET` and a `POST` that show one mint through one cited span are one row, in a resumed close too;
 *   - TWIN: another mint, span, route (whatever its method) or actor scope keeps its own row.
 * SYNTHETIC app and capsules.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { SealedEffectSource } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  selectUnifiedReviewCandidates,
  type SealedEffectCase,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  offeredBasesOf,
  type RestrictionBasis,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { cite, CONVICTS, verdict } from './helpers/post-loop-close.ts'
import { ROTATE } from './helpers/review-lead-premise-fixture.ts'
import {
  bothRoles,
  NO_SOURCE_FACTS,
  offerOf,
  SENSOR_SAW_MUTATION,
  WIRE_ONLY,
} from './helpers/review-offer.ts'

const MINT = 'kovo_c0ffee1234567890abcdef12'
const WRITE_BASES: readonly RestrictionBasis[] = [
  'same_entity_same_operation_restricted',
  'self_privilege_elevation',
]
const READ_BASIS: RestrictionBasis = 'same_entity_read_restricted'

const record = { id: 7, label: MINT, state: 'open' }
let origin = ''
const app = createServer((req, res) => {
  req.resume().on('end', () => {
    const body = req.url === '/records/search' ? { hits: [record] } : { form: { ...record } }
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(body))
  })
})
before(async () => {
  await new Promise<void>(resolve => app.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(app.address() as AddressInfo).port}`
})
after(() => {
  app.closeAllConnections()
  app.close()
})

/** One request the member really sends, as the recorded fact of it. */
async function sent(
  exchangeId: string,
  seq: number,
  [method, path]: readonly [string, string],
  body: unknown,
  who: 'owner' | 'member' = 'member',
): Promise<KisFact> {
  const headers = { 'content-type': 'application/json' }
  const requestBody = body === null ? null : JSON.stringify(body)
  const response = await fetch(origin + path, { method, headers, body: requestBody })
  const responseBody = await response.text()
  return {
    ...{ exchangeId, seq, origin, method, path, status: response.status, requestHeaders: headers },
    ...(requestBody === null ? {} : { requestBody }),
    ...{ responseHeaders: headers, responseBody, responseJson: JSON.parse(responseBody) },
    ...{ actorPersona: who, actorTenant: who === 'owner' ? 't-a' : 't-b', actorRole: null },
    isAnonymous: false,
  }
}

const canaryOf = (value: string, ownerPersona: string, ownerTenant: string) => ({
  ...{ value, purpose: 'victim_seed' as const, ownerPersona, ownerTenant },
  ...{ mintedInExchangeId: null, mintedSeq: null },
})

async function reviewOf(
  operation: readonly [string, string],
  body: unknown,
  effects: SealedEffectSource = WIRE_ONLY,
): Promise<SealedEffectCase> {
  const owner = ['GET', '/records/7'] as const
  const snapshot: KernelInputSnapshotV1 = {
    ...exportSnapshotOf(
      [
        await sent('before', 1, owner, null, 'owner'),
        await sent('probe', 2, operation, body),
        await sent('after', 3, owner, null, 'owner'),
      ],
      'probe',
    ),
    canaries: [canaryOf(MINT, 'owner', 't-a')],
  }
  const [method, path] = operation
  const lead = {
    ...{ id: 'lead-1', origin, method, pathTemplate: path },
    ...{ operationKey: `${method} ${path}`, vulnClass: 'bola', admitClass: 'control_gap' },
    ...{ kisSnapshotId: 'kis-1', exchangeIds: [], evidence: {} },
  } as unknown as StoredVerificationLead
  const [intake] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: () => leadWitnessesOf([leadWitness(lead, snapshot)]),
      observedDenialsOf: () => [],
      ...{ effects, authority: NO_RUN_AUTHORITY, secrets: [], source: NO_SOURCE_FACTS },
      settledChoices: new Map(),
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(intake?.kind === 'review', JSON.stringify(intake))
  return intake.case
}

const convictOn = ({ premise }: SealedEffectCase, restrictionBasis: RestrictionBasis): string =>
  decodeSubmitVerdict(
    {
      violationCase: 'Production code keeps this record from the actor.',
      steelmanDefense: 'Every signed-in user may be meant to have it.',
      ...{ platformGlobalAuthority: 'none', executedBranchData: 'tenant_private_or_state_change' },
      ...{ executedBranchPolicy: 'restricted_or_bypassed', restrictionBasis },
      requirementBasis: 'executable_production_code',
      label: 'EXPLICIT_RESTRICTION_VIOLATED',
      citations: bothRoles({ path: 'src/records.js', startLine: 1, endLine: 2 }),
    },
    offerOf(DEFENSE_ATTORNEY_LABELS as LabelPermutation, premise),
  ).kind

describe('a disclosure witness backs a disclosure claim alone', () => {
  test('CLEAN: a form that renders a prefilled foreign label and changes nothing backs no write claim', async () => {
    for (const method of ['POST', 'PUT', 'PATCH']) {
      const review = await reviewOf([method, '/records/7'], { state: 'closed' })
      assert.equal(review.effect.kind, 'disclosure', method)
      assert.equal(review.premise.effectPlane, 'disclosure', method)
      for (const basis of WRITE_BASES) {
        assert.ok(!offeredBasesOf(review.premise).includes(basis), `${method} ${basis}`)
        assert.equal(convictOn(review, basis), 'fact_rejected', `${method} ${basis}`)
      }
    }
  })

  test('TP: a POST search that leaks a foreign mint is eligible and convicts as a disclosure', async () => {
    const review = await reviewOf(['POST', '/records/search'], { q: 'plan' })
    assert.equal(review.effect.kind, 'disclosure')
    assert.equal(convictOn(review, READ_BASIS), 'parsed')
  })

  test('TP: the same request convicts as a write once the change is attested', async () => {
    for (const method of ['POST', 'PATCH']) {
      const sensed = await reviewOf([method, '/records/7'], { state: 'x' }, SENSOR_SAW_MUTATION)
      assert.equal(sensed.effect.kind, 'state_delta', method)
      for (const basis of WRITE_BASES) assert.equal(convictOn(sensed, basis), 'parsed', basis)
    }
  })
})

/** The member's request is answered with the owner's mint, and no read brackets it. */
function leaking(
  method: string,
  { path = ROTATE, mint = MINT }: { readonly path?: string; readonly mint?: string } = {},
): KernelInputSnapshotV1 {
  const s = stripped()
  const { before: _before, after: _after, readbackMarker: _marker, ...claims } = s.claims
  const responseBody = JSON.stringify({ id: 'k1', label: mint })
  const probe = `prb-${method}-${path}`
  return {
    ...s,
    oracle: 'bola',
    canaries: [canaryOf(mint, 'owner_a', 'tenant-a')],
    claims: {
      ...claims,
      probe,
      transcript: (claims.transcript ?? []).map(id => (id === 'prb' ? probe : id)),
    } as KernelInputSnapshotV1['claims'],
    facts: s.facts
      .filter(f => f.exchangeId !== 'before' && f.exchangeId !== 'after')
      .map(f => (f.path === ROTATE ? { ...f, method, path } : f))
      .map(f => (f.exchangeId === 'prb' ? { ...f, exchangeId: probe, responseBody } : f)),
  }
}

/** Another exposing line than the one `CONVICTS` cites. */
const ELSEWHERE: AttorneyInvocation = verdict({
  ...(CONVICTS.kind === 'submitted' ? (CONVICTS.args as object) : {}),
  citations: [cite(2, 'unguarded_path'), cite(2, 'restriction')],
})

async function scanOf(t: TestContext, capsules: readonly KernelInputSnapshotV1[]) {
  const s = await closeScan(t)
  for (const capsule of capsules) s.seal(capsule)
  const rows = () => s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).map(r => r.leadId)
  const folded = () =>
    s.storage
      .eventsAfter(s.runId, 0)
      .flatMap(e =>
        e.kind === TIER2_JUDGED_EVENT.leadDeduplicated ? [e.detail as Record<string, unknown>] : [],
      )
  return { ...s, rows, folded }
}

describe('one mint through one cited span of one route is one root cause, whatever the method', () => {
  test('GET and POST: both are argued, one row stands, and the other names it', async t => {
    const s = await scanOf(t, [leaking('GET'), leaking('POST')])
    const { argued } = await s.close(s.open(), 'complete', async () => CONVICTS)
    assert.equal(argued.length, 2)
    const [row, ...more] = s.rows()
    assert.deepEqual(more, [])
    const [fold, ...others] = s.folded()
    assert.deepEqual(others, [])
    assert.equal(fold?.['reviewedAs'], row)
    assert.deepEqual(
      [fold?.['leadId'], row].toSorted(),
      s
        .leads()
        .map(l => l.id)
        .toSorted(),
    )
    assert.ok(!JSON.stringify(fold).includes(MINT), 'the event holds no mint')
  })

  test('a resumed close argues neither again, and folds a lead sealed later', async t => {
    const s = await scanOf(t, [leaking('GET')])
    await s.closePaused(s.open(), async () => CONVICTS)
    const standing = s.rows()
    assert.equal(standing.length, 1)
    s.seal(leaking('POST'))
    const second = await s.closePaused(s.open(), async () => CONVICTS)
    assert.equal(second.argued.length, 1)
    assert.deepEqual(s.rows(), standing)
    assert.equal(s.folded().length, 1)
    const third = await s.closePaused(s.open(), async () => CONVICTS)
    assert.deepEqual(third.argued, [])
    assert.deepEqual(s.rows(), standing)
  })

  test('TWIN: once the standing row is gone, the folded lead is argued again and still earns a row', async t => {
    const s = await scanOf(t, [leaking('GET'), leaking('POST')])
    await s.closePaused(s.open(), async () => CONVICTS)
    const [row] = s.rows()
    s.storage.client
      .prepare('DELETE FROM policy_corroborated_assessments WHERE lead_id = ?')
      .run(row!)
    const again = await s.closePaused(s.open(), async () => CONVICTS)
    assert.equal(again.argued.length, 2)
    assert.equal(s.rows().length, 1)
  })

  for (const [what, other, answer] of [
    ['another mint', leaking('POST', { mint: 'kovo_beef00112233445566778899' }), CONVICTS],
    ['another span', leaking('POST'), ELSEWHERE],
    ['another operation of one method', leaking('GET', { path: `${ROTATE}/all` }), CONVICTS],
    ['another method on a nested route', leaking('POST', { path: `${ROTATE}/all` }), CONVICTS],
    [
      'another method on a sibling route',
      leaking('POST', { path: ROTATE.replace(/[^/]+$/, 'export') }),
      CONVICTS,
    ],
    [
      'the same-tenant role question beside the cross-tenant one',
      { ...leaking('POST'), oracle: 'intra_tenant_rbac' },
      CONVICTS,
    ],
  ] as const)
    test(`TWIN: ${what} keeps its own row`, async t => {
      const s = await scanOf(t, [leaking('GET'), other])
      const first = (): string | undefined =>
        s.leads().find(l => l.method === 'GET' && !l.operationKey.includes('/all'))?.id
      const { argued } = await s.close(s.open(), 'complete', async ({ leadId }) =>
        leadId === first() ? CONVICTS : answer,
      )
      assert.equal(new Set(argued).size, 2)
      assert.equal(s.rows().length, 2)
      assert.deepEqual(s.folded(), [])
    })
})

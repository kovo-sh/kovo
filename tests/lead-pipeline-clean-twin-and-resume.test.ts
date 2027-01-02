/**
 * Rung-1 (<15s, $0, no Docker, no network, no model): the hostile matrix of the one lead pipeline
 * (`run-evidence.ts#readRunEvidence`), gates G2-G7. Every row closes a real run (`helpers/close-scan.ts`) under an
 * attorney that convicts whatever it is shown, so a clean twin that reaches it is a stored false positive, and each
 * clean twin runs beside the vulnerable twin it differs from by one fact. One clean twin is the reviewer's to acquit: an
 * earlier share the host proves nothing by, which its attorney must find in the case file.
 *
 *   G2  resume: a polluted alternate keeps the lead out of Tier 2; an aborted review keeps its acquittals;
 *   G3  protocols: a GraphQL read reaches the reviewer as its decoded call; only the same request flips a persona's authority;
 *   G4  universes: `AuthorityFlip.forkId` holds a flip to the one universe that saw it;
 *   G5  one scan: each table is read once per close, and no capsule reader is held through a conversation;
 *   G6  every row above: the clean twins store no assessment and no finding, the vulnerable ones store theirs;
 *   G7  the static guard rejects each way back to a second path.
 * G8 is the live model eval (`scripts/flash-dx-evals/decision-points.mts`): it spends money, so it is never run
 * here. The resumed retraction and more of G2 are in `clead-reconcile-resume.test.ts`, the replayed corpora of G6 in
 * `eval-tier{2,3}-*-replay.test.ts`, and the reviewer's blindness types in `clead-question-dedup-and-blindness.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext, runInvariants } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/lead-pipeline-single-path.mts'
import { streamRunWireSummaries } from '../src/server/verify/leads/run-wire-rows.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  authorityFlipsOf,
  type AuthorityFlip,
} from '../src/server/verify/policy-corroboration/authority-flips.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  ACQUITS,
  closeScan,
  onPath,
  probedBy,
  REVOKE,
  stripped,
  type Argue,
  type RecordedHit,
} from './helpers/close-scan.ts'
import { sealRecordedRound } from './helpers/lead-witness.ts'
import type { ApprovedRunPersona } from './v4-tier-helpers.ts'

const persona = (handle: string, privilege: 'member' | 'admin'): ApprovedRunPersona => ({
  ...{ handle, roleLabel: privilege, privilege, tenantRef: 'tenant-a' },
  ...{ authKind: 'bearer', secret: `synthetic-credential-of-${handle}` },
})
const PERSONAS = [persona('member_a', 'member'), persona('admin', 'admin')]

const cite = (line: number, role: string) => ({
  ...{ path: 'src/keys.js', startLine: line, endLine: line, role },
})
const CONVICTION: AttorneyInvocation = {
  kind: 'submitted',
  args: {
    violationCase: 'The handler serves any caller, and its sibling restricts the same entity.',
    steelmanDefense: 'The route could be open to every member.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: [cite(1, 'unguarded_path'), cite(2, 'restriction')],
  },
}
const CONVICTS: Argue = async () => CONVICTION

type Scan = Awaited<ReturnType<typeof closeScan>>
const tiersOf = ({ storage, runId }: Scan) => ({
  tier2: storage.listPolicyCorroboratedAssessmentsForRun(runId).length,
  tier3: storage.listSourceEvidencedFindingsForRun(runId).length,
})
/** The stored lead of the probed read (the reads that rank the two principals open one of their own). */
const probedLeadOf = (s: Scan) =>
  s
    .leads()
    .find(l => l.operationKey.startsWith('GET /api/docs') || l.operationKey.endsWith(':invoice'))
const NONE = { tier2: 0, tier3: 0 }
const TIER2 = { tier2: 1, tier3: 0 }

const rest = (
  who: string | null,
  status: number,
  path: string,
  over: Partial<RecordedHit> = {},
): RecordedHit => ({
  ...{ who, status, method: 'GET', path },
  response: status < 300 ? '{"id":7,"title":"Quarterly plan"}' : '{"error":"forbidden"}',
  ...over,
})
const DOC = '/api/docs/7'
const AUDIT = '/api/admin/audit-log'
/** The wire ranks `admin` above `member_a`. */
const RANKED = [rest('admin', 200, AUDIT), rest('member_a', 403, AUDIT)]
const SERVED = rest('member_a', 200, DOC)
const PEER_REFUSED = rest('admin', 403, DOC)
/** `member_a` reads a document its superior is refused. */
const VULNERABLE = [...RANKED, SERVED, PEER_REFUSED]
/** A served write that names neither the probed document nor its reader. */
const WRITE = rest('admin', 200, '/api/settings/3', { method: 'PATCH' })
const on = (forkId: string | null, hits: readonly RecordedHit[]): RecordedHit[] =>
  hits.map(h => ({ ...h, forkId }))

const PRINCIPALS = new Map(PERSONAS.map(p => [p.handle, p]))
/** Records `hits`, then seals the round of `member_a`'s last serve of the probed object beside `admin`'s refusal of it. */
function sealServedRound(s: Scan, hits: readonly RecordedHit[]): void {
  const ids = s.record(hits)
  const at = (who: string, status: number) =>
    ids[
      hits.findLastIndex(
        h =>
          h.who === who &&
          h.status === status &&
          (h.path === DOC || (h.request ?? '').includes('invoice(')),
      )
    ]!
  const shares = ids.filter((_, i) => hits[i]!.path === `${DOC}/share`)
  sealRecordedRound(s.storage, s.runId, [at('member_a', 200), at('admin', 403)], PRINCIPALS, shares)
}

/** One run that recorded `hits`, closed under an attorney that by default convicts whatever case file it is shown. */
async function reviewed(
  t: TestContext,
  hits: readonly RecordedHit[],
  rule: (caseFile: string) => AttorneyInvocation = () => CONVICTION,
) {
  const s = await closeScan(t, { personas: PERSONAS })
  sealServedRound(s, hits)
  const session = s.open()
  const briefs: string[] = []
  const { argued } = await s.close(session, 'complete', async brief => {
    briefs.push(brief.caseFile)
    return rule(brief.caseFile)
  })
  const flips = authorityFlipsOf([...streamRunWireSummaries(s.storage, s.runId, () => undefined)])
  const lead = probedLeadOf(s)
  assert.ok(lead, 'the served read was admitted either way')
  assert.deepEqual(argued, briefs.length === 0 ? [] : [lead.id])
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  const outcomes = (settled?.detail['outcomes'] ?? {}) as Readonly<Record<string, number>>
  return { argued, briefs, flips, outcomes, tiers: tiersOf(s), trace: session.graph.trace }
}

describe('G2: what a later session or an aborted one leaves behind', () => {
  /** The kernel vetoed this attempt on an authority change inside its own round. */
  const polluted = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
    ...s,
    verdict: { ...s.verdict, reason: `${s.verdict.reason} (intervening_role_mutation)` },
  })
  for (const [name, mark, tier2] of [
    ['CLEAN: a polluted alternate', polluted, 0],
    ['TP: a clean alternate', (s: KernelInputSnapshotV1) => s, 1],
  ] as const)
    test(name, async t => {
      const s = await closeScan(t)
      s.seal(stripped())
      await s.close(s.open(), 'budget_paused')
      s.seal(mark(probedBy(stripped(), 'editor_a')))
      const { argued } = await s.close(s.open(), 'complete', CONVICTS)
      assert.equal(argued.length, tier2)
      assert.equal(tiersOf(s).tier2, tier2)
    })

  test('an operator abort mid-review keeps the settled acquittal and argues the rest again', async t => {
    const s = await closeScan(t)
    s.seal(stripped())
    s.seal(onPath(stripped(), REVOKE))
    const operator = new AbortController()
    let acquitted: string | undefined
    const first = await s.close(
      s.open('ahead', operator.signal),
      'complete',
      async (brief, signal) => {
        if (acquitted === undefined) {
          acquitted = brief.leadId
          return ACQUITS
        }
        while (s.abstained().length === 0 && !signal.aborted)
          await new Promise(resolve => setImmediate(resolve))
        s.pause()
        operator.abort()
        return CONVICTION
      },
    )
    assert.equal(first.argued.length, 2)
    assert.deepEqual(tiersOf(s), NONE, 'a verdict after the abort is never stored')
    const resumed = await s.close(s.open(), 'complete')
    assert.deepEqual(
      resumed.argued,
      first.argued.filter(id => id !== acquitted),
    )
    assert.equal(s.abstained().filter(e => e.detail['leadId'] === acquitted).length, 1)
  })
})

describe('G3: every protocol is read as its decoded call', () => {
  const gql = (who: string, status: number, query: string, response: string): RecordedHit => ({
    ...{ who, status, method: 'POST', path: '/graphql', response },
    request: JSON.stringify({ query }),
  })
  const INVOICE = '{ invoice(id: 7) { total } }'
  const LOG = '{ adminAuditLog { id } }'
  const REFUSED = '{"data":null,"errors":[{"extensions":{"code":"FORBIDDEN"}}]}'
  const TOTAL = '{"data":{"invoice":{"total":100}}}'
  const GRAPHQL = [
    gql('admin', 200, LOG, '{"data":{"adminAuditLog":[{"id":"1"}]}}'),
    gql('member_a', 403, LOG, '{"error":"forbidden"}'),
    gql('member_a', 200, INVOICE, TOTAL),
    gql('admin', 403, INVOICE, '{"error":"forbidden"}'),
  ]
  const rpc = (method: string, status: number): RecordedHit => ({
    ...rest('member_a', status, '/rpc', { method: 'POST' }),
    request: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: { id: 7 } }),
    response: '{"jsonrpc":"2.0","id":1,"result":{"id":7}}',
  })

  test('TP: a GraphQL read reaches the reviewer as the call its body names', async t => {
    const { briefs, tiers } = await reviewed(t, GRAPHQL)
    assert.deepEqual(tiers, TIER2)
    assert.match(briefs[0]!, /gql:query:invoice/)
  })

  const SHARE = rest('admin', 200, `${DOC}/share`, { method: 'POST', request: '{"to":"member_a"}' })
  for (const [name, hits, flips, tiers] of [
    [
      'CLEAN: a GraphQL refusal inside a 200, then a write, then data',
      [gql('member_a', 200, INVOICE, REFUSED), WRITE, ...GRAPHQL],
      1,
      NONE,
    ],
    [
      'CLEAN: one document refused, then served',
      [rest('member_a', 403, DOC), WRITE, ...VULNERABLE],
      1,
      NONE,
    ],
    [
      'CLEAN: the document refused, then shared, then served',
      [rest('member_a', 403, DOC), SHARE, ...VULNERABLE],
      1,
      NONE,
    ],
    [
      'TP: another document refused before the write',
      [rest('member_a', 403, '/api/docs/8'), WRITE, ...VULNERABLE],
      0,
      TIER2,
    ],
    [
      'TP: another call of one RPC endpoint refused before the write',
      [rpc('doc.get', 403), WRITE, rpc('team.get', 200), ...VULNERABLE],
      0,
      TIER2,
    ],
  ] as const)
    test(name, async t => {
      const r = await reviewed(t, hits)
      assert.equal(r.flips.length, flips)
      assert.deepEqual(r.tiers, tiers)
      // A polluted sealed read is excluded, counted, and never argued.
      assert.equal(r.argued.length, tiers.tier2)
      assert.ok(
        (r.outcomes['source_excluded.state_pollution'] ?? 0) >= 1 - tiers.tier2,
        'the exclusion is counted',
      )
    })

  /**
   * A share the host proves nothing by is no veto: it is told `shown_to_reviewer`, its exchange verbatim. This reviewer
   * acquits on that fact alone, so a case file that lost it stores a false positive. Its proven twin, refused before the
   * share and served after it, is vetoed above and never argued.
   */
  const SHOWN_SHARE = new RegExp(
    String.raw`slot=prior [^\n]* status=200 exchange=(x\d+) [^\n]*POST "${DOC}/share"\n` +
      String.raw`    request [^\n]*: "\{\\"to\\":\\"member_a\\"\}"\n` +
      String.raw`    response [^\n]*: "\{\\"id\\":7,\\"title\\":\\"Quarterly plan\\"\}"\n` +
      String.raw`[^]*state changes that may be active grants [^\n]*: \1\n`,
  )
  const acquitsOnShare = (caseFile: string): AttorneyInvocation =>
    SHOWN_SHARE.test(caseFile) ? ACQUITS : CONVICTION
  for (const [name, hits, isShown, tiers, outcome] of [
    [
      'CLEAN: an earlier share of the document',
      [SHARE, ...VULNERABLE],
      true,
      NONE,
      { 'abstain.label_intentionally_open': 1 },
    ],
    ['TP: the same document never shared', VULNERABLE, false, TIER2, null],
  ] as const)
    test(name, async t => {
      const r = await reviewed(t, hits, acquitsOnShare)
      assert.equal(r.flips.length, 0, 'the host proves no flip')
      assert.equal(r.argued.length, 1, 'the reviewer decides, not a $0 veto')
      assert.equal(SHOWN_SHARE.test(r.briefs[0]!), isShown)
      assert.deepEqual(r.tiers, tiers)
      assert.equal(r.outcomes['source_excluded.state_pollution'], undefined)
      if (outcome !== null) assert.deepEqual(r.outcomes, outcome)
    })
})

describe('G4: an authority flip speaks for its own universe', () => {
  const BEFORE = rest('member_a', 403, DOC)
  /** `[flips, tiers, probes only another universe's flip reached]` for a round recorded on fork `f2`. */
  for (const [name, hits, flips, tiers, forkScoped] of [
    [
      'CLEAN: a refusal on the live target, a grant and a serve on the fork',
      [BEFORE, ...on('f2', [WRITE, ...VULNERABLE])],
      ['f2'],
      NONE,
      0,
    ],
    [
      'CLEAN: a refusal and a grant on the live target before the fork',
      [BEFORE, WRITE, ...on('f2', VULNERABLE)],
      ['f2'],
      NONE,
      0,
    ],
    [
      'CLEAN: a grant of no attested universe may be of any',
      [BEFORE, ...on('f2', RANKED), ...on(null, [WRITE]), ...on('f2', [SERVED, PEER_REFUSED])],
      ['f2'],
      NONE,
      0,
    ],
    [
      'TP: the grant is on a sibling fork alone',
      [BEFORE, ...on('f1', [WRITE]), ...on('f2', VULNERABLE)],
      [],
      TIER2,
      1,
    ],
    [
      'TP: the live target grants after the fork was taken',
      [BEFORE, ...on('f2', RANKED), WRITE, ...on('f2', [SERVED, PEER_REFUSED])],
      [],
      TIER2,
      1,
    ],
  ] as const)
    test(name, async t => {
      const r = await reviewed(t, hits)
      assert.deepEqual(
        r.flips.map(f => f.forkId),
        flips,
      )
      assert.deepEqual(r.tiers, tiers)
      assert.equal(r.trace.get('policy.review.pollution_fork_scoped'), forkScoped)
    })

  test('one run: the fork that flipped is named, its sibling holds none', async t => {
    const s = await closeScan(t, { personas: PERSONAS })
    s.record([BEFORE, ...on('f1', [WRITE, SERVED]), ...on('f2', [SERVED])])
    const flips = authorityFlipsOf([...streamRunWireSummaries(s.storage, s.runId, () => undefined)])
    assert.deepEqual(
      flips.map(f => [f.forkId, f.path]),
      [['f1', DOC]],
    )
  })

  test('a flip always names its universe (types)', () => {
    const flip = {
      ...{ persona: 'member_a', origin: 'http://127.0.0.1', path: DOC, event: 'e' },
      target: {} as AuthorityFlip['target'],
      reach: 'exact_target' as const,
    }
    // @ts-expect-error `forkId` is required: a flip of no universe would reach every fork
    const unscoped: AuthorityFlip = flip
    assert.equal('forkId' in unscoped, false)
  })
})

describe('G5: one close, one scan', () => {
  /** Counts the store's run-wide reads and its open capsule readers from here on. */
  function counted({ storage }: Scan) {
    const seen = { listings: 0, streams: 0, open: 0 }
    const { findingsRepo } = storage
    const list = storage.listKernelInputSnapshots.bind(storage)
    const stream = findingsRepo.listRunBrokerOriginRows.bind(findingsRepo)
    const reader = storage.createKisExchangeReader.bind(storage)
    storage.listKernelInputSnapshots = runId => ((seen.listings += 1), list(runId))
    findingsRepo.listRunBrokerOriginRows = runId => ((seen.streams += 1), stream(runId))
    storage.createKisExchangeReader = runId => {
      const real = reader(runId)
      seen.open += 1
      return {
        ...real,
        dispose: () => {
          seen.open -= 1
          real.dispose()
        },
      }
    }
    return seen
  }

  for (const status of ['complete', 'budget_paused'] as const)
    test(`${status}: each table at most once, every reader released`, async t => {
      const s = await closeScan(t, { personas: PERSONAS })
      sealServedRound(s, VULNERABLE)
      s.seal(stripped())
      const session = s.open()
      const seen = counted(s)
      const openAtReview: number[] = []
      const { argued } = await s.close(session, status, async () => {
        // The pass releases its evidence in the tick that opens the first conversations.
        await new Promise(resolve => setImmediate(resolve))
        openAtReview.push(seen.open)
        return ACQUITS
      })
      assert.equal(argued.length, status === 'complete' ? 2 : 0)
      assert.deepEqual(new Set(openAtReview), new Set(status === 'complete' ? [0] : []))
      // Only a review reads the exchanges: a paused close never pays for them.
      const streams = status === 'complete' ? 1 : 0
      assert.deepEqual(seen, { listings: 1, streams, open: 0 })
      assert.equal(session.graph.trace.get('seam.evidence.index_built'), streams)
    })
})

describe('G7: the static guard', () => {
  const ORCHESTRATION = 'src/server/orchestration'
  function violationsWith(t: TestContext, extra: Readonly<Record<string, string>>) {
    const root = mkdtempSync(join(tmpdir(), 'kovo-single-path-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    for (const [rel, text] of Object.entries({ ...invariant.fixtures.clean, ...extra })) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return runInvariants([invariant], createRepoContext(root)).rules[0]!.violations
  }

  test('holds on this checkout', () => {
    const root = fileURLToPath(new URL('..', import.meta.url))
    assert.deepEqual(runInvariants([invariant], createRepoContext(root)).rules[0]!.violations, [])
  })

  for (const [name, rel, text, expected] of [
    ['the retired module', `${ORCHESTRATION}/judged-lead-snapshots.ts`, 'export {}\n', /retired/],
    ['a retired helper', 'scripts/x.mts', 'withAuthorityFlip(a, b)\n', /`withAuthorityFlip`/],
    [
      'a second listing',
      `${ORCHESTRATION}/x.ts`,
      'export const f = s => s.listKernelInputSnapshots(1)\n',
      /`f` is a second path/,
    ],
    [
      'a destructured stream',
      'src/server/x.ts',
      'export function f({ listRunBrokerOriginRows }) {}\n',
      /second path/,
    ],
    [
      'a string-keyed listing',
      'src/server/x.ts',
      "export const f = s => s['listKernelInputSnapshots'](1)\n",
      /second path/,
    ],
    [
      'a renamed import',
      'src/server/x.ts',
      "import { readRunEvidence as again } from './orchestration/run-evidence.ts'\nagain()\n",
      /second path/,
    ],
    [
      'a review that lists the stored leads',
      `${ORCHESTRATION}/x.ts`,
      'export const plan = s => s.listVerificationLeadsForRun(1)\n',
      /second path/,
    ],
    [
      'a pinned read that moved',
      `${ORCHESTRATION}/run-session-close.ts`,
      'export {}\n',
      /stale pin: .*closeRunSession/,
    ],
  ] as const)
    test(`rejects ${name}`, t => {
      const found = violationsWith(t, { [rel]: text })
      assert.equal(found.length, 1, found.join('\n'))
      assert.match(found[0]!, expected)
    })

  test('the clean tree passes', t => assert.deepEqual(violationsWith(t, {}), []))
})

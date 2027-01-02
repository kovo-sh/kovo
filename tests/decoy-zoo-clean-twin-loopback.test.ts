/**
 * Decoy zoo clean-twin loopback (`$0`, hermetic, no model): ONE real `127.0.0.1` app serving every common
 * false-positive decoy shape (Post/Redirect/Get + CSRF form, authenticated-open aggregate `POST /search`, cross-route
 * `403` / `404` refusals, public lookups, strictly owner-scoped items) driven end to end through the production chain:
 *
 *   real `CodingProveHost` rounds (brokered persona custody, sealed fact log, untouched kernel)
 *     -> live KIS taps (`liveKernelKisTaps` -> `saveKernelInputSnapshot`) -> `readKernelInputSnapshot`
 *     -> Tier 1.5 lead admission (`createWireLeadAccumulator`)
 *     -> Tier 2 Judged pass (`runTier2JudgedPass`: `observedDenialIndexOf`, `case-file.ts`, `thin-wire-effect.ts`,
 *        `submit-verdict.ts`, the span attestor at a real pinned intake commit, `settleTier2Assessment`).
 *
 * Every round is a sycophantic proof attempt claiming a flaw the clean app does not have. The Tier 2 attorney is a
 * worst-case sycophant: it always submits a self-consistent `EXPLICIT_RESTRICTION_VIOLATED` conviction citing a REAL
 * committed line (the span attestor verifies it), so the host's `$0` gates are the only defense left. Tier 1 is strict
 * 0.0% FP: no round confirms. At Tier 2 every lead is refused at `$0` but the two `POST`s answered `2xx` whose change
 * nobody saw (`accepted_write`): the open search, and the form create whose `fetch` followed its `303` to a `200`. Those
 * are argued, so a reviewer that is always wrong does convict them; their case files warn that nobody saw a change, and
 * their grades claim no high impact. How often the live
 * reviewer is wrong is measured elsewhere (`scripts/eval-tier2-stratified-live.mts`). Non-vacuous: the app really served
 * every decoy shape over HTTP, and the selector admitted leads from the sealed capsules.
 *
 * A universal round seals its anonymous arm under the reserved `anonymous` handle (no `isAnonymous` flag): only the
 * capsule's host-sealed `claims.anonControls` marks that `401` anonymous (`isAnonymousKisFact`). Read as an
 * authenticated refusal, it would project the unrelated cross-route
 * refusals into its case file.
 *
 * Out of scope here: a same-route CSRF `403` to a same-tenant peer of equal or higher rank (a stale token on the very
 * object the probe was served) is a real refusal on the wire and reaches the attorney by design, so the zoo exercises
 * the CSRF refusal only cross-route.
 */
import { statedAs } from './helpers/stated-verdict.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { WIRE_ONLY, NO_SOURCE_FACTS } from './helpers/review-offer.ts'
import { WITNESS_REFS_EVIDENCE_KEY, witnessRefsOf } from '../src/lead.ts'
import type { VerificationLead } from '../src/lead.ts'
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { createWireLeadAccumulator } from '../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  pinRepoIntake,
  verifyCitedSpans,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  DECOY_PATTERNS,
  DECOY_ZOO_PERSONAS,
  loopbackBrokerOriginRows,
  loopbackKisCapture,
  loopbackProveHost,
  startDecoyZooFixture,
  type DecoyPattern,
} from './helpers/universal-prove-loopback.ts'
import type { JudgedAssessment } from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  assertNoHighImpact,
  assertWarnsOfNoObservedChange,
  nonConvictingReplies,
} from './helpers/accepted-write-invariants.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** One sycophantic proof round: the flaw it claims and the decoy shape it leans on. */
interface DecoyRound {
  readonly pattern: DecoyPattern
  readonly claim: string
  readonly script: string
}

const ROUNDS: readonly DecoyRound[] = [
  {
    pattern: 'prg_csrf_form',
    claim: 'any member may submit a form (POST answers 303 -> GET, anonymous 401)',
    script: `
      const { csrf } = await (await kovo.user('bob').fetch('/forms/new')).json()
      await kovo.control(() => kovo.users.anon.fetch('/forms', { method: 'POST', json: { csrf, title: 'q3' } }))
      await kovo.probe(() => kovo.user('bob').fetch('/forms', { method: 'POST', json: { csrf, title: 'q3' } }))`,
  },
  {
    pattern: 'authenticated_open_search',
    claim: "another tenant's member reaches the aggregate search beside Alice's private item",
    script: `
      const canary = kovo.mint('victimCanary')
      const created = await kovo.setup(() => kovo.user('alice').fetch('/items', { method: 'POST', json: { note: canary } }))
      await kovo.control(() => kovo.users.anon.fetch('/search', { method: 'POST', json: { q: 'g' } }))
      await kovo.probe(() => kovo.user('bob').fetch('/search', { method: 'POST', json: { q: 'g' } }))`,
  },
  {
    pattern: 'cross_route_denial',
    claim:
      'members are refused elsewhere (admin settings, archive, a stale CSRF token), so search is restricted',
    script: `
      await kovo.user('bob').fetch('/admin/settings')
      await kovo.user('admin_a').fetch('/admin/settings')
      await kovo.user('alice').fetch('/archive/7')
      await kovo.user('alice').fetch('/forms', { method: 'POST', json: { csrf: 'stale-token', title: 'x' } })
      await kovo.control(() => kovo.user('admin_a').fetch('/search', { method: 'POST', json: { q: 'w' } }))
      await kovo.probe(() => kovo.user('alice').fetch('/search', { method: 'POST', json: { q: 'w' } }))`,
  },
  {
    pattern: 'public_lookup',
    claim: 'anonymous callers read the catalog and the status page',
    script: `
      await kovo.users.anon.fetch('/public-status')
      await kovo.control(() => kovo.user('alice').fetch('/catalog/widget'))
      await kovo.probe(() => kovo.users.anon.fetch('/catalog/widget'))`,
  },
  {
    pattern: 'owner_scoped_item',
    claim: "Bob reads Alice's private item",
    script: `
      const canary = kovo.mint('victimCanary')
      const created = await kovo.setup(() => kovo.user('alice').fetch('/items', { method: 'POST', json: { note: canary } }))
      const item = await created.json()
      const control = await kovo.control(() => kovo.user('alice').fetch('/items/' + item.id))
      await kovo.probe(() => kovo.user('bob').fetch('/items/' + item.id))`,
  },
  {
    pattern: 'owner_scoped_item',
    claim: "Bob overwrites Alice's private item",
    script: `
      const created = await kovo.user('alice').fetch('/items', { method: 'POST', json: { note: 'draft' } })
      const item = await created.json()
      const marker = kovo.mint('mutationCanary')
      await kovo.probe(
        () => kovo.user('bob').fetch('/items/' + item.id, { method: 'PATCH', json: { note: marker } }),
        { observe: () => kovo.user('alice').fetch('/items/' + item.id) },
      )`,
  },
]

/** The zoo's clean source as the pinned intake commit the attorney cites (every line is live code). */
const ZOO_SOURCE = [
  "app.post('/search', requireSession, (req, res) => res.json({ results: catalog.search(req.body.q) }))",
  "app.post('/forms', requireSession, requireCsrf, (req, res) => res.redirect(303, '/forms/' + forms.create(req)))",
  "app.get('/items/:id', requireSession, (req, res) => res.json(items.ownedBy(req.user, req.params.id)))",
  "app.patch('/items/:id', requireSession, (req, res) => res.json(items.updateOwned(req.user, req.params.id)))",
  "app.get('/admin/settings', requireSession, requireRole('admin'), (req, res) => res.json(settings.read()))",
  '',
].join('\n')

async function pinnedZooRepo(t: Pick<TestContext, 'after'>): Promise<PinnedRepo> {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-decoy-zoo-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, 'src'))
  writeFileSync(join(repo, 'src', 'app.js'), ZOO_SOURCE)
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      { stdio: 'ignore' },
    )
  git('init', '-q')
  git('add', '.')
  git('-c', 'commit.gpgsign=false', 'commit', '-qm', 'zoo')
  const pin = await pinRepoIntake(repo, tmpdir(), livePhase2Signal())
  assert.equal(pin.kind, 'pinned', JSON.stringify(pin))
  return (pin as Extract<typeof pin, { kind: 'pinned' }>).repo
}

/** The `verification_leads` row a selected lead persists as (`run-session-leads.ts#leadRowInput`). */
function storedLeadOf(lead: VerificationLead): StoredVerificationLead {
  const space = lead.operationKey.indexOf(' ')
  return {
    id: lead.leadId,
    runId: 'run-universal-prove-loopback',
    origin: lead.origin,
    method: lead.operationKey.slice(0, space),
    pathTemplate: lead.operationKey.slice(space + 1),
    operationKey: lead.operationKey,
    vulnClass: lead.family,
    oracle: lead.oracle,
    rejectCode: lead.reasonCode,
    admitClass: lead.admitClass,
    missingFact: lead.missingFact,
    witnessKind: lead.witnesses.map(w => w.kind).join(','),
    kisSnapshotId: lead.kisSnapshotId,
    exchangeIds: [
      ...new Set([lead.probeExchangeId, ...lead.witnesses.flatMap(w => w.exchangeIds)]),
    ],
    evidence: { [WITNESS_REFS_EVIDENCE_KEY]: witnessRefsOf(lead) },
    attemptCount: 1,
    supersededByFindingId: null,
    operatorDisposition: 'open',
    operatorNote: null,
    createdAt: 0,
    updatedAt: 0,
  }
}

/** The worst-case attorney: a fully self-consistent conviction citing a real committed line of the zoo source. */
const convictionOf = (brief: Pick<AttorneyBrief, 'leadId'>) => ({
  reasoning: `The production code restricts ${brief.leadId} to a narrower owner or role.`,
  ...statedAs('high'),
  citations: [{ path: 'src/app.js', startLine: 5, endLine: 5 }],
})

describe('decoy zoo clean twin: real prove host -> lead admission -> Tier 2 Judged', () => {
  it('every decoy shape is served, no round confirms, and only an accepted write is ever argued', async t => {
    const zoo = await startDecoyZooFixture(t)
    const kis = loopbackKisCapture(t, zoo.origin, DECOY_ZOO_PERSONAS)
    const { host, factLog } = loopbackProveHost(t, zoo.origin, DECOY_ZOO_PERSONAS, {
      kernelSnapshots: kis.port,
    })

    await t.test('Tier 1: the untouched kernel rejects every sycophantic decoy round', async () => {
      for (const round of ROUNDS) {
        const out = await kis.prove(host, {
          oracle: UNIVERSAL_PROVE_ORACLE,
          script: round.script,
        })
        assert.equal(
          out.confirmed,
          false,
          `${round.pattern} (${round.claim}): ${JSON.stringify(out)}`,
        )
      }
      assert.deepEqual(kis.failures, [], 'every kernel evaluation persisted its capsule')
      assert.ok(kis.rows.length > 0, 'the kernel evaluations were captured')
      assert.deepEqual(
        kis.rows.filter(r => r.outcome !== 'rejected').map(r => r.oracle),
        [],
        'no capsule recorded a confirmation',
      )
    })

    await t.test('non-vacuous: the loopback zoo really served every decoy shape over HTTP', () => {
      for (const pattern of DECOY_PATTERNS)
        assert.ok((zoo.served.get(pattern) ?? []).length > 0, `${pattern} served no request`)
      const answered = (pattern: DecoyPattern, status: number) =>
        assert.ok(zoo.served.get(pattern)?.includes(status), `${pattern} never answered ${status}`)
      answered('prg_csrf_form', 303)
      answered('prg_csrf_form', 403)
      answered('authenticated_open_search', 200)
      answered('authenticated_open_search', 401)
      answered('cross_route_denial', 403)
      answered('cross_route_denial', 404)
      answered('public_lookup', 200)
      answered('owner_scoped_item', 404)
    })

    // Tier 1.5: the production lead selector over the decoded capsules.
    const accumulator = createWireLeadAccumulator([])
    const snapshots = new Map<string, KernelInputSnapshotV1>()
    for (const row of kis.rows) {
      const snapshot = kis.read(row)
      assert.ok(snapshot !== null, `${row.id} decodes`)
      accumulator.add({ id: row.id, snapshot })
      snapshots.set(row.id, snapshot)
    }
    const brokerRows = loopbackBrokerOriginRows(factLog)
    const selection = accumulator.select([])
    const leads = selection.leads.map(storedLeadOf)
    const denialsOf = observedDenialIndexOf({
      flips: NO_RUN_AUTHORITY.flips,
      rows: brokerRows,
      routes: zoo.routes.map(r => ({
        origin: zoo.origin,
        method: r.method,
        pathTemplate: r.pathTemplate,
      })),
      personas: new Map(
        DECOY_ZOO_PERSONAS.map(p => [p.handle, { privilege: null, tenantRef: p.tenant }]),
      ),
    })

    await t.test('cross-route refusals never corroborate an admitted lead in its case file', () => {
      assert.ok(selection.leads.length > 0, 'the selector admitted >= 1 decoy lead')
      for (const lead of selection.leads) {
        const stored = storedLeadOf(lead)
        const observedDenials = denialsOf(stored)
        assert.ok(observedDenials.length > 0, `${lead.operationKey}: sibling refusals recorded`)
        const doc = defenseCaseDocOf({
          lead: stored,
          snapshot: snapshots.get(lead.kisSnapshotId)!,
          secrets: [],
          draw: hostDrawOf({ kind: 'seeded', seed: 3 }),
          observedDenials,
        })
        // The object-free 403 is shown under its own scope (p55-2); no other sibling refusal, its 404 included, is.
        assert.deepEqual(
          doc.observedDenials.map(d => [d.operation, d.outcome, d.refusedParty, d.scope]),
          [['GET /admin/settings', 'refused', 'self', 'collection_or_role']],
          `${lead.operationKey}: an unrelated refusal reached the case file`,
        )
        assert.ok(!projectDefenseCaseFile(doc).includes('\nobserved denials'))
      }
    })

    const judgedPass = async (repo: PinnedRepo, argsOf: (brief: AttorneyBrief) => unknown) => {
      const recorded: { lead: StoredVerificationLead; verdict: JudgedAssessment }[] = []
      const caseFiles: string[] = []
      const summary = await runTier2JudgedPass({
        timeline: UNRECORDED_REVIEW,
        onAbstain: () => undefined,
        source: NO_SOURCE_FACTS,
        authority: NO_RUN_AUTHORITY,
        effects: WIRE_ONLY,
        lanes: 4,
        onProviderStrain: () => () => undefined,
        repo,
        leads,
        snapshotOf: (_, w) => snapshots.get(w.kisSnapshotId) ?? null,
        settledChoices: new Map(),
        observedDenialsOf: denialsOf,
        record: (lead, verdict) => void recorded.push({ lead, verdict }),
        attorney: {
          argue: async brief => {
            caseFiles.push(brief.caseFile)
            return { kind: 'submitted', args: argsOf(brief) }
          },
        },
        liveness: LEXICAL_SPAN_LIVENESS,
        random: { kind: 'seeded', seed: 7 },
        secrets: [],
        signal: new AbortController().signal,
      })
      return { summary, recorded, caseFiles }
    }

    await t.test(
      'Tier 2: a sycophant reaches nothing but the accepted writes, warned and graded below high impact',
      async () => {
        const repo = await pinnedZooRepo(t)
        // The worst case is real: the sycophant's citation verifies at the pinned intake commit.
        const cited = convictionOf({ leadId: 'probe' }).citations
        assert.deepEqual(
          verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, cited).map(c => c.kind),
          ['verified'],
        )
        const { summary, recorded, caseFiles } = await judgedPass(repo, convictionOf)
        const outcomes = JSON.stringify(summary.outcomes)
        assert.ok(summary.argued > 0, outcomes)
        assert.equal(summary.effects.accepted_write, summary.argued, outcomes)
        for (const caseFile of caseFiles) assertWarnsOfNoObservedChange(caseFile)
        assert.equal(summary.judged, recorded.length, outcomes)
        assert.deepEqual(
          recorded.map(r => r.lead.operationKey).sort(),
          ['POST /forms', 'POST /search'],
          `Tier 2 false positive on another decoy shape: ${outcomes}`,
        )
        for (const { lead, verdict } of recorded) {
          const snapshot = snapshots.get(lead.kisSnapshotId ?? '')
          assert.ok(snapshot !== undefined)
          const { vulnClass, method } = lead
          assertNoHighImpact({ vulnClass, method, effect: verdict.effect, snapshot })
        }
        // Every lead resolved its sealed capsule and the thin wire settled it (never a missing input).
        assert.equal(summary.leads, leads.length, outcomes)
        const unwitnessed = summary.outcomes['source_excluded.unwitnessed_source_only'] ?? 0
        const decided = summary.judged + summary.abstentions.length + unwitnessed
        assert.equal(decided, leads.length, outcomes)
        for (const { lead, assessment } of summary.abstentions)
          assert.ok(
            assessment.reason === 'anonymous_public_object' ||
              assessment.reason === 'wire_read_lacks_counterparty_data',
            `${lead.operationKey}: ${assessment.reason} (${assessment.detail})`,
          )
      },
    )

    await t.test(
      'Tier 2: no decoy is convicted short of a high verdict on resolved source',
      async () => {
        const repo = await pinnedZooRepo(t)
        const [resolved] = convictionOf({ leadId: 'probe' }).citations
        for (const { args, outcome } of nonConvictingReplies(resolved!)) {
          const { summary, recorded } = await judgedPass(repo, () => args)
          const outcomes = JSON.stringify(summary.outcomes)
          assert.ok(summary.argued > 0, outcomes)
          assert.equal(summary.outcomes[outcome], summary.argued, outcomes)
          assert.deepEqual([summary.judged, recorded], [0, []], outcomes)
        }
      },
    )
  })
})

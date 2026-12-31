/**
 * What a rejection on a query-language slot says of its target, and which CWE a Tier 2 row carries (< 5s, `$0`): the real
 * kernel round and reject lattice, then one stored row read back through every export that names a class. Last, runs closed
 * for real, whose reviewer names the defect its cited source shows: only a class the separate check verified is exported.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import { openAdvisoryRun } from '../src/server/app/export/advisory-cluster.ts'
import {
  buildReviewedLeadsDocument,
  loadRunReviewedLeads,
} from '../src/server/app/export/leads-export.ts'
import { liveVerifiedWriteUpsOf } from '../src/server/app/export/reproduction/live-verified-write-up.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { defaultHostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  classifyKernelRejectCode,
  isAttemptDefect,
  refutedReadingOf,
} from '../src/server/verify/leads/reject-lattice.ts'
import { Store } from '../src/server/store.ts'
import {
  CITED_DEFECT_QUOTE_KEY,
  verifiedCitedDefectClassOf,
} from '../src/server/verify/policy-corroboration/cited-defect-class.ts'
import { SENSITIVE_QUOTE_KEY } from '../src/server/verify/policy-corroboration/effect-data-class.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_TOOL_NAME,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { advisoryRun, seedLiveVerified } from './helpers/advisory-run.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer, served } from './helpers/post-loop-close.ts'
import {
  settleQueryDiffFixture,
  withHostCanaries,
  type QueryDiffExchange,
} from './helpers/query-diff-canaries.ts'
import { nestedArmSeq } from './helpers/query-diff-send-order.ts'
import { offerOf } from './helpers/review-offer.ts'

const HIT = JSON.stringify({ rows: [{ id: 1, label: 'alpha-record' }] })
const MISS = JSON.stringify({ rows: [] })

/** One full host-minted round whose value stands behind `prefix` in `q`. */
function settleBehind(prefix: string) {
  const mint = (n: number) =>
    defaultHostMintedOracle.mintBooleanPair('1', {
      style: 'numeric',
      binding: { runId: `run-s4-${n}` },
    } as Parameters<typeof defaultHostMintedOracle.mintBooleanPair>[1])
  const step = (exchangeId: string, value: string, responseBody: string): QueryDiffExchange => ({
    ...{ exchangeId, seq: nestedArmSeq(exchangeId), method: 'GET', status: 200, responseBody },
    pathAndQuery: `/api/filter?q=${encodeURIComponent(prefix + value)}`,
    responseHeaders: { 'content-type': 'application/json' },
  })
  const [a, b] = [mint(1), mint(2)]
  return settleQueryDiffFixture(
    withHostCanaries({
      vulnClass: 'sqli_boolean' as const,
      baseline: step('base', '1', HIT),
      pair1: { trueStep: step('t1', a.trueValue, HIT), falseStep: step('f1', a.falseValue, MISS) },
      pair2: { trueStep: step('t2', b.trueValue, HIT), falseStep: step('f2', b.falseValue, MISS) },
    }),
  )
}

describe('a boolean pair in a query-language slot', () => {
  it('is still rejected, as a defect of the attempt and not as a safe target', () => {
    const { confirmed, reasonCode } = settleBehind('status<>closed and id=')
    assert.equal(confirmed, false)
    assert.equal(reasonCode, 'intentional_query_dsl_slot')
    const cls = classifyKernelRejectCode(reasonCode)
    assert.equal(cls, 'refuted')
    assert.equal(refutedReadingOf(reasonCode), 'attempt_defect')
    assert.equal(isAttemptDefect(cls, reasonCode), true)
  })

  it('leaves the plain-value twin confirmed and an unmoved false arm a safe target', () => {
    assert.equal(settleBehind('').confirmed, true)
    assert.equal(refutedReadingOf('false_arm_not_differs'), 'target_safe')
  })
})

/** The same for one row seeded under `vulnClass`. */
async function exportedCwes(t: TestContext, vulnClass: string) {
  const fixture = await advisoryRun(t, [])
  const id = seedLiveVerified(fixture, '/api/notes/{id}', 8.1, vulnClass)
  return cwesOf(fixture.store, fixture.runId, id)
}

/** The CWE each export gives the stored row `id`, the run's only Tier 2 one. */
function cwesOf(store: Store, runId: string, id: string) {
  const reviewed = loadRunReviewedLeads(store, runId, () => true)
  const [lead] = buildReviewedLeadsDocument(runId, reviewed).judgedAssessments
  const advisory = openAdvisoryRun(store, runId)
  const [writeUp] = liveVerifiedWriteUpsOf(store, runId, reviewed.judged, advisory.policy)
  const rows = exportReportSarif(store, runId).log.runs[0]!.results
  const row = rows.find(r => r.ruleId === 'KOVO-JUDGED-policy-corroborated')
  assert.equal(lead?.assessmentId, id)
  return {
    leads: lead.cwe,
    writeUp: writeUp?.cwe,
    advisory: advisory.members.find(m => m.id === id)?.cwe,
    sarif: (row?.properties as { kovo?: { cwe?: string } } | undefined)?.kovo?.cwe,
  }
}

describe('the CWE of a Tier 2 row', () => {
  for (const [vulnClass, cwe] of [
    // An injection class, under its route name.
    ['query_differential', 'CWE-89'],
    // Access control: a registered class, and a kernel family the taxonomy has no entry for.
    ['bola', 'CWE-639'],
    ['tenancy_canary', 'CWE-639'],
  ] as const)
    it(`is ${cwe} for ${vulnClass} in every export`, async t => {
      assert.deepEqual(await exportedCwes(t, vulnClass), {
        ...{ leads: cwe, writeUp: cwe, advisory: cwe, sarif: cwe },
      })
    })
})

/** What the write-up of a Tier 2 row says of its class, for `lead` and a defect its cited source was verified to show. */
async function wordsOf(t: TestContext, lead: string, cited: string | null) {
  const fixture = await advisoryRun(t, [])
  const { store, runId } = fixture
  seedLiveVerified(fixture, '/api/notes/{id}', 8.1, lead)
  const { judged } = loadRunReviewedLeads(store, runId, () => true)
  const rows = judged.map(row => ({ ...row, verifiedCitedDefectClass: cited }))
  const [writeUp, ...more] = liveVerifiedWriteUpsOf(
    ...([store, runId, rows, openAdvisoryRun(store, runId).policy] as const),
  )
  assert.ok(writeUp !== undefined && more.length === 0)
  const { title, className, cwe, fix } = writeUp
  return { title, className, cwe, fix }
}

describe('the words of a Tier 2 write-up', () => {
  const SQLI = {
    title:
      'Input from a request becomes part of a database query, so a user can read or change data they should not reach' +
      ' (GET /api/notes/{id})',
    className: 'SQL injection',
    cwe: 'CWE-89',
    fix: 'Use parameterized queries / prepared statements; never concatenate input into SQL.',
  }
  const BOLA = {
    title:
      "A user can reach another user's data by changing the id in a request (GET /api/notes/{id})",
    className: 'broken object-level authorization',
    cwe: 'CWE-639',
    fix: 'Enforce an object-level authorization check on every request that names a resource id.',
  }
  /** The taxonomy has no entry for this kernel family. */
  const PLAIN = {
    title: 'The app lets a request do what its own code restricts (GET /api/notes/{id})',
    className: null,
    cwe: 'CWE-639',
    fix: 'Enforce the restriction that the source lines above state on every request to this route.',
  }
  for (const [lead, cited, words] of [
    ['tenancy_canary', 'sqli', SQLI],
    ['bola', 'sqli', SQLI],
    ['tenancy_canary', null, PLAIN],
    ['bola', null, BOLA],
  ] as const)
    it(`all follow ${cited ?? 'the lead'} on a ${lead} lead`, async t => {
      assert.deepEqual(await wordsOf(t, lead, cited), words)
    })
})

/** SYNTHETIC: a handler that puts the caller's text into its query, and the scope its sibling applies. */
const SOURCE = [
  'export const view = (req, res) => res.json(db.query(`SELECT * FROM keys WHERE id = ${req.query.id}`))',
  'export const list = (req, res) => res.json(rows.filter(r => r.team === req.user.team))',
]
const RAW_QUERY = 'db.query(`SELECT * FROM keys WHERE id = ${req.query.id}`)'
const LEAD_CWE = 'CWE-639'
/** The three exports of every Tier 2 row; an advisory draft takes its CWE from the write-up, and only for a grave row. */
const everywhere = (cwe: string) => ({ leads: cwe, writeUp: cwe, sarif: cwe })

const exportedOf = (store: Store, runId: string, id: string) => {
  const { leads, writeUp, sarif } = cwesOf(store, runId, id)
  return { leads, writeUp, sarif }
}

/** One `tenancy_canary` lead reviewed to its end by the live binder over a loopback model. */
async function reviewed(t: TestContext, submitted: object, report: object) {
  const s = await closeScan(t)
  const repo = join(
    projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId),
    ...['acme', 'app'],
  )
  writeFileSync(join(repo, 'src/keys.js'), [...SOURCE, ''].join('\n'))
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'source'], { stdio: 'ignore' })
  s.seal({ ...stripped(), oracle: 'tenancy_canary' })
  assert.ok(CONVICTS.kind === 'submitted')
  const { bodies, profile } = await modelServer(t, [
    {
      text: '',
      calls: [
        { name: 'submit_verdict', arguments: { ...(CONVICTS.args as object), ...submitted } },
      ],
    },
    {
      text: '',
      calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: { verdict: 'consistent', ...report } }],
    },
  ])
  await close(s, liveBinder(profile), { session: s.open() })
  // The run timeline reads every record back through its strict schema.
  await served(s)
  const events = s.storage.eventsAfter(s.runId, 0)
  assert.deepEqual(
    events.find(e => e.kind === TIER2_JUDGED_EVENT.settled)?.detail['outcomes'],
    { judged: 1 },
    'the conviction stands',
  )
  const [row, ...more] = s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId)
  assert.ok(row !== undefined && more.length === 0)
  assert.deepEqual(row.standing, { kind: 'standing', vulnClass: 'tenancy_canary' })
  return {
    ...{ s, row, bodies },
    judged: events.find(e => e.kind === TIER2_JUDGED_EVENT.leadJudged)?.detail,
    cwes: exportedOf(s.storage, s.runId, row.id),
  }
}

const INJECTION = { citedDefectClass: 'sql_injection' }
const QUOTED = { [CITED_DEFECT_QUOTE_KEY]: RAW_QUERY }

describe('the defect class of the cited source', () => {
  it('TP: verified, it is stored and gives every export its CWE; a store without it keeps the CWE of the lead', async t => {
    // The check is asked for both of its quotes, and one consistent report carries both.
    const both = { ...INJECTION, effectDataClass: 'sensitive' }
    const { s, row, judged, bodies, cwes } = await reviewed(t, both, {
      ...QUOTED,
      [SENSITIVE_QUOTE_KEY]: 'FROM keys',
    })
    assert.equal(row.verifiedCitedDefectClass, 'sqli', 'the taxonomy id of the name it gave')
    assert.equal(judged?.['verifiedCitedDefectClass'], 'sqli')
    assert.equal(row.grade?.effectDataClass, 'sensitive')
    assert.match(bodies[1]!, /citedDefectClass: sqli/, 'the separate check was asked')
    assert.deepEqual(cwes, everywhere('CWE-89'))

    const { directory } = s.storage
    const legacy = { ...row, verifiedCitedDefectClass: null }
    s.storage.close()
    const db = new DatabaseSync(join(directory, 'kovo.sqlite'))
    db.exec('ALTER TABLE policy_corroborated_assessments DROP COLUMN verified_cited_defect_class')
    db.close()
    // The snapshot lacks the column; the writable open adds it back, unfilled (`NULL`).
    for (const options of [{ readOnly: true }, {}]) {
      const store = new Store(directory, options)
      try {
        assert.deepEqual(store.listPolicyCorroboratedAssessmentsForRun(s.runId), [legacy])
        assert.deepEqual(exportedOf(store, s.runId, row.id), everywhere(LEAD_CWE))
      } finally {
        store.close()
      }
    }
  })

  for (const [name, submitted, report] of [
    ['the check quotes nothing', INJECTION, {}],
    ['the quote is in no cited line', INJECTION, { [CITED_DEFECT_QUOTE_KEY]: 'exec(req.body)' }],
    ['the quote is one letter', INJECTION, { [CITED_DEFECT_QUOTE_KEY]: 'e' }],
    ['the taxonomy has no such class', { citedDefectClass: 'odd_defect' }, QUOTED],
    ['the reviewer named none', {}, QUOTED],
  ] as const)
    it(`CLEAN: ${name}: the conviction stands under the class of its lead`, async t => {
      const { row, judged, bodies, cwes } = await reviewed(t, submitted, report)
      assert.equal(row.verifiedCitedDefectClass, null)
      assert.equal(judged?.['verifiedCitedDefectClass'], null)
      assert.equal(bodies.length, 2, 'nothing is asked again over it')
      if (submitted !== INJECTION) assert.doesNotMatch(bodies[1]!, /DEFECT CLASS/)
      assert.deepEqual(cwes, everywhere(LEAD_CWE))
    })

  it('counts a short defect line, and no quote of one word that any source holds', () => {
    const executableText = 'const run = (input) => {\n  eval(input)\n  db.query(input)\n}'
    const span = { path: 'src/run.js', startLine: 1, endLine: 4 }
    const checks = [{ kind: 'verified', span, executableText }] as unknown as Parameters<
      typeof verifiedCitedDefectClassOf
    >[1]
    const attested = (citedDefectQuote: string) =>
      verifiedCitedDefectClassOf({ citedDefectClass: 'sqli' }, checks, {
        ...{ kind: 'consistent', citedDefectQuote },
      })
    for (const quote of ['eval(input)', '2|   eval(input)', 'db.query(input)'])
      assert.equal(attested(quote), 'sqli', quote)
    for (const quote of ['', '}', 'e', 'input', 'db.query', '2| input', 'input [string literal]'])
      assert.equal(attested(quote), undefined, quote)
  })

  it('is read from a conviction alone, and an unknown one never rejects the call', () => {
    const { kind, ...submitted } = CONVICTS
    assert.ok(kind === 'submitted' && 'args' in submitted)
    const convicts = submitted.args as object
    const labels = [
      ...(['EXPLICIT_RESTRICTION_VIOLATED', 'INTENTIONALLY_OPEN_OR_UNSPECIFIED'] as const),
      'INSUFFICIENT_EVIDENCE' as const,
    ] as const
    const classOf = (over: object) => {
      const args = { ...convicts, ...over }
      const decoded = decodeSubmitVerdict(args, offerOf(labels))
      assert.ok(decoded.kind === 'parsed', JSON.stringify(decoded))
      return decoded.reply.citedDefectClass
    }
    assert.equal(classOf(INJECTION), 'sqli')
    for (const citedDefectClass of ['odd_defect', '', 'CWE-89', 7, null, ['sqli']])
      assert.equal(classOf({ citedDefectClass }), undefined, JSON.stringify(citedDefectClass))
    for (const label of labels.slice(1))
      assert.equal(classOf({ ...INJECTION, label }), undefined, label)
  })

  it('a quote that is no text is left out, and the report still reads', () => {
    const report = JSON.stringify({ verdict: 'consistent', [CITED_DEFECT_QUOTE_KEY]: 7 })
    assert.deepEqual(
      decodeSpanClaimReport(report, () => []),
      { kind: 'consistent' },
    )
  })
})

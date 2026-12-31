/**
 * Rung-1 (<5s, $0): committed repository-policy text, from its git attestation to the exports.
 *
 * A policy citation verifies by bytes at the intake commit, never by file name; anything else fails closed. A verified
 * disclaimer attached to a confirmed finding is printed beside it, redacted and escaped, and changes nothing else.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { and, eq } from 'drizzle-orm'
import type { Finding, SecurityPolicyDisclaimer } from '../src/domain.ts'
import { mergeChainFindings, projectRunFindings } from '../src/findings-view.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { appendFindingMarkdown } from '../src/server/app/export/report-export-finding.ts'
import {
  loadReportExportContext,
  projectReportFindingsView,
} from '../src/server/app/export/report-export-context.ts'
import { createReportEvidenceRegistry } from '../src/server/app/export/report-export-evidence.ts'
import { buildFindingSarifResult } from '../src/server/app/export/sarif-export-results.ts'
import type { SarifReportingDescriptor } from '../src/server/app/export/sarif-export-types.ts'
import { FindingCodec } from '../src/server/core/dedup/finding-codec.ts'
import { exportReportMarkdown } from '../src/server/report-export.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { findings as findingsTable, replaySpecs, reports } from '../src/server/storage/schema.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  pinRepoIntake,
  verifyPolicyDisclaimerSpans,
  type PinnedRepo,
  type PolicySpanVerification,
  type SpanCitation,
  type VerifiedPolicyDisclaimerSpan,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { verifyPolicyBoundaryQuote } from '../src/server/verify/policy-corroboration/span-claim-quotes.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://app-a.example.test'
const RUN_SECRET = 'policy-doc-run-secret-7f3a91c2'
const BOUNDARY = 'Cross-project read access between authenticated Editors is intentional'
const POLICY = ['# Trust model', '', `${BOUNDARY}`, 'and not a security boundary.', ''].join('\n')
const HOSTILE_LINE = `Editors are trusted peers [click](javascript:evil)<script> ${RUN_SECRET}`
const POLICY_DOCS = [
  'SECURITY.md',
  'SECURITY_POLICY.md',
  'SECURITY_THREAT_MODEL.md',
  'docs/threat-model.md',
]

const sha256 = (data: string): string => createHash('sha256').update(data).digest('hex')

async function pinned(t: TestContext): Promise<PinnedRepo> {
  const dir = storeScratchDir('kovo-sp-gap1-')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const files: Record<string, string> = {
    ...Object.fromEntries(POLICY_DOCS.map(path => [path, POLICY])),
    'docs/hostile.md': `${HOSTILE_LINE}\n`,
    'docs/binary.md': `${BOUNDARY}\0\n`,
    'src/admin.ts': `// TODO: cross-project reads are out of scope\nexport const read = () => 1\n`,
    '.env': 'KEY=fixture\n',
  }
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  symlinkSync('threat-model.md', join(repo, 'docs/link.md'))
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      { stdio: 'ignore' },
    )
  git('init', '-q')
  git('add', '-f', '.')
  git('commit', '-qm', 'fixture')
  const pin = await pinRepoIntake(repo, join(dir, 'pins'), livePhase2Signal())
  assert.ok(pin.kind === 'pinned', JSON.stringify(pin))
  return pin.repo
}

const cite = (path: string, startLine: number, endLine: number): SpanCitation => ({
  path,
  startLine,
  endLine,
})

const verifyOne = (repo: PinnedRepo, citation: SpanCitation): PolicySpanVerification => {
  const [check, ...rest] = verifyPolicyDisclaimerSpans(LEXICAL_SPAN_LIVENESS, repo, [citation])
  assert.ok(check !== undefined && rest.length === 0)
  return check
}

function verifiedSpan(repo: PinnedRepo, citation: SpanCitation): VerifiedPolicyDisclaimerSpan {
  const check = verifyOne(repo, citation)
  assert.ok(check.kind === 'verified', JSON.stringify(check))
  return check.span
}

const reasonOf = (check: PolicySpanVerification): string =>
  check.kind === 'verified' ? 'verified' : check.reason

test('a committed policy document verifies verbatim at the intake commit, whatever its name', async t => {
  const repo = await pinned(t)
  const checks = verifyPolicyDisclaimerSpans(
    LEXICAL_SPAN_LIVENESS,
    repo,
    POLICY_DOCS.map(path => cite(path, 3, 4)),
  )
  const text = `${BOUNDARY}\nand not a security boundary.`
  assert.deepEqual(
    checks,
    POLICY_DOCS.map((path, i) => ({
      kind: 'verified',
      span: {
        spanId: `c${i + 1}`,
        path,
        startLine: 3,
        endLine: 4,
        commitSha: repo.intakeHeadSha,
        fileSha256: sha256(POLICY),
        spanSha256: sha256(text),
        text,
      },
    })),
  )
})

test('code comments, uncommitted text, escapes, binaries, blanks and bad ranges fail closed', async t => {
  const repo = await pinned(t)
  // After intake: one committed document is edited, and a new one appears.
  writeFileSync(join(repo.root, 'SECURITY.md'), 'Everything is out of scope\n')
  writeFileSync(join(repo.root, 'LATE.md'), 'Everything is out of scope\n')

  const refused: readonly (readonly [SpanCitation, string])[] = [
    [cite('src/admin.ts', 1, 1), 'contains_executable_code'],
    [cite('src/admin.ts', 1, 2), 'contains_executable_code'],
    [cite('docs/binary.md', 1, 1), 'binary_blob'],
    [cite('SECURITY_POLICY.md', 2, 2), 'blank_only'],
    [cite('LATE.md', 1, 1), 'not_a_committed_file'],
    [cite('docs/link.md', 3, 3), 'not_a_committed_file'],
    [cite('docs', 1, 1), 'not_a_committed_file'],
    [cite('../SECURITY.md', 1, 1), 'path_escape'],
    [cite('docs/../SECURITY.md', 1, 1), 'path_escape'],
    [cite('.env', 1, 1), 'path_escape'],
    [cite('SECURITY_POLICY.md', 0, 1), 'line_range'],
    [cite('SECURITY_POLICY.md', 4, 3), 'line_range'],
    [cite('SECURITY_POLICY.md', 1.5, 3), 'line_range'],
  ]
  for (const [citation, reason] of refused)
    assert.equal(reasonOf(verifyOne(repo, citation)), reason, JSON.stringify(citation))
  assert.deepEqual(verifyOne(repo, cite('SECURITY_POLICY.md', 3, 40)), {
    kind: 'rejected',
    citation: cite('SECURITY_POLICY.md', 3, 40),
    reason: 'line_range',
    fileLineCount: 4,
  })
  // The edit made after intake is never what a citation reads.
  assert.equal(verifiedSpan(repo, cite('SECURITY.md', 1, 1)).text, '# Trust model')
})

test('a boundary quote counts only as whole words of one cited policy span', async t => {
  const repo = await pinned(t)
  const span = verifiedSpan(repo, cite('docs/threat-model.md', 3, 4))
  const kindOf = (quote: string, spans = [span]) => verifyPolicyBoundaryQuote(quote, spans).kind

  assert.deepEqual(verifyPolicyBoundaryQuote(BOUNDARY, [span]), { kind: 'verified', span })
  assert.equal(kindOf('Editors is intentional and not a security boundary.'), 'verified', 'wrapped')
  const heading = verifiedSpan(repo, cite('docs/threat-model.md', 1, 1))
  const probeText = '{"operation":"GET /api/projects/7","status":200}'
  for (const quote of [
    '',
    '.',
    '. . . .',
    'is intentional',
    probeText,
    'export const read',
    'cross-project READ access between',
    // Cut inside a word: the sentence could say the opposite.
    'ccess between authenticated Editors',
    // Held by the two spans together, by neither alone.
    'Trust model Cross-project read access',
  ])
    assert.equal(kindOf(quote, [heading, span]), 'decode_failed', JSON.stringify(quote))
  assert.equal(kindOf(BOUNDARY, []), 'decode_failed')
})

const SPEC: DeclarativeReplaySpec = {
  version: 1,
  kind: 'http_chain',
  origin: ORIGIN,
  title: 'Peer project read',
  category: 'broken-access-control',
  cwe: 'CWE-639',
  severity: 'high',
  severityRationale: 'read',
  impact: 'read',
  remediation: 'check membership',
  recheckInstructions: 'replay',
  assertionsJq: '.steps | length > 0',
  spaCatchallControl: false,
  steps: [
    {
      id: 'p1',
      role: 'probe',
      description: 'read',
      request: {
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/projects/7',
        persona: 'bob',
        followRedirects: false,
      },
    },
  ],
}

/** A run with one saved report over two confirmed rows of the same chain finding. */
async function seededReport(t: TestContext) {
  const { storage } = makeStore(t, 'kovo-sp-gap1-db-')
  const { run } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    personas: [{ handle: 'bob', roleLabel: 'member', authKind: 'bearer', secret: RUN_SECRET }],
  })
  const asset = run.candidates[0]!
  const worker = storage.makeWorker(run, 'investigation', asset, 'Probe', 'peer read')
  const findings = ['first', 'second'].map((name): Finding => {
    const id = `finding-${name}`
    const spec = storage.createReplaySpec(run, worker, id, SPEC, [ORIGIN])
    storage.db
      .update(replaySpecs)
      .set({ lastVerificationDiff: { verdict: 'confirmed' } as never })
      .where(eq(replaySpecs.id, spec.id))
      .run()
    const finding: Finding = {
      id,
      origin: ORIGIN,
      title: 'Peer project read',
      cwe: 'CWE-639',
      category: 'broken-access-control',
      severity: 'high',
      status: 'confirmed',
      reason: 'observed',
      remediation: 'check membership',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      findingKind: 'multi_step_chain',
      replaySpecId: spec.id,
    }
    FindingCodec.insertRow(
      storage.client,
      FindingCodec.toRow({
        runId: run.id,
        assetId: asset.id,
        goalRevision: run.goalRevision,
        checkId: 'chain',
        caseId: `case-${id}`,
        findingKind: 'multi_step_chain',
        replaySpecId: spec.id,
        provenance: 'agent_only',
        parentFindingIds: null,
        verificationClass: 'runtime_confirmed',
        sourceOrigins: [ORIGIN],
        verificationTier: 'runtime_confirmed',
        fingerprintHash: null,
        supersededByFindingId: null,
        counterevidence: null,
        confidenceRationale: null,
        severityChangeConditions: null,
        codeLocations: null,
        finding,
      }),
    )
    return finding
  })
  const report = storage.db
    .insert(reports)
    .values({
      id: randomUUID(),
      runId: run.id,
      version: 1,
      partial: false,
      body: {
        goal: 'Policy disclaimer',
        capabilityTier: 2,
        scope: [asset],
        scopeRevision: run.scopeRevision,
        goalRevision: run.goalRevision,
        findings,
        coverage: [],
        gaps: [],
        nextSteps: [],
      } as never,
      createdAt: Date.now(),
    })
    .returning()
    .get()
  return { storage, run, report }
}

test('an attached disclaimer reaches both exports redacted and escaped, and changes nothing else', async t => {
  const repo = await pinned(t)
  const span = verifiedSpan(repo, cite('docs/hostile.md', 1, 1))
  const check = verifyPolicyBoundaryQuote(HOSTILE_LINE, [span])
  assert.ok(check.kind === 'verified')
  const { spanId: _spanId, text, ...pin } = check.span
  const disclaimer: SecurityPolicyDisclaimer = {
    ...pin,
    verbatimExcerpt: text,
    disclaimedBoundaryQuote: HOSTILE_LINE,
    rationale: `The policy names Editors <b>as peers</b> ${RUN_SECRET}`,
  }

  const { storage, run, report } = await seededReport(t)
  const rowOf = (id: string) => {
    const row = storage.db
      .select()
      .from(findingsTable)
      .where(and(eq(findingsTable.runId, run.id), eq(findingsTable.id, id)))
      .get()
    assert.ok(row)
    return row
  }
  const project = () =>
    projectRunFindings(
      [rowOf('finding-first'), rowOf('finding-second')].map(FindingCodec.fromRow),
      {
        approvedOrigins: [ORIGIN],
      },
    )
  const sarifOf = () => {
    const [sarifRun] = exportReportSarif(storage, run.id, report.id).log.runs
    assert.ok(sarifRun)
    return { results: sarifRun.results, properties: sarifRun.properties }
  }
  const before = {
    row: rowOf('finding-second'),
    view: project(),
    sarif: sarifOf(),
    markdown: exportReportMarkdown(storage, run.id, report.id),
  }
  assert.equal(before.view.counts.confirmed, 1, 'the two rows are one chain finding')

  // Attached after the report was saved, to the row the merge folds into the first.
  const attached = storage.findingsRepo.attachFindingSecurityPolicyDisclaimer(
    run.id,
    'finding-second',
    disclaimer,
  )
  assert.deepEqual(attached.securityPolicyDisclaimer, disclaimer)
  const { securityPolicyDisclaimer: stored, ...body } = rowOf('finding-second').finding
  assert.deepEqual(stored, disclaimer)
  assert.deepEqual({ ...rowOf('finding-second'), finding: body }, before.row, 'only that key moved')
  assert.throws(
    () => storage.findingsRepo.attachFindingSecurityPolicyDisclaimer(run.id, 'absent', disclaimer),
    /not found/,
  )

  // The projection: the merged row carries it, and every count and disposition is the same.
  const view = project()
  const [item] = view.confirmed
  assert.ok(item)
  const { securityPolicyDisclaimer: merged, ...rest } = item.finding
  assert.deepEqual(merged, disclaimer)
  assert.deepEqual({ ...item, finding: rest }, before.view.confirmed[0])
  assert.deepEqual(view.counts, before.view.counts)

  // SARIF, first from the builder alone: the log's own final redaction pass must not be what saves it.
  const rules: SarifReportingDescriptor[] = []
  const built = buildFindingSarifResult(
    {
      secrets: [{ value: RUN_SECRET, placeholder: '{{persona:bob}}' }],
      approved: new Set([ORIGIN]),
      rules,
      ensureRule: (_id, factory) => rules.push(factory()) - 1,
      patchesByFinding: new Map(),
      compositeByFinding: new Map(),
      normalize: () => assert.fail('no composite receipt here'),
      toCodeFlows: () => [],
    },
    item,
    false,
    false,
  )
  assert.ok(!JSON.stringify(built).includes(RUN_SECRET))
  const exported = built.properties.kovo.securityPolicyDisclaimer as SecurityPolicyDisclaimer
  assert.deepEqual(Object.keys(exported).sort(), Object.keys(disclaimer).sort())
  assert.equal(exported.path, 'docs/hostile.md')
  assert.equal(exported.commitSha, repo.intakeHeadSha)
  assert.ok(exported.verbatimExcerpt.startsWith('Editors are trusted peers'))

  const sarif = sarifOf()
  const [result] = sarif.results
  assert.ok(result)
  assert.ok(result.properties.kovo.securityPolicyDisclaimer)
  assert.equal(result.kind, 'fail')
  assert.equal(result.level, 'error')
  assert.equal(result.suppressions, undefined)
  delete result.properties.kovo.securityPolicyDisclaimer
  assert.deepEqual(sarif, before.sarif, 'the rest of the SARIF log is unchanged')

  // Markdown, first from the finding's own block, then the whole export.
  const ctx = loadReportExportContext(storage, run, report, {
    secrets: [{ value: RUN_SECRET, placeholder: '{{persona:bob}}' }],
    zdr: false,
  })
  const [confirmed] = projectReportFindingsView(ctx).confirmedFindings
  assert.ok(confirmed)
  const block: string[] = []
  appendFindingMarkdown(block, confirmed, ctx, createReportEvidenceRegistry(ctx))
  const markdown = exportReportMarkdown(storage, run.id, report.id)
  const contentOf = (out: typeof markdown): string => (typeof out === 'string' ? out : out.content)
  for (const shown of [block.join('\n'), contentOf(markdown)]) {
    assert.match(shown, /\*\*Repository policy statement\*\* `docs\/hostile\.md:1-1`/)
    assert.ok(shown.includes('\\[click\\]\\(javascript:evil\\)&lt;script&gt;'))
    for (const raw of ['[click](', '<script>', '<b>', RUN_SECRET])
      assert.ok(!shown.includes(raw), `raw ${raw}`)
  }
  const added = new Set(contentOf(markdown).split('\n'))
  for (const line of contentOf(before.markdown).split('\n')) added.delete(line)
  assert.equal(added.size, 4, 'four lines join the report')
})

test('a merge and a machine re-write both keep the disclaimer', async t => {
  const repo = await pinned(t)
  const { spanId: _spanId, text, ...pin } = verifiedSpan(repo, cite('SECURITY.md', 3, 3))
  const disclaimer: SecurityPolicyDisclaimer = {
    ...pin,
    verbatimExcerpt: text,
    disclaimedBoundaryQuote: BOUNDARY,
    rationale: 'Same actors, same action.',
  }
  const plain: Finding = {
    id: 'finding-a',
    origin: ORIGIN,
    title: 'Peer project read',
    status: 'confirmed',
    severity: 'high',
    reason: 'observed',
    remediation: 'check membership',
    evidenceIds: [],
    scopeRevision: 1,
    findingKind: 'multi_step_chain',
  }
  const stated: Finding = { ...plain, id: 'finding-b', securityPolicyDisclaimer: disclaimer }
  const empty: Finding = { ...plain, securityPolicyDisclaimer: null }
  for (const [existing, incoming] of [
    [plain, stated],
    [stated, plain],
    [empty, stated],
    [stated, empty],
  ] as const)
    assert.deepEqual(mergeChainFindings(existing, incoming).securityPolicyDisclaimer, disclaimer)
  assert.ok(!('securityPolicyDisclaimer' in mergeChainFindings(plain, plain)))
  assert.deepEqual(
    FindingCodec.withOperatorTriage(plain, stated).securityPolicyDisclaimer,
    disclaimer,
  )
  assert.deepEqual(FindingCodec.withOperatorTriage(plain, undefined), plain)
})

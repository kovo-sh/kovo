/**
 * Verified patch == exported patch: patch CODE (diff, fixBefore, fixAfter, snippets) is never pattern-redacted.
 * Exact-value redaction only, and a diff that exact redaction would alter is export-blocked, never shipped altered.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import test from 'node:test'
import ts from 'typescript-v6'
import type { Finding, PatchProposalSummary } from '../src/domain.ts'
import {
  appendRemediationSections,
  restoreVerifiedPatchDiffs,
} from '../src/server/app/export/report-export-appendix.ts'
import type {
  ReportExportContext,
  ReportFindingsView,
} from '../src/server/app/export/report-export-context.ts'
import { redact } from '../src/server/redact.ts'
import {
  exactRedactPatchCode,
  exportablePatchDiff,
} from '../src/server/remediation/patch-code-redaction.ts'
import { buildSarifLog } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const SECRET = 'persona-credential-ZK4-unique-needle'
const SECRETS = [{ value: SECRET, placeholder: '[redacted]' }]
// Ordinary code that the prose pattern redactor rewrites (credential-named object key).
const CODE_LINE = '+  password: hashPassword(input.password),'
const CLEAN_DIFF = [
  '--- a/src/users.ts',
  '+++ b/src/users.ts',
  '@@ -4,1 +4,1 @@',
  '-  password: input.password,',
  CODE_LINE,
  '',
].join('\n')
const SECRET_DIFF = CLEAN_DIFF.replace('-  password: input.password,', `-  // ${SECRET}`)

test('the prose redactor really rewrites ordinary patch code (premise of the exact-only rule)', () => {
  assert.notEqual(redact(CODE_LINE, []), CODE_LINE)
  assert.deepEqual(exactRedactPatchCode(CLEAN_DIFF, SECRETS), { code: CLEAN_DIFF, altered: false })
  assert.equal(exactRedactPatchCode(SECRET_DIFF, SECRETS).altered, true)
  assert.equal(exportablePatchDiff({ status: 'approved', diff: CLEAN_DIFF }, SECRETS), CLEAN_DIFF)
  assert.equal(exportablePatchDiff({ status: 'approved', diff: SECRET_DIFF }, SECRETS), null)
  assert.equal(exportablePatchDiff({ status: 'export_blocked', diff: CLEAN_DIFF }, SECRETS), null)
})

function patchSummary(diff: string, status: PatchProposalSummary['status']): PatchProposalSummary {
  return {
    id: randomUUID(),
    findingId: 'f-1',
    repo: 'app',
    status,
    callerCompatibility: 'attacker_only',
    diff,
    codeLocations: [],
    reviewNotes: '',
    dynamicRetestVerdict: 'fixed',
    createdAt: 0,
    updatedAt: 0,
  }
}

function markdownFor(patches: PatchProposalSummary[], zdr = false): string {
  const ctx = {
    policy: { secrets: SECRETS, zdr },
    body: { owaspCoverage: [] },
    approved: new Set<string>(),
  } as unknown as ReportExportContext
  const view = {
    findings: [],
    confirmedFindings: [],
    staticVerifiedFindings: [],
    confirmedProminent: [],
    confirmedHeaderPosture: [],
  } as unknown as ReportFindingsView
  const lines: string[] = []
  const verifiedDiffs = appendRemediationSections(lines, ctx, view, {
    patchProposals: patches,
    openProofGaps: [],
    operationalGaps: { gaps: [] },
  } as unknown as Parameters<typeof appendRemediationSections>[3])
  // Same order as exportReportMarkdown: whole-document prose redaction, then verified diffs restored.
  return restoreVerifiedPatchDiffs(redact(lines.join('\n'), SECRETS), verifiedDiffs, SECRETS, zdr)
}

test('markdown report ships the approved diff byte-identical through the whole-document prose redaction pass', () => {
  const md = markdownFor([patchSummary(CLEAN_DIFF, 'approved')])
  assert.ok(
    md.includes(['~~~diff', CLEAN_DIFF, '~~~'].join('\n')),
    'verified diff exported unchanged',
  )
  assert.ok(!md.includes('kovo-verified-diff'), 'no placeholder token leaks into the report')
})

test('markdown report blocks a diff carrying exact credential material or an export_blocked status', () => {
  for (const patch of [
    patchSummary(SECRET_DIFF, 'approved'),
    patchSummary(CLEAN_DIFF, 'export_blocked'),
  ]) {
    const md = markdownFor([patch])
    assert.ok(!md.includes('~~~diff'), 'no diff block for a blocked patch')
    assert.ok(!md.includes(SECRET))
    assert.match(md, /export blocked/)
  }
})

test('SARIF fixes keep verified code byte-identical and drop export-blocked patches', () => {
  const finding = {
    id: 'f-1',
    origin: 'http://127.0.0.1:3000',
    title: 'Missing ownership enforcement',
    cwe: 'CWE-639',
    category: 'broken-access-control',
    severity: 'high',
    status: 'confirmed',
    reason: 'Record returned without verifying owner identity.',
    remediation: 'Verify ownership.',
    evidenceIds: [],
    scopeRevision: 1,
    codeLocations: [{ repo: 'app', file: 'src/users.ts', startLine: 4, endLine: 4 }],
  } as Finding
  const sarifFor = (diff: string, zdr: boolean) =>
    buildSarifLog({
      runId: 'run-patch-redaction',
      reportVersion: 1,
      goal: 'patch redaction contract',
      capabilityTier: 2,
      scopeRevision: 1,
      goalRevision: 1,
      approvedOrigins: ['http://127.0.0.1:3000'],
      findings: [finding],
      patches: [{ id: 'p-1', findingId: 'f-1', repo: 'app', status: 'approved', diff }],
      secrets: SECRETS,
      zdr,
    })
  const inserted = sarifFor(CLEAN_DIFF, false).runs[0]!.results[0]!.fixes?.[0]?.artifactChanges[0]
    ?.replacements[0]
  assert.equal(
    inserted?.insertedContent.text,
    `${CODE_LINE.slice(1)}\n`,
    'SARIF fix carries the verified code',
  )
  const blocked = sarifFor(SECRET_DIFF, false).runs[0]!.results[0]!
  assert.equal(
    blocked.fixes?.length ?? 0,
    0,
    'a diff holding exact credential material yields no SARIF fix',
  )
  assert.ok(!JSON.stringify(sarifFor(SECRET_DIFF, false)).includes(SECRET))
})

test('persisted diff is exact-redacted only and an export_blocked proposal can never be approved', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-patch-redaction-'))
  const storage = new Store(join(dir, 'data'))
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage, {
    seeds: ['http://127.0.0.1:7799'],
    environment: 'local-lab',
    tier: 2,
  })
  const save = (diff: string, status: 'draft' | 'export_blocked') =>
    storage.savePatchProposal({
      runId,
      findingId: randomUUID(),
      repo: 'app',
      status,
      callerCompatibility: 'attacker_only',
      diff,
      codeLocations: [
        { repo: 'app', file: 'src/users.ts', startLine: 4, endLine: 4, snippet: CODE_LINE },
      ],
      reviewNotes: 'auto',
      secrets: SECRETS,
    })
  const clean = save(CLEAN_DIFF, 'draft')
  assert.equal(clean.diff, CLEAN_DIFF, 'stored diff is byte-identical to the verified diff')
  assert.equal(
    clean.codeLocations[0]?.snippet,
    CODE_LINE,
    'stored code snippet is not prose-redacted',
  )
  const blocked = save(SECRET_DIFF, 'export_blocked')
  assert.ok(!blocked.diff.includes(SECRET), 'exact credential bytes never persist')
  assert.throws(
    () => storage.findingsRepo.updatePatchProposalReview(blocked.id, { status: 'approved' }),
    /export-blocked/,
  )
  assert.equal(
    storage.findingsRepo.updatePatchProposalReview(blocked.id, { status: 'pending' }).status,
    'export_blocked',
  )
})

function walkTs(dir: string): string[] {
  return readdirSync(dir).flatMap(name => {
    const path = join(dir, name)
    return statSync(path).isDirectory() ? walkTs(path) : path.endsWith('.ts') ? [path] : []
  })
}

/** Every `callee(firstArg, ...)` call in a file as AST nodes (identifier callees only). */
function callsIn(
  file: string,
  callees: ReadonlySet<string>,
): Array<{ callee: string; arg: ts.Expression | undefined; line: number }> {
  const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
  const calls: Array<{ callee: string; arg: ts.Expression | undefined; line: number }> = []
  const visit = (node: ts.Node): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      callees.has(node.expression.text)
    ) {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
      calls.push({ callee: node.expression.text, arg: node.arguments[0], line })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return calls
}

const PATCH_CODE_FIELDS: ReadonlySet<string> = new Set(['diff', 'fixBefore', 'fixAfter'])
/** `x.diff`, `x.fixBefore`, `diff`, ... (the patch code fields, read directly or off any receiver). */
function patchCodeFieldOf(arg: ts.Expression | undefined): string | null {
  if (!arg) return null
  if (ts.isIdentifier(arg) && PATCH_CODE_FIELDS.has(arg.text)) return arg.text
  if (ts.isPropertyAccessExpression(arg) && PATCH_CODE_FIELDS.has(arg.name.text))
    return arg.name.text
  return null
}

test('static AST guard: no pattern redaction is ever applied to patch code in remediation, export, or persistence', () => {
  const files = [
    ...walkTs(join(REPO_ROOT, 'src/server/remediation')),
    ...walkTs(join(REPO_ROOT, 'src/server/app/export')),
    join(REPO_ROOT, 'src/server/storage/repos/findings-remediation.ts'),
  ]
  const patternRedactors = new Set(['redact', 'redactForExport', 'redactZdr', 'redactPii'])
  const offenders = files.flatMap(file =>
    callsIn(file, patternRedactors)
      .filter(call => patchCodeFieldOf(call.arg) !== null)
      .map(
        call =>
          `${relative(REPO_ROOT, file)}:${call.line} ${call.callee}(${patchCodeFieldOf(call.arg)})`,
      ),
  )
  assert.deepEqual(
    offenders,
    [],
    'patch code must go through patch-code-redaction.ts (exact-value only)',
  )
  const proposalFold = join(REPO_ROOT, 'src/server/remediation/patch-workflow-repair-loop.ts')
  const proposalCodeFields = callsIn(proposalFold, new Set(['exactRedactPatchCode'])).map(call =>
    patchCodeFieldOf(call.arg),
  )
  assert.deepEqual(
    proposalCodeFields.sort(),
    ['diff', 'fixAfter', 'fixBefore'],
    'the proposal fold (repair loop) routes every code field through the code authority',
  )
})

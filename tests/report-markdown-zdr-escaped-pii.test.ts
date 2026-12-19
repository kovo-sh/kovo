/**
 * Export redaction order contract: every export formatter redacts RAW text under the shared export
 * `RedactionPolicy` (secrets + ZDR PII) BEFORE Markdown escaping, and the `leads.json` CI export is redacted under
 * the same policy as the Markdown appendix and SARIF.
 *   - Escaping first split PII shapes (`\(415\) 555-0134`, `jane\_doe@…`) so the ZDR phone / email scrub missed them.
 *   - `leads.json` shipped worker-written titles, path templates and missing facts with no redaction pass at all.
 * Clean twins: non-PII Markdown metacharacters stay escaped and non-ZDR exports keep legitimate copy.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import ts from 'typescript-v6'
import { createPersona, newProject, newRun } from '../src/domain.ts'
import { loadExportRedactionPolicy } from '../src/server/app/export/export-redaction-policy.ts'
import {
  buildUnverifiedLeadsAppendix,
  formatUnverifiedLeadsJson,
  selectStoredLeads,
} from '../src/server/app/export/leads-export.ts'
import { codeSpan, inline } from '../src/server/app/export/report-export-markdown.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { exportReportMarkdown } from '../src/server/report-export.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://export-order.example.test'
const PERSONA_SECRET = 'export-order-persona-bearer-77zz'
const PHONE_A = '(415) 555-0134'
const PHONE_B = '+1 (415) 555-0199'
const EMAIL = 'jane_doe@corp.example.test'
const PII_GOAL = `Reach ${PHONE_A} or ${PHONE_B} or ${EMAIL} about the audit`
const ZDR = { secrets: [], zdr: true } as const
const PLAIN = { secrets: [], zdr: false } as const

function makeStore(t: test.TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-export-order-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}

function setupReportedRun(store: Store, goal: string) {
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'Order',
      environment: 'public',
      seeds: [ORIGIN],
    }),
  )
  const persona = createProjectPersona(
    store,
    createPersona.parse({
      requestId: randomUUID(),
      projectId: project.id,
      handle: 'order_member',
      roleLabel: 'Order Member',
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      secret: PERSONA_SECRET,
    }),
  )
  const created = store.createRun(
    newRun.parse({ requestId: randomUUID(), projectId: project.id, goal, capabilityTier: 2 }),
  )
  store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
  const discovered = store.run(created.id)
  store.command({
    requestId: randomUUID(),
    runId: created.id,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    capabilityTier: 2,
    approvedPersonaIds: [persona.id],
  })
  const reportId = store.writeReport(store.run(created.id), false)
  return { runId: created.id, reportId }
}

function assertNoPii(text: string) {
  for (const needle of ['555-0134', '555-0199', 'jane', '_doe@', 'corp.example.test']) {
    assert.ok(!text.includes(needle), `export leaks ${needle}`)
  }
}

test('ZDR Markdown export scrubs PII written with Markdown metacharacters (redact before escape)', t => {
  const store = makeStore(t)
  const { runId, reportId } = setupReportedRun(store, PII_GOAL)
  const md = exportReportMarkdown(store, runId, reportId, { zdr: true }).content
  const goalLine = md.split('\n').find(line => line.startsWith('- **Goal**'))
  assert.ok(goalLine, 'goal line rendered')
  assertNoPii(goalLine)
  assert.match(goalLine, /\\\[pii:phone\\\].*\\\[pii:phone\\\].*\\\[pii:email\\\]/)
  // Clean twin: without ZDR the operator copy is kept (escaped), never scrubbed.
  const plain = exportReportMarkdown(store, runId, reportId, { zdr: false }).content
  assert.ok(plain.includes('\\(415\\) 555-0134'), 'non-ZDR export keeps the escaped phone')
  assert.ok(
    plain.includes('jane\\_doe@corp.example.test'),
    'non-ZDR export keeps the escaped email',
  )
})

test('inline / codeSpan: one redact-then-escape order; non-PII metacharacters stay escaped', () => {
  assertNoPii(inline(PII_GOAL, ZDR))
  assertNoPii(codeSpan(PII_GOAL, ZDR))
  assert.equal(inline('order_items (v2) #3 <b>', ZDR), 'order\\_items \\(v2\\) \\#3 &lt;b&gt;')
  assert.equal(inline('order_items (v2) #3', PLAIN), 'order\\_items \\(v2\\) \\#3')
  const secrets = [{ value: PERSONA_SECRET, placeholder: '[redacted:persona]' }]
  const withSecret = inline(`token ${PERSONA_SECRET}`, { secrets, zdr: false })
  assert.ok(!withSecret.includes(PERSONA_SECRET))
})

test('leads.json and the Markdown leads appendix redact under the same export policy', t => {
  const store = makeStore(t)
  const { runId } = setupReportedRun(store, 'Lead export audit')
  store.upsertVerificationLead({
    runId,
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: `/api/users/${EMAIL}/export/42`,
    operationKey: 'GET /api/users/{email}/export',
    vulnClass: 'idor',
    oracle: 'tenant_isolation',
    missingFact: `replay bearer ${PERSONA_SECRET} owner ${PHONE_A}`,
    exchangeIds: ['ex-1'],
  })
  const stored = selectStoredLeads(store.listVerificationLeadsForRun(runId))
  assert.equal(stored.length, 1)
  const run = store.run(runId)
  const zdrPolicy = loadExportRedactionPolicy(store, run, {
    zdr: true,
    extraSecrets: [],
    context: 'test',
  })
  const zdrJson = formatUnverifiedLeadsJson(runId, [], stored, zdrPolicy)
  assertNoPii(zdrJson)
  assert.ok(!zdrJson.includes(PERSONA_SECRET), 'leads.json leaks the persona secret')
  const zdrAppendix = buildUnverifiedLeadsAppendix([], stored, zdrPolicy).join('\n')
  assertNoPii(zdrAppendix)
  assert.ok(!zdrAppendix.includes(PERSONA_SECRET))

  // Clean twin: non-ZDR still scrubs the keyring secret but keeps the legitimate path / structure.
  const plainPolicy = loadExportRedactionPolicy(store, run, {
    zdr: false,
    extraSecrets: [],
    context: 'test',
  })
  const doc = JSON.parse(formatUnverifiedLeadsJson(runId, [], stored, plainPolicy)) as {
    schema: string
    confirmed: boolean
    unverifiedLeadsCount: number
    leads: Array<{ pathTemplate: string; missingFact: string; exchangeIds: string[] }>
  }
  assert.equal(doc.schema, 'kovo.unverified-leads/v1')
  assert.equal(doc.confirmed, false)
  assert.equal(doc.unverifiedLeadsCount, 1)
  assert.equal(doc.leads[0]!.pathTemplate, `/api/users/${EMAIL}/export/{id}`)
  assert.deepEqual(doc.leads[0]!.exchangeIds, ['ex-1'])
  assert.ok(!doc.leads[0]!.missingFact.includes(PERSONA_SECRET))
})

/** Static guard: Markdown escaping lives in one private helper whose only input is `redactExportText(...)`. */
test('static guard: every export formatter redacts before escaping through the shared primitive', () => {
  const exportDir = 'src/server/app/export'
  const files = [
    ...readdirSync(exportDir)
      .filter(f => f.endsWith('.ts'))
      .map(f => join(exportDir, f)),
    'src/server/report-export.ts',
  ]
  const isEscapeReplacement = (node: ts.Node) =>
    ts.isStringLiteralLike(node) && (node.text === '\\$&' || node.text === '&amp;')
  const escapeSites: string[] = []
  const rawRedactImports: string[] = []
  let escapeHelperExported = false
  const escapeHelperArgs: ts.Expression[] = []
  for (const file of files) {
    const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const callee = node.expression
        if (
          ts.isPropertyAccessExpression(callee) &&
          ['replace', 'replaceAll'].includes(callee.name.text)
        ) {
          if (node.arguments.some(isEscapeReplacement)) {
            const fn = ts.findAncestor(node, ts.isFunctionDeclaration)
            escapeSites.push(`${file}:${fn?.name?.text ?? '<anonymous>'}`)
          }
        }
        if (ts.isIdentifier(callee) && callee.text === 'escapeMarkdownInline')
          escapeHelperArgs.push(node.arguments[0]!)
      }
      if (ts.isFunctionDeclaration(node) && node.name?.text === 'escapeMarkdownInline') {
        escapeHelperExported = Boolean(
          node.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword),
        )
      }
      if (ts.isImportDeclaration(node) && /\/redact\.ts'$/.test(node.moduleSpecifier.getText(sf))) {
        const named = node.importClause?.namedBindings
        if (
          named &&
          ts.isNamedImports(named) &&
          /^(report-export|leads-export)/.test(file.split('/').pop()!)
        ) {
          for (const el of named.elements) {
            if (['redact', 'redactZdr', 'redactPii'].includes(el.name.text))
              rawRedactImports.push(`${file}:${el.name.text}`)
          }
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }
  assert.deepEqual(escapeSites, [
    `${exportDir}/report-export-markdown.ts:escapeMarkdownInline`,
    `${exportDir}/report-export-markdown.ts:escapeMarkdownInline`,
  ])
  assert.equal(
    escapeHelperExported,
    false,
    'escape helper must stay private to the redact-first wrapper',
  )
  assert.ok(escapeHelperArgs.length >= 1)
  for (const arg of escapeHelperArgs) {
    assert.ok(
      ts.isCallExpression(arg) &&
        ts.isIdentifier(arg.expression) &&
        arg.expression.text === 'redactExportText',
      'escapeMarkdownInline input must be redactExportText(...)',
    )
  }
  assert.deepEqual(
    rawRedactImports,
    [],
    'Markdown formatters redact only through redactExportText (policy-aware)',
  )
})

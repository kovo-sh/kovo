/**
 * Deep Audit R2 L09 P0-1/P0-2/P0-3: export redaction runs on structured leaves BEFORE serialization (no
 * post-serialization regex pass over SARIF / advisory JSON), large exports are chunk-redacted instead of truncated,
 * and Markdown + SARIF downloads share one explicit `RedactionPolicy` (`KOVO_ZDR_MODE`) with a fail-closed keyring.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createPersona, newProject, newRun } from '../src/domain.ts'
import type { ActionContext } from '../src/server/app/action-context.ts'
import { redactDeep } from '../src/server/app/export/sarif-export-redact.ts'
import type { SarifFix } from '../src/server/app/export/sarif-export-types.ts'
import { buildCoverageGapReport } from '../src/server/app/export/coverage-gaps/coverage-gaps.ts'
import { reportsRpc } from '../src/server/app/rpc/reports.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { RedactionUnavailableError } from '../src/server/core/result/stage-result.ts'
import { MAX_REDACT_INPUT_BYTES } from '../src/server/core/redact/redact-heuristic.ts'
import { redactExportText, splitForRedaction } from '../src/server/redact.ts'
import {
  exportReportMarkdown,
  exportReportText,
  exportRunReceiptBundle,
} from '../src/server/report-export.ts'
import { redactCredentialText } from '../src/secret-redaction.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import { mintSourceEvidence } from './helpers/source-evidence-verdict.ts'

const ORIGIN = 'https://da2-export.example.test'
const PERSONA_SECRET = 'da2-persona-bearer-0001-zz'
const PII_EMAIL = 'owner.da2@example.test'

function makeStore(t: test.TestContext): { dir: string; store: Store } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-da2-export-'))
  const store = new Store(dir)
  t.after(() => {
    try {
      store.close()
    } catch (error) {
      void error
    }
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, store }
}

function setupReportedRun(store: Store, goal: string, withPersona: boolean) {
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'DA2',
      environment: 'public',
      seeds: [ORIGIN],
    }),
  )
  const persona = withPersona
    ? createProjectPersona(
        store,
        createPersona.parse({
          requestId: randomUUID(),
          projectId: project.id,
          handle: 'da2_member',
          roleLabel: 'DA2 Member',
          originAllowlist: [ORIGIN],
          authKind: 'bearer',
          secret: PERSONA_SECRET,
        }),
      )
    : null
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
    ...(persona ? { approvedPersonaIds: [persona.id] } : {}),
  })
  const reportId = store.writeReport(store.run(created.id), false)
  return { runId: created.id, reportId, personaId: persona?.id ?? null }
}

function withZdrEnv<T>(value: string | undefined, fn: () => T): T {
  const prev = process.env.KOVO_ZDR_MODE
  if (value === undefined) delete process.env.KOVO_ZDR_MODE
  else process.env.KOVO_ZDR_MODE = value
  try {
    return fn()
  } finally {
    if (prev === undefined) delete process.env.KOVO_ZDR_MODE
    else process.env.KOVO_ZDR_MODE = prev
  }
}

test('P0-1: structured SARIF redaction keeps verified fix code byte-identical and scrubs prose/keys', () => {
  const code = 'const token = req.headers[\'x-api-key\']\nconst cfg = { "password": "\\\\" }\n'
  const fix: SarifFix = {
    description: { text: `Rotate ${PERSONA_SECRET} after patching` },
    artifactChanges: [
      {
        artifactLocation: { uri: 'src/app.ts' },
        replacements: [
          { deletedRegion: { startLine: 1, endLine: 1 }, insertedContent: { text: code } },
        ],
      },
    ],
  }
  const secrets = [{ value: PERSONA_SECRET, placeholder: '[redacted:persona]' }]
  const out = redactDeep(
    {
      results: [
        { fixes: [fix], properties: { apiToken: 'plain-value', note: `leak ${PERSONA_SECRET}` } },
      ],
    },
    { zdr: false, secrets },
  )
  const result = out.results[0]!
  assert.equal(result.fixes[0]!.artifactChanges[0]!.replacements[0]!.insertedContent.text, code)
  assert.doesNotMatch(result.fixes[0]!.description.text, new RegExp(PERSONA_SECRET))
  assert.equal(
    result.properties.apiToken,
    '[redacted]',
    'credential-keyed leaves are scrubbed structurally',
  )
  assert.doesNotMatch(result.properties.note, new RegExp(PERSONA_SECRET))
  // Serialization happens after redaction, so the JSON always re-parses to the same object.
  assert.deepEqual(JSON.parse(JSON.stringify(out)), out)
})

test('SARIF redactDeep rides redactJsonTree: number/boolean literals and ZDR PII-named keys never leak', () => {
  const numericSecret = 987654321
  const secrets = [{ value: String(numericSecret), placeholder: '[redacted:pin]' }]
  const input = {
    results: [
      {
        properties: {
          note: numericSecret,
          ok: true,
          ssn: 'plain-id-value',
          card: 4111111111111111,
        },
      },
    ],
  }
  const plain = redactDeep(input, { zdr: false, secrets }).results[0]!.properties
  assert.equal(plain.note, '[redacted:pin]', 'an exact secret stored as a JSON number is scrubbed')
  assert.equal(plain.ok, true)
  assert.equal(plain.ssn, 'plain-id-value', 'PII-named keys are a ZDR-only class')
  const zdr = redactDeep(input, { zdr: true, secrets }).results[0]!.properties
  assert.equal(zdr.note, '[redacted:pin]')
  assert.equal(zdr.ssn, '[pii:redacted]', 'ZDR scrubs PII-named keys structurally')
  assert.equal(zdr.card, '[pii:card]', 'ZDR scrubs a Luhn-valid card stored as a JSON number')
  assert.deepEqual(JSON.parse(JSON.stringify(zdr)), zdr)
})

test('coverage-gap summaries scrub signed-URL params in both modes and PII only under ZDR', t => {
  const { store } = makeStore(t)
  const { runId } = setupReportedRun(store, 'Assess coverage gaps', false)
  const path = '/files/report.pdf?page=2&X-Amz-Signature=abc123def456'
  store.event(runId, 'broker.origin_quarantined', `Stalled on ${path} for ${PII_EMAIL}`, {
    origin: ORIGIN,
  })
  const secrets = [{ value: PERSONA_SECRET, placeholder: '[redacted:persona]' }]
  store.event(runId, 'broker.persona_auth.degraded', `Rejected ${PERSONA_SECRET}`, {
    origin: ORIGIN,
  })
  for (const zdr of [false, true]) {
    const { gaps } = buildCoverageGapReport(store, runId, { zdr, secrets })
    const host = gaps.find(g => g.kind === 'host_skipped')!.summary
    assert.ok(host.includes('page=2&X-Amz-Signature=[redacted]'), host)
    assert.doesNotMatch(host, /abc123def456/)
    assert.equal(host.includes(PII_EMAIL), !zdr, 'PII scrubbing is a ZDR-only class')
    const auth = gaps.find(g => g.kind === 'auth_failed')!.summary
    assert.ok(auth.includes('Rejected [redacted:persona]'), auth)
  }
})

test('P0-1: exportReportSarif content is exactly the serialized redacted log (no post-serialization pass)', t => {
  const { store } = makeStore(t)
  // A goal whose redaction would meet JSON escapes if it ran over serialized text.
  const goal = `Assess "quoted" \\ path token=${PERSONA_SECRET} for ${PII_EMAIL}`
  const { runId, reportId } = setupReportedRun(store, goal, true)
  const sarif = withZdrEnv(undefined, () => exportReportSarif(store, runId, reportId))
  assert.equal(sarif.content, JSON.stringify(sarif.log, null, 2) + '\n')
  assert.deepEqual(JSON.parse(sarif.content), sarif.log)
  assert.doesNotMatch(sarif.content, new RegExp(PERSONA_SECRET))
  assert.match(String(sarif.log.runs[0]!.properties!.goal), /"quoted" \\ path/)
})

test('P0-2: large exports are redacted chunk-by-chunk, never truncated', () => {
  const pem =
    '-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n-----END PRIVATE KEY-----\n'
  const small = `line one\n${pem}tail line\n`
  for (const max of [4, 16, 40, 64, 105, 4096]) {
    assert.equal(splitForRedaction(small, max).join(''), small)
  }
  // A PEM block that fits the ceiling is moved whole into the next chunk instead of being split.
  assert.deepEqual(splitForRedaction(small, 105), ['line one\n', pem, 'tail line\n'])

  const filler = 'ordinary report prose line that is safe to keep verbatim\n'
  const body = filler.repeat(Math.ceil((MAX_REDACT_INPUT_BYTES + 4096) / filler.length))
  const text = `head ${PERSONA_SECRET}\n${body}tail ${PERSONA_SECRET} ${PII_EMAIL}\n`
  assert.ok(text.length > MAX_REDACT_INPUT_BYTES)
  const secrets = [{ value: PERSONA_SECRET, placeholder: '[redacted:persona]' }]
  const out = redactExportText(text, { zdr: true, secrets })
  assert.doesNotMatch(out, /\[truncated\]/)
  assert.doesNotMatch(out, new RegExp(PERSONA_SECRET))
  assert.ok(out.endsWith('[pii:email]\n'), 'the tail beyond the per-call ceiling is still redacted')
  assert.ok(out.includes(body), 'safe prose across chunk boundaries survives unchanged')
})

test('P0-3: Markdown and SARIF RPC downloads share KOVO_ZDR_MODE; unset falls back to the env', t => {
  const { store } = makeStore(t)
  const { runId, reportId } = setupReportedRun(store, `Assess contact ${PII_EMAIL}`, false)
  const ctx = { store: () => store } as unknown as ActionContext
  const download = () => ({
    md: reportsRpc.downloadReportMarkdown(ctx, { runId, reportId }).content,
    sarif: reportsRpc.exportSarif(ctx, { runId, reportId }).content,
    cliMd: exportReportMarkdown(store, runId, reportId).content,
    cliSarif: exportReportSarif(store, runId, reportId).content,
  })
  const zdrOn = withZdrEnv('1', download)
  for (const [surface, content] of Object.entries(zdrOn)) {
    assert.doesNotMatch(
      content,
      new RegExp(PII_EMAIL.replace(/\./g, '\\.')),
      `${surface} under ZDR`,
    )
    // Markdown redacts raw copy before escaping, so its placeholder renders Markdown-escaped (`\[pii:email\]`).
    assert.match(content, /\\?\[pii:email\\?\]/, `${surface} under ZDR`)
  }
  const zdrOff = withZdrEnv(undefined, download)
  for (const [surface, content] of Object.entries(zdrOff)) {
    assert.ok(content.includes(PII_EMAIL), `${surface} without ZDR keeps non-secret prose`)
  }
  // An explicit caller choice wins over the env.
  const explicit = withZdrEnv(
    '1',
    () => exportReportMarkdown(store, runId, reportId, { zdr: false }).content,
  )
  assert.ok(explicit.includes(PII_EMAIL))
})

test('Markdown report and SARIF RPC: a reviewed Tier 3 row ships redacted; an unreviewed stored lead never does', t => {
  const { store } = makeStore(t)
  const { runId, reportId } = setupReportedRun(store, 'Assess tiers', true)
  store.upsertVerificationLead({
    runId,
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/unreviewed',
    operationKey: 'GET /api/unreviewed',
    vulnClass: 'idor',
    oracle: 'cross_tenant_read',
    exchangeIds: ['ex-1'],
  })
  store.recordSourceEvidencedFinding(
    runId,
    {
      sourceLeadRef: 'board-1',
      origin: ORIGIN,
      method: 'POST',
      pathTemplate: '/api/webhooks/billing',
      operationKey: 'POST /api/webhooks/billing',
    },
    mintSourceEvidence(
      { intakeSource: 'board_lead', wireWitness: null },
      `The handler accepts ${PERSONA_SECRET} from any caller.`,
    ),
    'test-model',
    () => false,
  )
  const ctx = { store: () => store } as unknown as ActionContext
  const md = reportsRpc.downloadReportMarkdown(ctx, { runId, reportId }).content
  assert.match(md, /### Tier 3: Source-Evidenced \(1\)/)
  assert.ok(md.includes('src/routes/webhooks.ts:42-68'))
  const sarif = reportsRpc.exportSarif(ctx, { runId, reportId }).content
  assert.match(sarif, /"tierSection": "source_evidenced"/)
  for (const text of [md, sarif]) {
    assert.ok(!text.includes(PERSONA_SECRET))
    assert.ok(!text.includes('/api/unreviewed'))
  }
})

test('P0-3: unreadable persona vault credential fails Markdown, SARIF and receipt exports closed', t => {
  const { dir, store } = makeStore(t)
  const { runId, reportId, personaId } = setupReportedRun(store, 'Assess keyring', true)
  assert.ok(exportReportMarkdown(store, runId, reportId).content.length > 0)
  const row = store.client
    .prepare('SELECT credential_id AS cid FROM personas WHERE id = ?')
    .get(personaId) as { cid: string }
  chmodSync(join(dir, 'credentials', row.cid), 0o644)
  for (const run of [
    () => exportReportMarkdown(store, runId, reportId),
    () => exportReportSarif(store, runId, reportId),
    () => exportRunReceiptBundle(store, runId),
  ]) {
    assert.throws(run, (error: unknown) => {
      assert.ok(error instanceof RedactionUnavailableError)
      assert.deepEqual(error.sources, ['keyring.persona_secrets'])
      assert.doesNotMatch(error.message, new RegExp(PERSONA_SECRET))
      return true
    })
  }
})

// --- Plain-text report export: server-side, exact-secret + ZDR redaction ----------------------------------------

test('plain-text report export scrubs exact stored secrets the client pattern redactor cannot know', t => {
  const { store } = makeStore(t)
  const { runId, reportId } = setupReportedRun(
    store,
    `Assess ${PERSONA_SECRET} for ${PII_EMAIL}`,
    true,
  )
  // A bare secret value carries no credential shape: only the run's stored keyring can recognise it.
  assert.ok(redactCredentialText(`Assess ${PERSONA_SECRET}`).includes(PERSONA_SECRET))
  const text = withZdrEnv(undefined, () => exportReportText(store, runId, reportId))
  assert.equal(text.filename, `kovo-report-${runId.slice(0, 8)}-v1.txt`)
  assert.match(text.content, /^Kovo (?:partial|complete) report • Version 1\n/)
  for (const heading of ['\nFindings\n', '\nCoverage\n', '\nCoverage gaps'])
    assert.ok(text.content.includes(heading), heading)
  assert.doesNotMatch(text.content, new RegExp(PERSONA_SECRET))
  assert.ok(text.content.includes(PII_EMAIL), 'non-secret prose survives without ZDR')
})

test('plain-text report export honours KOVO_ZDR_MODE through the RPC like Markdown and SARIF', t => {
  const { store } = makeStore(t)
  const { runId, reportId } = setupReportedRun(store, `Assess contact ${PII_EMAIL}`, false)
  const ctx = { store: () => store } as unknown as ActionContext
  const rpc = () => reportsRpc.exportReportText(ctx, { runId, reportId }).content
  const zdrOn = withZdrEnv('1', rpc)
  assert.doesNotMatch(zdrOn, new RegExp(PII_EMAIL.replace(/\./g, '\\.')))
  assert.match(zdrOn, /\[pii:email\]/)
  assert.ok(withZdrEnv(undefined, rpc).includes(PII_EMAIL))
  assert.ok(
    withZdrEnv(
      '1',
      () => exportReportText(store, runId, reportId, { zdr: false }).content,
    ).includes(PII_EMAIL),
  )
})

test('plain-text report export fails closed on an unreadable persona vault credential', t => {
  const { dir, store } = makeStore(t)
  const { runId, reportId, personaId } = setupReportedRun(store, 'Assess keyring', true)
  assert.ok(exportReportText(store, runId, reportId).content.length > 0)
  const row = store.client
    .prepare('SELECT credential_id AS cid FROM personas WHERE id = ?')
    .get(personaId) as { cid: string }
  chmodSync(join(dir, 'credentials', row.cid), 0o644)
  assert.throws(
    () => exportReportText(store, runId, reportId),
    (error: unknown) => error instanceof RedactionUnavailableError,
  )
})

/**
 * `kovo runs export` must hand on code as code: the server keeps the inserted text of an approved patch byte-identical in
 * SARIF `fixes[]`, so the copy in the user's repo must too, and a cited snippet must stay readable. Real server SARIF
 * builder -> real CLI export into a temp dir.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import type { SarifFindingInput } from '../src/server/app/export/sarif-export-types.ts'
import { buildSarifLog } from '../src/server/sarif-export.ts'

const CLI_SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const load = (name: string): Promise<any> => import(pathToFileURL(join(CLI_SRC, name)).href)
const { exportRunToRepo } = await load('run-export.mjs')
const { findingDetail, formatFixPrompt, redactCode } = await load('fix-prompt.mjs')

const ORIGIN = 'http://app.test'
const RUN_ID = '22222222-2222-4222-8222-222222222222'
const HEADER_SECRET = 'kovoTESThdr0a1b2c3d4'
const PROJECTION = { disposition: 'confirmed', effectiveSeverity: 'high', excludedReason: null }

type T = { after: (fn: () => void) => void }

const finding = {
  id: 'f1',
  runId: RUN_ID,
  severity: 'high',
  status: 'confirmed',
  title: 'Invoice read across tenants',
  category: 'bola',
  origin: ORIGIN,
  cwe: 'CWE-639',
  reason: `User A read the invoice of user B (Authorization: Bearer ${HEADER_SECRET}).`,
  impact: 'Cross-tenant read.',
  remediation: 'Check invoice ownership.',
  verification: 'Replayed as user A.',
  exchangeIds: [],
  createdAt: 0,
}

/** The SARIF the server emits for an approved patch that inserts `line`. */
function serverSarif(line: string) {
  return buildSarifLog({
    runId: RUN_ID,
    reportVersion: 1,
    goal: 'g',
    capabilityTier: 2,
    scopeRevision: 1,
    goalRevision: 1,
    approvedOrigins: [ORIGIN],
    findings: [finding as unknown as SarifFindingInput],
    patches: [
      {
        id: 'patch-0001',
        findingId: 'f1',
        repo: 'app-a',
        status: 'approved',
        diff: `--- a/src/ctx.ts\n+++ b/src/ctx.ts\n@@ -1,2 +1,3 @@\n const ctx = {\n+${line}\n }\n`,
      },
    ],
  })
}

const insertedText = (log: any): string =>
  log.runs[0].results[0].fixes[0].artifactChanges[0].replacements[0].insertedContent.text

/** The files of an export, read back from the repo. */
async function exported(
  t: T,
  content: string,
  found: object = finding,
): Promise<(name: string) => string> {
  const root = mkdtempSync(join(tmpdir(), 'kovo-export-code-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const result = await exportRunToRepo({
    home: join(root, 'home'),
    cwd: repo,
    nowMs: Date.UTC(2026, 11, 1),
    runData: { run: { id: RUN_ID }, findings: [{ ...found, projection: PROJECTION }] },
    sarifContent: content,
    reportable: [{ id: 'f1', severity: 'high', status: 'confirmed' }],
    repo: { kind: 'flag', repo },
    endedAt: null,
    dashboardUrl: 'http://127.0.0.1/run',
    reproductions: { kind: 'not_given', reason: 'none' },
    live: { kind: 'given', findings: [], sourceOnly: 0 },
  })
  assert.equal(result.kind, 'written')
  return name => readFileSync(join(result.dir, name), 'utf8')
}

const exportedSarif = async (t: T, content: string): Promise<string> =>
  (await exported(t, content))('findings.sarif')

for (const line of [
  '  owner: await getOwner(req),', // control: an ordinary property name
  '  session: await getSession(req),',
  '  key: user.id,',
  '  token: await issueToken(user),',
]) {
  test(`findings.sarif keeps the verified patch line \`${line.trim()}\` byte-identical`, async t => {
    const log = serverSarif(line)
    const verified = `const ctx = {\n${line}\n}\n`
    assert.equal(insertedText(log), verified, 'the server emits the verified code unchanged')
    const sarif = await exportedSarif(t, JSON.stringify(log))
    assert.equal(insertedText(JSON.parse(sarif)), verified)
  })
}

test('a credential in the prose of the exported SARIF is still masked', async t => {
  const log: any = serverSarif('  owner: await getOwner(req),')
  log.runs[0].results[0].message.text = `Cookie: sid=${HEADER_SECRET}`
  assert.ok(!(await exportedSarif(t, JSON.stringify(log))).includes(HEADER_SECRET))
})

test('a cited source snippet keeps an expression under a property named `key`', () => {
  const snippet = 'db.invoice.find({ key: user.id })'
  const codeLocations = [{ repo: 'app-a', file: 'src/a.ts', startLine: 1, endLine: 1, snippet }]
  const detail = findingDetail({ ...finding, projection: PROJECTION, codeLocations }, {}, RUN_ID)
  assert.equal(detail.codeLocations[0].snippet, snippet)
})

// Assembled at run time, so no secret scanner sees a credential in this file.
const STRIPE = ['sk', 'live', 'kovoTEST0a1b2c3d4e5f6g7h8'].join('_')
const PEM = [
  `-----${'BEGIN'} PRIVATE KEY-----`,
  'MIIEkovoTEST'.padEnd(64, 'a1B2c3D4'),
  `-----${'END'} PRIVATE KEY-----`,
].join('\n')
const JWT = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJrb3ZvLXRlc3QifQ', 'kovoTESTsig0a1b2c3'].join('.')

test('findings.sarif masks a private key and a known token in the code of a patch, and nothing beside them', async t => {
  const log: any = serverSarif('  owner: await getOwner(req),')
  const code = (pem: string, token: string) =>
    `const pem = \`${pem}\`\nconst stripe = { key: '${token}', session: req.session }\n`
  log.runs[0].results[0].fixes[0].artifactChanges[0].replacements[0].insertedContent.text = code(
    PEM,
    STRIPE,
  )
  assert.equal(
    insertedText(JSON.parse(await exportedSarif(t, JSON.stringify(log)))),
    code('[redacted]', '[redacted]'),
  )
})

test('the snippets of findings.sarif are code, and a message beside them is prose', async t => {
  const log: any = serverSarif('  owner: await getOwner(req),')
  const text = 'load({ key: user.id, token=next() })'
  const physicalLocation = {
    artifactLocation: { uri: 'src/a.ts' },
    region: { startLine: 2, snippet: { text } },
    contextRegion: { startLine: 1, snippet: { text } },
  }
  log.runs[0].results[0].locations = [
    { physicalLocation, message: { text: `Cookie: sid=${HEADER_SECRET}` } },
  ]
  const [location] = JSON.parse(await exportedSarif(t, JSON.stringify(log))).runs[0].results[0]
    .locations
  assert.deepEqual(location, { physicalLocation, message: { text: 'Cookie: [redacted]' } })
})

test('findings.json and the fix prompt keep a cited snippet, and mask a header in the prose around it', async t => {
  const snippet = 'const ctx = {\n  session: await getSession(req),\n  key: user.id,\n}'
  const label = `Cookie: sid=${HEADER_SECRET}`
  const found = {
    ...finding,
    codeLocations: [{ repo: 'app-a', file: 'src/a.ts', startLine: 1, endLine: 4, snippet, label }],
  }
  const read = await exported(t, JSON.stringify(serverSarif('  owner: 1,')), found)
  assert.equal(JSON.parse(read('findings.json')).findings[0].codeLocations[0].snippet, snippet)
  const prompt: string = formatFixPrompt(
    findingDetail({ ...found, projection: PROJECTION }, {}, RUN_ID),
  )
  assert.ok(prompt.includes(`\n\`\`\`\n${snippet}\n\`\`\``), prompt)
  for (const text of [read('findings.json'), read('report.md'), prompt])
    assert.ok(!text.includes(HEADER_SECRET))
  // The prompt masks by itself too: a detail that no one has redacted.
  const [location] = found.codeLocations
  const raw = formatFixPrompt({
    ...finding,
    codeLocations: [{ ...location, snippet: `key: '${STRIPE}'` }],
  })
  assert.ok(raw.includes("\n```\nkey: '[redacted]'\n```"), raw)
  assert.ok(!raw.includes(HEADER_SECRET))
})

test('in code only the shape of a value makes it a secret', () => {
  for (const [secret, masked] of [
    [`verify('${JWT}')`, "verify('[redacted]')"],
    ["connect('postgres://app:kovoTESTpw9@db/app')", "connect('postgres://app:[redacted]@db/app')"],
  ])
    assert.equal(redactCode(secret), masked)
  for (const code of [
    'connect(`postgres://${env.DB_USER}:${env.DB_PASSWORD}@db/app`)',
    'DATABASE_URL: postgres://app:$DB_PASSWORD@db/app',
    'f"postgres://{user}:{password}@db/app"',
    `pem.replace('-----${'BEGIN'} PRIVATE KEY-----', '').replace('-----${'END'} PRIVATE KEY-----', '')`,
    'Token nextToken = lexer.next();',
    `FROM node@sha256:${'0a1b2c3d'.repeat(8)}`,
    '{"password": "string", "token": "string"}',
  ])
    assert.equal(redactCode(code), code)
})

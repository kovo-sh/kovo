/**
 * What `kovo runs export` says of the app's code: a patch is code that somebody applies, so the copy in the user's repo is
 * byte-identical to the one the server verified. A cited line is named by its place and never quoted: it can hold a password.
 * The fingerprints a tool compares findings by are the server's own, and a list of places that is cut says so.
 * Real server SARIF builder -> real CLI export into a temp dir.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import type { SarifFindingInput } from '../src/server/app/export/sarif-export-types.ts'
import { buildSarifLog } from '../src/server/sarif-export.ts'
import { validateSarif21 } from './v3-fullstack-lab/sarif-validate.ts'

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
function serverSarif(line: string, found: object = finding) {
  return buildSarifLog({
    runId: RUN_ID,
    reportVersion: 1,
    goal: 'g',
    capabilityTier: 2,
    scopeRevision: 1,
    goalRevision: 1,
    approvedOrigins: [ORIGIN],
    findings: [found as unknown as SarifFindingInput],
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
  `  const password = 'kovo test:pw'`,
]) {
  test(`findings.sarif keeps the verified patch line \`${line.trim()}\` byte-identical`, async t => {
    const log = serverSarif(line)
    const verified = `const ctx = {\n${line}\n}\n`
    assert.equal(insertedText(log), verified, 'the server emits the verified code unchanged')
    const sarif = await exportedSarif(t, JSON.stringify(log))
    assert.equal(insertedText(JSON.parse(sarif)), verified)
    const [{ deletedRegion, insertedContent }] =
      JSON.parse(sarif).runs[0].results[0].fixes[0].artifactChanges[0].replacements
    const source = ['const ctx = {', '}', 'next()', '']
    source.splice(
      deletedRegion.startLine - 1,
      deletedRegion.endLine - deletedRegion.startLine + 1,
      ...insertedContent.text.split('\n').slice(0, -1),
    )
    assert.equal(source.join('\n'), `${verified}next()\n`, 'the patch applies to the file')
  })
}

test('a credential in the prose of the exported SARIF is still masked', async t => {
  const log: any = serverSarif('  owner: await getOwner(req),')
  log.runs[0].results[0].message.text = `Cookie: sid=${HEADER_SECRET}`
  assert.ok(!(await exportedSarif(t, JSON.stringify(log))).includes(HEADER_SECRET))
})

test('findings.sarif keeps the fingerprints of a result, and masks a 64-digit hex number in every other field', async t => {
  const log: any = serverSarif('  owner: 1,')
  const [result] = log.runs[0].results
  assert.match(result.partialFingerprints['kovo/v3/fingerprint'], /^[0-9a-f]{64}$/)
  const session = '0a1b2c3d'.repeat(8)
  result.fingerprints = { 'kovo/v3': 'b'.repeat(64) }
  const kept = structuredClone([result.partialFingerprints, result.fingerprints])
  // The same field names elsewhere, and a value there that is more than a hash, are no fingerprint.
  result.partialFingerprints.text = `sent ${session}`
  result.message.text = `sent ${session}`
  result.properties.partialFingerprints = { a: session }
  result.properties.kovo.seen = session
  log.runs[0].properties = { fingerprints: { a: session }, seen: [session] }
  const text = await exportedSarif(t, JSON.stringify(log))
  assert.ok(!text.includes(session), text)
  const [written] = JSON.parse(text).runs[0].results
  const { text: masked, ...partial } = written.partialFingerprints
  assert.deepEqual([partial, written.fingerprints], kept)
  assert.equal(masked, 'sent [redacted]')
})

test('report.md says how many places of a finding it leaves out, as the fix brief does, and nothing when it has all', async t => {
  for (const [places, sentence] of [
    [12, '- … 2 more source location(s) omitted'],
    [10, null],
  ] as const) {
    const codeLocations = Array.from({ length: places }, (_, i) => ({
      ...{ repo: 'app-b', file: `src/${i}.ts`, startLine: 1, endLine: 2 },
    }))
    const found = { ...finding, codeLocations }
    const report = (await exported(t, JSON.stringify(serverSarif('  owner: 1,', found)), found))(
      'report.md',
    )
    const brief: string = formatFixPrompt(
      findingDetail({ ...found, projection: PROJECTION }, {}, RUN_ID),
    )
    assert.equal(report.match(/^- \*\*Source:\*\* /gm)?.length, 10)
    if (sentence === null) assert.doesNotMatch(report + brief, /omitted/)
    else {
      assert.ok(report.includes(`\`src/9.ts:1\`\n${sentence}\n- **Severity:**`), report)
      assert.ok(brief.includes(`\n${sentence}\n`), brief)
    }
  }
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

// A password of no known shape, in each way a language writes `name, sign, quoted value`.
const PASSWORD = 'kovo test:pw'
const hardCoded = (value: string): string =>
  [
    `const dbPassword = '${value}'`,
    `  apiKey: "${value}",`,
    `password: '${value}'`,
    `API_KEY="${value}"`,
    `const token = \`${value}\``,
    `{"client_secret": "${value}", 'password' => '${value}', :secret => "${value}"}`,
    `dbPassword := "${value}"`,
    `config['password'] = '${value}'`,
    `"spring.datasource.password": "${value}"`,
    `const password: string | null = '${value}'`,
    `if debug: password = "${value}"`,
    `const secret =\n  '${value}'`,
    `password = """${value}"""`,
    `password = b'${value}'`,
    `# it's here: password = '${value}'`,
    `send('{"password":"${value}"}')`,
    `send("{\\"password\\":\\"${value}\\"}")`,
  ].join('\n')

const SETTINGS: ((value: string) => string)[] = [
  v => `PORT=3000\nexport DB_PASSWORD=${v} # local\r\n# API_KEY=${v}\nTOKEN=${v}`,
  v => `DB_PASSWORD=${v}`,
  v => `DB_PASSWORD=${v}`,
  v => `DB_PASSWORD="${v}" A='b'`,
  v => `db:\n  user: app\n  password: ${v} # local\n  port: 1`,
  v => `env:\n  - DB_PASSWORD=${v}\n  - "API_KEY=${v}"\n  - 'TOKEN=${v}'`,
  v => `db: { user: app, password: ${v}, port: 1 }`,
  v => `- password: |\n    ${v}\n  user: app`,
  v => `[db]\npassword = ${v} ; local\nuser = app`,
  v => `password: ${v}`,
  v => `password = ${v}`,
  v => `spring.datasource.password=${v}`,
  v => `password = ${v}\nauth = "${v}" # local`,
  v => `FROM node\nENV PORT=1 DB_PASSWORD="${v}" \\\n  API_KEY='${v}' A=b\nRUN x`,
  v => `ENV DB_PASSWORD ${v}\nENV A b`,
]

const fallbacks = (value: string): string =>
  [
    `const a = process.env.API_KEY || '${value}'`,
    `const b = { password: options.pw ?? "${value}" }`,
    `c = os.environ.get("DB_PASSWORD", "${value}")`,
    `d = ENV.fetch('TOKEN', '${value}')`,
    `e = System.getenv().getOrDefault("API_KEY", "${value}")`,
    `const f = process.env['API_KEY'] ?? '${value}'`,
    `$g = getenv('DB_PASSWORD') ?: '${value}';`,
    `password = os.getenv("DB_PW", "${value}")`,
    `const password = process.env["DB_PW"] || fallback || '${value}'`,
    `'password' => env('DB_PW', '${value}'),`,
    `config.secret ??= '${value}'`,
    `const token = process.env.X ||\n  '${value}'`,
  ].join('\n')

const headers = (value: string): string =>
  [
    `Authorization: Bearer ${value}`,
    `Cookie: sid=${value}`,
    `fetch(url, { headers: { 'X-Api-Key': '${value}', Authorization: 'Basic ${value}' } })`,
    `curl -H "Authorization: Token ${value}" -b 'sid=${value}'`,
    `req.setHeader('Cookie', 'sid=${value}')`,
  ].join('\n')

test('no file of an export and no fix brief quotes a cited line, and each names its place', async t => {
  const cited = [
    { file: 'src/a.ts', snippet: hardCoded(PASSWORD) },
    { file: 'src/b.ts', snippet: fallbacks(PASSWORD) },
    { file: 'src/c.ts', snippet: headers(PASSWORD) },
    { file: 'src/d.ts', snippet: [PEM, STRIPE, JWT].join('\n') },
    // `findings.json` holds the first ten places, so each of these has the lines of several.
    ...[0, 1, 2, 3, 4].map(n => ({
      file: `config/${n}.yml`,
      snippet: SETTINGS.filter((_, i) => i % 5 === n)
        .map(lines => lines(PASSWORD))
        .join('\n'),
    })),
  ]
  const label = `Cookie: sid=${HEADER_SECRET}`
  const codeLocations = cited.map((c, i) => ({
    repo: 'app-b',
    startLine: i + 2,
    endLine: i + 9,
    ...c,
    label,
  }))
  const found = { ...finding, codeLocations }
  const current: any = serverSarif('  owner: 1,', found)
  assert.ok(!JSON.stringify(current).includes('"snippet"'), 'the server quotes no line')

  // A server of before sends the lines, in each region that SARIF has.
  const old = structuredClone(current)
  const [result] = old.runs[0].results
  result.locations.forEach(({ physicalLocation }: any, i: number) => {
    const snippet = { text: cited[i].snippet }
    physicalLocation.region.snippet = snippet
    physicalLocation.contextRegion = { startLine: 1, endLine: 99, snippet }
  })
  result.relatedLocations = structuredClone(result.locations)
  result.fixes[0].artifactChanges[0].replacements[0].deletedRegion.snippet = {
    text: hardCoded(PASSWORD),
  }

  const places = codeLocations.map(({ file, startLine, endLine }) => ({ file, startLine, endLine }))
  for (const log of [current, old]) {
    const read = await exported(t, JSON.stringify(log), found)
    // The brief leaves the lines out by itself too: this detail is one that no one has redacted.
    const brief: string = formatFixPrompt(found)
    const fromDetail: string = formatFixPrompt(
      findingDetail({ ...found, projection: PROJECTION }, {}, RUN_ID),
    )
    const files = ['report.md', 'findings.json', 'findings.sarif', 'run.json'].map(read)
    for (const text of [...files, brief, fromDetail])
      for (const value of [PASSWORD, HEADER_SECRET, STRIPE, JWT, 'MIIEkovoTEST', 'snippet'])
        assert.ok(!text.includes(value), `${value} in ${text}`)

    const [inJson] = JSON.parse(read('findings.json')).findings
    assert.deepEqual(
      inJson.codeLocations,
      places.map(place => ({ repo: 'app-b', ...place, label: 'Cookie: [redacted]' })),
    )
    const sarif = JSON.parse(read('findings.sarif'))
    assert.deepEqual(validateSarif21(sarif), [])
    assert.deepEqual(
      sarif.runs[0].results[0].locations.map(({ physicalLocation: at }: any) => ({
        file: at.artifactLocation.uri,
        region: at.region,
      })),
      places.map(({ file, ...region }) => ({ file: `app-b/${file}`, region })),
    )
    for (const { file, startLine, endLine } of places) {
      assert.ok(read('report.md').includes(`\`${file}:${startLine}\``))
      for (const text of [brief, fromDetail])
        assert.ok(text.includes(`- \`${file}:${startLine}-${endLine}\` (app-b)`), text)
    }
    assert.match(brief, /Open these lines/)
  }
})

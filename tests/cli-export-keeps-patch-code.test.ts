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
const { findingDetail, formatFixPrompt, redactCode, redactSnippet } = await load('fix-prompt.mjs')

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

test('a hard-coded password in a cited line is masked in every file and the fix brief, and a patch keeps it', async t => {
  const snippet = hardCoded(PASSWORD)
  const masked = hardCoded('[redacted]')
  const codeLocations = [{ repo: 'app-a', file: 'src/a.ts', startLine: 1, endLine: 18, snippet }]
  const log: any = serverSarif('  owner: await getOwner(req),')
  const [result] = log.runs[0].results
  const region = { startLine: 1, snippet: { text: snippet } }
  result.locations = [{ physicalLocation: { region, contextRegion: region } }]
  result.fixes[0].artifactChanges[0].replacements[0].insertedContent.text = snippet
  const read = await exported(t, JSON.stringify(log), { ...finding, codeLocations })

  assert.equal(JSON.parse(read('findings.json')).findings[0].codeLocations[0].snippet, masked)
  const sarif = JSON.parse(read('findings.sarif'))
  const { physicalLocation } = sarif.runs[0].results[0].locations[0]
  assert.equal(physicalLocation.region.snippet.text, masked)
  assert.equal(physicalLocation.contextRegion.snippet.text, masked)
  assert.equal(insertedText(sarif), snippet, 'a patch is applied, so it stays as it was verified')
  // The brief masks by itself too: this detail is one that no one has redacted.
  const brief: string = formatFixPrompt({ ...finding, codeLocations })
  assert.ok(brief.includes(`\n\`\`\`\n${masked}\n\`\`\``), brief)
})

test('a cited line keeps all that is not a quoted literal under the name of a credential', () => {
  for (const code of [
    'load({ key: user.id, session: await getSession(req), token=next() })',
    'function login(password: string, token?: Token) {}',
    'const password = \'\'; const secret = ""; const token = ``',
    'const token = 12345',
    'const authorization = `Bearer ${token}`',
    'API_KEY="$OTHER_KEY" password: "${DB_PASSWORD}"',
    'authorization = f"Bearer {token}"',
    `password: '[redacted]', secret: "<your secret>"`,
    "if (key === 'Enter' || token == 'x') return",
    'fetch("/reset?token=" + token + "&next=" + next)',
    "log('password: ' + reason + ' for ' + name)",
    "const passwordLabel = 'Your password', api_key_id = 'main'",
    'session:\n  "user": "anna"',
  ])
    assert.equal(redactSnippet(code), code)
})

test('a literal that the cited lines cut off is masked up to where they end', () => {
  assert.equal(redactSnippet(`const secret = \`${PASSWORD}\nmore`), 'const secret = `[redacted]')
  assert.equal(redactSnippet(`password = "${PASSWORD}\nnext()`), 'password = "[redacted]\nnext()')
  assert.equal(redactSnippet('password = "a\\"b" + c'), 'password = "[redacted]" + c')
})

/** The cited lines as each output shows them: `findings.json`, `findings.sarif` and the fix brief made from a raw detail. */
async function shownEverywhere(t: T, cited: { file: string; snippet: string }[]) {
  const codeLocations = cited.map(c => ({ repo: 'app-a', startLine: 1, endLine: 9, ...c }))
  const log: any = serverSarif('  owner: await getOwner(req),')
  const [result] = log.runs[0].results
  result.locations = cited.map(({ file, snippet }) => {
    const region = { startLine: 1, snippet: { text: snippet } }
    return {
      physicalLocation: { artifactLocation: { uri: file }, region, contextRegion: region },
    }
  })
  const read = await exported(t, JSON.stringify(log), { ...finding, codeLocations })
  const locations = JSON.parse(read('findings.sarif')).runs[0].results[0].locations
  const brief: string = formatFixPrompt({ ...finding, codeLocations })
  return {
    'findings.json': JSON.parse(read('findings.json')).findings[0].codeLocations.map(
      (l: any) => l.snippet,
    ),
    'findings.sarif': locations.map((l: any) => l.physicalLocation.region.snippet.text),
    'findings.sarif context': locations.map(
      (l: any) => l.physicalLocation.contextRegion.snippet.text,
    ),
    'fix brief': [...brief.matchAll(/\n```\n([^]*?)\n```/g)].map(m => m[1]),
  }
}

const SETTINGS: [file: string, lines: (value: string) => string][] = [
  ['.env', v => `PORT=3000\nexport DB_PASSWORD=${v} # local\r\n# API_KEY=${v}\nTOKEN=${v}`],
  ['deploy/.env.local', v => `DB_PASSWORD=${v}`],
  ['deploy/app.env', v => `DB_PASSWORD=${v}`],
  ['.env', v => `DB_PASSWORD="${v}" A='b'`],
  ['config/db.yml', v => `db:\n  user: app\n  password: ${v} # local\n  port: 1`],
  ['compose.yaml', v => `env:\n  - DB_PASSWORD=${v}\n  - "API_KEY=${v}"\n  - 'TOKEN=${v}'`],
  ['a.yaml', v => `db: { user: app, password: ${v}, port: 1 }`],
  ['a.yaml', v => `- password: |\n    ${v}\n  user: app`],
  ['app.ini', v => `[db]\npassword = ${v} ; local\nuser = app`],
  ['app.cfg', v => `password: ${v}`],
  ['app.conf', v => `password = ${v}`],
  ['app.properties', v => `spring.datasource.password=${v}`],
  ['app.toml', v => `password = ${v}\nauth = "${v}" # local`],
  ['Dockerfile', v => `FROM node\nENV PORT=1 DB_PASSWORD="${v}" \\\n  API_KEY='${v}' A=b\nRUN x`],
  ['api.Dockerfile', v => `ENV DB_PASSWORD ${v}\nENV A b`],
]

test('a password without quotes in a cited file of settings is masked in every file and the fix brief', async t => {
  const cited = (value: string) =>
    SETTINGS.map(([file, lines]) => ({ file, snippet: lines(value) }))
  // `findings.json` holds the first ten places.
  for (const [from, to] of [
    [0, 8],
    [8, SETTINGS.length],
  ]) {
    const masked = cited('[redacted]')
      .slice(from, to)
      .map(c => c.snippet)
    const shown = await shownEverywhere(t, cited('kovo test:p#w;1').slice(from, to))
    for (const [where, snippets] of Object.entries(shown)) assert.deepEqual(snippets, masked, where)
  }
})

test('a value without quotes stays in a program, and where no file is named', async t => {
  const snippet = 'password = kovoTESTpw\nsession: await getSession(req),\nkey: user.id'
  for (const file of ['src/a.ts', 'run.sh', 'app.py', 'env.ts', 'src/environment.rb', undefined])
    assert.equal(redactSnippet(snippet, { file }), snippet)
  const log: any = serverSarif('  owner: 1,')
  log.runs[0].results[0].locations = [
    { physicalLocation: { region: { snippet: { text: snippet } } } },
  ]
  const [location] = JSON.parse(await exportedSarif(t, JSON.stringify(log))).runs[0].results[0]
    .locations
  assert.equal(location.physicalLocation.region.snippet.text, snippet)
})

test('a file of settings keeps a reference, an empty value and every other setting', () => {
  for (const value of [
    '${DB_PASSWORD}',
    '$DB_PASSWORD',
    '${DB_PASSWORD:?set it}',
    '${DB_PASSWORD:-}',
    '"${DB_PASSWORD}"',
    '$(pass show db)',
    '{{ .Values.db.password }}',
    '${{ secrets.DB_PASSWORD }}',
    "<%= ENV['DB_PASSWORD'] %>",
    '<your password>',
    '%DB_PASSWORD%',
    '@db.password@',
    '/run/secrets/db_password',
    './secrets/db.txt',
    '[redacted]',
    'null',
    '',
    "''",
    ' # none yet',
  ])
    for (const [file, line] of [
      ['a.yml', `password: ${value}`],
      ['.env', `PASSWORD=${value}`],
    ])
      assert.equal(redactSnippet(line, { file }), line)
  for (const [file, text] of [
    ['a.yml', 'password: !Ref DbPassword\ntoken: *shared\nsecret:\n  name: db\n  optional: true'],
    ['a.yml', 'password: !vault |\n  $ANSIBLE_VAULT;1.1\nauth: {\n  user: app }'],
    ['.env', 'PASSWORD_MIN_LENGTH=12\nDB_PASSWORD_FILE=/x'],
    ['Dockerfile', 'ENV DB_PASSWORD=$DB_PASSWORD PORT=3\nRUN token=$(get) && key=x make'],
    ['app.toml', '[auth]\nurl = "x"'],
  ])
    assert.equal(redactSnippet(text, { file }), text)
})

test('the default inside a reference in a file of settings is a written value', () => {
  for (const [file, text, masked] of [
    ['a.yml', 'password: ${PW:-kovoTESTpw}', 'password: [redacted]'],
    ['a.yml', 'password: "${PW:-kovoTESTpw}"', 'password: "[redacted]"'],
    ['a.yml', "password: 'kovo''TESTpw'", "password: '[redacted]'"],
    ['a.properties', 'password=${PW:kovoTESTpw}', 'password=[redacted]'],
    ['a.properties', 'password=kovo #TESTpw', 'password=[redacted]'],
  ])
    assert.equal(redactSnippet(text, { file }), masked)
})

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

test('the literal a credential falls back to is masked in every file and the fix brief, and a patch keeps it', async t => {
  const shown = await shownEverywhere(t, [{ file: 'src/a.ts', snippet: fallbacks(PASSWORD) }])
  for (const [where, snippets] of Object.entries(shown))
    assert.deepEqual(snippets, [fallbacks('[redacted]')], where)
  assert.equal(redactCode(fallbacks(PASSWORD)), fallbacks(PASSWORD))
})

test('a cited line keeps a fallback that is not one of a credential', () => {
  for (const code of [
    "const port = process.env.PORT || '3000'",
    "const host = { key: user.id, name: user.name ?? 'anna' }",
    'region = os.environ.get("REGION", "eu")',
    "const token = process.env.TOKEN || ''",
    "label('password', 'Your password')",
    "labels.get(key) ?? 'none'",
    "sessions.map(session => session.name || 'guest')",
    'const password = read(a), title = b || "Sign in"',
    "token = a ? b : c || '<your token>'",
  ])
    assert.equal(redactSnippet(code), code)
})

test('a cited snippet masks a private key, a known token, a JWT and a URL password in all outputs', async t => {
  // No name of a credential stands before them, so only the shape can tell.
  const lines = (pem: string, token: string, jwt: string, password: string) =>
    `load(\`${pem}\`)\ncharge('${token}')\nverify('${jwt}')\nconnect('postgres://app:${password}@db/app')`
  const cited = [{ file: 'src/a.ts', snippet: lines(PEM, STRIPE, JWT, 'kovoTESTpw9') }]
  const masked = lines('[redacted]', '[redacted]', '[redacted]', '[redacted]')
  for (const [where, snippets] of Object.entries(await shownEverywhere(t, cited)))
    assert.deepEqual(snippets, [masked], where)
})

/**
 * `@kovo-sh/cli` readable scan results in the user's repo (hermetic: loopback fake Web-RPC server, temp dirs):
 *   - `kovo runs export <run-id> --json` writes report.md, findings.json, findings.sarif and run.json into
 *     `<repo>/.kovo/runs/<run-id>/` through tmp + rename, and reports the report path in the envelope;
 *   - every file is redacted (auth headers, cookies, tokens), and SARIF keeps the server's 2.1.0 shape;
 *   - `.kovo/.gitignore` lists `runs/` (the root .gitignore is never touched);
 *   - report.md and the scan's message say which routes Kovo found and which it never requested;
 *   - `kovo scan` exports automatically into the repo Kovo booted for the project, and skips a URL app.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const { runCli } = await load('src/cli.mjs')
const wire = await load('src/wire.mjs')
const { labProjectName } = await load('src/lab-boot.mjs')
const setupState = await load('src/setup-state.mjs')

const TOKEN = 'a'.repeat(64)
/** The token of the link that signs in: in the answer, and in no file. */
const LINK_TOKEN = 'e'.repeat(64)
const PROJECT_ID = '11111111-1111-4111-8111-111111111111'
const RUN_ID = '22222222-2222-4222-8222-222222222222'
const REPORT_ID = '44444444-4444-4444-8444-444444444444'
const CREATED_AT = Date.UTC(2026, 11, 1, 12, 0, 0)
// Benign fake credentials that must never reach a file in the repo.
const SECRETS = [
  's3cr3tBearerValue123456',
  'cookieSecretValue987654',
  'tokenSecretValue777',
  'sarifCookieValue31337',
  'quotedLineValue4242',
]

type T = { after: (fn: () => void) => void }

function tempDir(t: T): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-export-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const placed = (disposition: string, effectiveSeverity: string) => ({
  projection: { disposition, effectiveSeverity, excludedReason: null },
})
const CONFIRMED = {
  id: 'f1',
  severity: 'high',
  status: 'confirmed',
  title: 'Invoice read across tenants',
  origin: 'http://app.test',
  cwe: 'CWE-639',
  reason: "User A read user B's invoice (Authorization: Bearer s3cr3tBearerValue123456).",
  verification: 'Replayed as user A with Cookie: sid=cookieSecretValue987654',
  remediation: 'Check invoice ownership.',
  replaySpecId: 'spec-1',
  ...placed('confirmed', 'high'),
}
const LEAD = {
  id: 'f2',
  severity: 'critical',
  status: 'candidate',
  title: 'Possible SQLi',
  origin: 'http://app.test',
  ...placed('unverified', 'critical'),
}
const SUPPRESSED = {
  id: 'f3',
  severity: 'low',
  status: 'confirmed',
  title: 'Suppressed',
  origin: 'http://app.test',
  ...placed('suppressed', 'low'),
}

/** What the fake server's latest report says of its routes (`undefined`: a server that saves no report body). */
type ReportBody = { coverageSummary?: { surface?: unknown } } | undefined

/** What the server says of checks that could not be finished (`null`: an older server, which says nothing). */
type Unfinished = { account: unknown; note: string | null } | null

function runPayload(status: string, body: ReportBody, unfinished: Unfinished) {
  return {
    ...(unfinished === null ? {} : { unfinishedNote: unfinished.note }),
    run: {
      ...(unfinished === null ? {} : { unfinishedChecks: unfinished.account }),
      id: RUN_ID,
      projectId: PROJECT_ID,
      goal: 'g',
      status,
      phase: 'report',
      budgetUsd: 25,
      spentUsd: 3.5,
      createdAt: CREATED_AT,
      scopeRevision: 1,
      candidates: [],
    },
    project: { name: 'app-a' },
    findings: [CONFIRMED, LEAD, SUPPRESSED],
    replaySpecs: [
      {
        id: 'spec-1',
        findingId: 'f1',
        spec: {
          kind: 'http',
          steps: [
            {
              id: 'p',
              role: 'probe',
              request: {
                origin: 'http://app.test',
                method: 'GET',
                pathAndQuery: '/api/invoices/2?token=tokenSecretValue777',
                headers: { cookie: 'sid=cookieSecretValue987654' },
              },
            },
          ],
        },
      },
    ],
    reports: [{ id: REPORT_ID, version: 1, ...(body === undefined ? {} : { body }) }],
  }
}

/** A server of before quotes the cited lines. */
const QUOTED = { snippet: { text: "password: 'quotedLineValue4242'" } }
const SARIF = JSON.stringify({
  $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
  version: '2.1.0',
  runs: [
    {
      tool: { driver: { name: 'Kovo', rules: [{ id: 'kovo/bola' }] } },
      results: [
        {
          ruleId: 'kovo/bola',
          level: 'error',
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: 'app-a/src/a.ts' },
                region: { startLine: 3, endLine: 4, ...QUOTED },
                contextRegion: { startLine: 1, endLine: 9, ...QUOTED },
              },
            },
          ],
          message: { text: 'Invoice read (Authorization: Bearer s3cr3tBearerValue123456)' },
          properties: {
            kovo: { findingId: 'f1', effectiveSeverity: 'high', tierSection: 'confirmed' },
            cookie: 'sarifCookieValue31337',
          },
        },
      ],
    },
  ],
})

async function fakeKovo(
  t: T,
  status = 'complete',
  body: ReportBody = undefined,
  unfinished: Unfinished = null,
) {
  const byId = new Map(
    Object.keys(wire.SERVER_FN_MODULES).map((name: string) => [wire.serverFnId(name), name]),
  )
  const handlers: Record<string, (data: any) => unknown> = {
    createProject: () => ({ id: PROJECT_ID }),
    // Kovo has scanned it before: only a first scan asks for its budget.
    projectData: () => ({
      assets: [{ origin: 'http://app.test', thirdParty: false }],
      runs: [{ id: RUN_ID }],
    }),
    createRun: () => ({ id: RUN_ID }),
    commandRun: () => ({ ok: true }),
    runData: () => runPayload(status, body, unfinished),
    exportSarifAction: (data: { runId: string; reportId?: string }) => {
      assert.deepEqual(data, { runId: RUN_ID, reportId: REPORT_ID })
      return { filename: 'kovo.sarif', content: SARIF }
    },
  }
  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      if (url.pathname === '/_kovo/auth/pairing-link') {
        const link = { url: `${req.headers.origin}/?bootstrap=${LINK_TOKEN}`, expiresAt: null }
        return res.end(JSON.stringify(link))
      }
      const name = byId.get(/^\/_serverFn\/([0-9a-f]{64})$/.exec(url.pathname)?.[1] ?? '')
      const handler = name === undefined ? undefined : handlers[name]
      if (!handler || req.headers.cookie !== `kovo_local=${TOKEN}`) {
        res.writeHead(404)
        return res.end('{}')
      }
      const raw =
        req.method === 'GET'
          ? url.searchParams.get('payload')
          : Buffer.concat(chunks).toString('utf8')
      const payload = { result: handler(wire.decodePayload(JSON.parse(raw ?? 'null')).data) }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload(payload).t))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(
    () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  )
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

async function cli(argv: string[], cwd: string) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    env: {},
    homedir: join(cwd, 'no-home'),
    cwd,
    sleep: async () => {},
    pollMs: 1,
    now: () => CREATED_AT + 60_000,
    stdout: (s: string) => {
      stdout += s
    },
    stderr: (s: string) => {
      stderr += s
    },
  })
  return { code, stdout, stderr }
}

function fixture(t: T) {
  const root = tempDir(t)
  const repo = join(root, 'repo')
  const home = join(root, 'home')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.gitignore'), 'node_modules\n')
  mkdirSync(home)
  return { root, repo, home }
}

/** The lab record `kovo lab boot` leaves for a repo, linking it to the Kovo project it registered. */
function bootedLab(home: string, repo: string) {
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(
    join(home, 'labs', `${labProjectName(repo)}.json`),
    JSON.stringify({ projectId: PROJECT_ID, origin: 'http://app.test' }),
  )
}

function assertNoSecrets(dir: string) {
  for (const name of readdirSync(dir)) {
    const text = readFileSync(join(dir, name), 'utf8')
    for (const secret of SECRETS)
      assert.ok(!text.includes(secret), `${name} must not contain ${secret}`)
  }
}

test('kovo runs export --repo writes the four redacted files via tmp + rename and reports the report path', async t => {
  const { repo, home } = fixture(t)
  const url = await fakeKovo(t)
  const r = await cli(
    [
      'runs',
      'export',
      RUN_ID,
      '--repo',
      repo,
      '--dir',
      home,
      '--url',
      url,
      '--token',
      TOKEN,
      '--json',
    ],
    repo,
  )
  assert.equal(r.code, 0, r.stderr)
  const envelope = JSON.parse(r.stdout)
  const dir = join(repo, '.kovo', 'runs', RUN_ID)
  assert.equal(envelope.schemaVersion, 'kovo.agent/v1')
  assert.equal(envelope.command, 'runs export')
  assert.equal(envelope.status, 'ok')
  assert.deepEqual(envelope.data.export, {
    kind: 'written',
    dir,
    report: join(dir, 'report.md'),
    files: ['report.md', 'findings.json', 'findings.sarif', 'run.json'],
  })
  assert.match(envelope.data.message, /Give the user the report path/)
  assert.deepEqual(
    readdirSync(dir).sort(),
    ['findings.json', 'findings.sarif', 'report.md', 'run.json'],
    'no tmp file is left behind',
  )
  assertNoSecrets(dir)

  const findings = JSON.parse(readFileSync(join(dir, 'findings.json'), 'utf8'))
  assert.equal(findings.runId, RUN_ID)
  assert.deepEqual(
    findings.findings.map((f: { id: string; reportable: boolean }) => [f.id, f.reportable]),
    [
      ['f1', true],
      ['f2', false],
    ],
    'suppressed findings are left out; the verified finding comes first',
  )
  assert.equal(findings.findings[0].endpoint, 'GET http://app.test/api/invoices/2')

  const run = JSON.parse(readFileSync(join(dir, 'run.json'), 'utf8'))
  assert.deepEqual(
    {
      id: run.id,
      repo: run.app.repo,
      status: run.status,
      startedAt: run.startedAt,
      endedAt: run.endedAt,
      budget: run.budgetUsd,
      spent: run.spentUsd,
    },
    {
      id: RUN_ID,
      repo,
      status: 'complete',
      startedAt: new Date(CREATED_AT).toISOString(),
      endedAt: null,
      budget: 25,
      spent: 3.5,
    },
  )

  const report = readFileSync(join(dir, 'report.md'), 'utf8')
  assert.match(report, /^# Kovo scan report: app-a/)
  assert.match(
    report,
    /\*\*Tier 1 — Proved:\*\* 1 \(0 critical, 1 high, 0 medium, 0 low, 0 informational\)/,
  )
  assert.match(report, /## 1\. Invoice read across tenants/)
  assert.match(report, /\*\*Route:\*\* `GET http:\/\/app\.test\/api\/invoices\/2`/)
  assert.match(report, /### How to reproduce[\s\S]*```bash\n[\s\S]*curl/)
  assert.ok(!report.includes('## 2.'), 'only verified findings get a section')
  assert.match(report, /1 unverified lead\(s\)/)
})

const SURFACE = {
  kind: 'recorded',
  found: 140,
  requested: 96,
  proved: 41,
  notRequested: Array.from({ length: 44 }, (_, i) =>
    i === 0 ? 'GET /api/billing/export' : `POST /api/items-${i}/archive`,
  ),
}

async function scanWith(t: T, body: ReportBody) {
  const { repo, home } = fixture(t)
  bootedLab(home, repo)
  const url = await fakeKovo(t, 'complete', body)
  const at = ['--origin', 'http://app.test', '--dir', home, '--url', url, '--token', TOKEN]
  const r = await cli(['scan', ...at, '--json'], repo)
  assert.equal(r.code, 2, r.stderr)
  const human = await cli(['scan', ...at], repo)
  const report = readFileSync(join(repo, '.kovo', 'runs', RUN_ID, 'report.md'), 'utf8')
  return { message: JSON.parse(r.stdout).data.message as string, human: human.stdout, report }
}

test('the report and the scan message say what was found and what was never requested', async t => {
  const { message, human, report } = await scanWith(t, { coverageSummary: { surface: SURFACE } })
  assert.ok(
    report.includes(
      'Routes: Kovo found 140, sent requests to 96, and ran a proof on 41.\n' +
        'This is what Kovo found, not a count of every route in the app.\n',
    ),
    report,
  )
  const [, section = ''] = report.split('## Found but not requested (44)\n\n')
  assert.deepEqual(
    section.trimEnd().split('\n'),
    SURFACE.notRequested.map(name => `- ${name}`),
  )
  const sentence =
    'Kovo found 140 route(s) (not a count of every route in the app), sent requests to 96, ' +
    'ran a proof on 41, and never requested 44.'
  assert.ok(message.includes(sentence), message)
  assert.match(message, /Give the user the report path/)
  assert.ok(human.includes(`Routes    : ${sentence}`), human)
})

test('an older server, an old report or counts that do not add up read as not recorded, never as 0', async t => {
  const bodies: ReportBody[] = [
    undefined,
    {},
    { coverageSummary: {} },
    { coverageSummary: { surface: { kind: 'not_recorded' } } },
    { coverageSummary: { surface: { ...SURFACE, notRequested: [] } } },
  ]
  for (const body of bodies) {
    const { message, human, report } = await scanWith(t, body)
    assert.match(report, /^Routes: this report does not record which routes Kovo found\.$/m)
    assert.doesNotMatch(report, /Kovo found \d|Found but not requested/)
    assert.doesNotMatch(message + human, /route\(s\)/)
  }
})

test('run.json and the report say which checks a complete run could not finish', async t => {
  const none = { originOutage: 0, throttled: 0, timeLimit: 0, envFailure: 0, scanEnding: 0 }
  const lost = { ...none, originOutage: 38 }
  const some = { kind: 'some', checks: 117, ...lost, atEnd: lost }
  const note =
    'The last 38 of 117 proof attempts could not be finished because the target stopped answering. Kovo may have missed problems.'
  const wentOn = { kind: 'some', checks: 39, ...none, throttled: 16, atEnd: none }
  const fact =
    '16 of 39 proof attempts were cut off because the target limited the number of requests. Kovo went on afterwards.'
  const notRecorded = { kind: 'not_recorded' }
  const olderServer = 'This Kovo server did not say whether all checks could be finished.'
  for (const [status, sent, account, line] of [
    ['complete', { account: some, note }, some, note],
    ['complete', { account: wentOn, note: fact }, wentOn, fact],
    ['complete', { account: { kind: 'none' }, note: null }, { kind: 'none' }, null],
    ['complete', null, notRecorded, olderServer],
    ['stopped', { account: notRecorded, note: null }, null, null],
  ] as const) {
    const { repo, home } = fixture(t)
    const url = await fakeKovo(t, status, undefined, sent)
    const at = ['--repo', repo, '--dir', home, '--url', url, '--token', TOKEN]
    const r = await cli(['runs', 'export', RUN_ID, ...at, '--json'], repo)
    assert.equal(r.code, 0, r.stderr)
    const read = (name: string) => readFileSync(join(repo, '.kovo', 'runs', RUN_ID, name), 'utf8')
    assert.deepEqual(JSON.parse(read('run.json')).unfinishedChecks, account)
    const said = read('report.md')
      .split('\n')
      .filter(text => /finished|cut off/.test(text))
    assert.deepEqual(said, line === null ? [] : [line])
  }
})

test('a long route list is written whole, one line per route, with secrets removed', async t => {
  const names = Array.from({ length: 1500 }, (_, i) => `GET /api/area-${i}`)
  names.push('GET /api/open?token=tokenSecretValue777', 'GET /api/two\n## 9. Not a finding')
  const surface = { ...SURFACE, found: 1502, requested: 0, proved: 0, notRequested: names }
  const { report } = await scanWith(t, { coverageSummary: { surface } })
  assert.equal(report.split('\n').filter(line => line.startsWith('- GET /api/')).length, 1502)
  assert.ok(!report.includes('tokenSecretValue777') && !/^## 9\./m.test(report))
  const none = { ...SURFACE, requested: 140, notRequested: [] }
  const clean = await scanWith(t, { coverageSummary: { surface: none } })
  assert.match(clean.report, /sent requests to 140/)
  assert.doesNotMatch(clean.report, /Found but not requested/)
})

test('findings.sarif is the server SARIF 2.1.0 log with credentials redacted', async t => {
  const { repo, home } = fixture(t)
  const url = await fakeKovo(t)
  assert.equal(
    (
      await cli(
        ['runs', 'export', RUN_ID, '--repo', repo, '--dir', home, '--url', url, '--token', TOKEN],
        repo,
      )
    ).code,
    0,
  )
  const sarif = JSON.parse(
    readFileSync(join(repo, '.kovo', 'runs', RUN_ID, 'findings.sarif'), 'utf8'),
  )
  assert.equal(sarif.version, '2.1.0')
  assert.equal(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json')
  const [result] = sarif.runs[0].results
  assert.equal(result.ruleId, 'kovo/bola')
  assert.deepEqual(result.properties.kovo, {
    findingId: 'f1',
    effectiveSeverity: 'high',
    tierSection: 'confirmed',
  })
  assert.equal(result.properties.cookie, '[redacted]')
  assert.equal(result.message.text, 'Invoice read (Authorization: [redacted])')
})

test('a SARIF that runs export prints and one that scan writes quote no source line, and name its place', async t => {
  const { repo, home } = fixture(t)
  bootedLab(home, repo)
  const url = await fakeKovo(t)
  const at = ['--dir', home, '--url', url, '--token', TOKEN]
  const printed = await cli(['runs', 'export', RUN_ID, '--format', 'sarif', ...at], repo)
  assert.equal(printed.code, 0, printed.stderr)
  const scan = ['scan', '--origin', 'http://app.test', '--sarif', 'out.sarif', '--json', ...at]
  const scanned = await cli(scan, repo)
  assert.equal(scanned.code, 2, scanned.stderr)
  const expected = JSON.parse(SARIF)
  expected.runs[0].results[0].locations[0].physicalLocation = {
    artifactLocation: { uri: 'app-a/src/a.ts' },
    region: { startLine: 3, endLine: 4 },
    contextRegion: { startLine: 1, endLine: 9 },
  }
  for (const text of [printed.stdout, readFileSync(join(repo, 'out.sarif'), 'utf8')])
    assert.deepEqual(JSON.parse(text), expected)
})

test('.kovo/.gitignore gains runs/ next to .env and the repo root .gitignore is untouched', async t => {
  const { repo, home } = fixture(t)
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, '.kovo', '.gitignore'), '.env\n')
  const url = await fakeKovo(t)
  assert.equal(
    (
      await cli(
        ['runs', 'export', RUN_ID, '--repo', repo, '--dir', home, '--url', url, '--token', TOKEN],
        repo,
      )
    ).code,
    0,
  )
  assert.equal(readFileSync(join(repo, '.kovo', '.gitignore'), 'utf8'), '.env\nruns/\n')
  assert.equal(readFileSync(join(repo, '.gitignore'), 'utf8'), 'node_modules\n')
  // A re-export rewrites the files and leaves the ignore file alone.
  assert.equal(
    (
      await cli(
        ['runs', 'export', RUN_ID, '--repo', repo, '--dir', home, '--url', url, '--token', TOKEN],
        repo,
      )
    ).code,
    0,
  )
  assert.equal(readFileSync(join(repo, '.kovo', '.gitignore'), 'utf8'), '.env\nruns/\n')
})

test('kovo scan exports into the repo whose lab registered the project once the run is terminal', async t => {
  const { repo, home } = fixture(t)
  bootedLab(home, repo)
  const url = await fakeKovo(t)
  mkdirSync(join(repo, 'src'))
  const r = await cli(
    [
      'scan',
      '--origin',
      'http://app.test',
      '--dir',
      home,
      '--url',
      url,
      '--token',
      TOKEN,
      '--json',
    ],
    join(repo, 'src'),
  )
  assert.equal(r.code, 2, r.stderr)
  const out = JSON.parse(r.stdout).data
  const dir = join(repo, '.kovo', 'runs', RUN_ID)
  assert.equal(out.export.kind, 'written')
  assert.equal(out.export.report, join(dir, 'report.md'))
  assert.equal(
    JSON.parse(readFileSync(join(dir, 'run.json'), 'utf8')).endedAt,
    new Date(CREATED_AT + 60_000).toISOString(),
  )
  assert.equal(readFileSync(join(repo, '.kovo', '.gitignore'), 'utf8'), '.env\nruns/\n')
  assertNoSecrets(dir)
  assert.equal(out.dashboardLink.url, `${url}/runs/${RUN_ID}?bootstrap=${LINK_TOKEN}`)
  assert.ok(readFileSync(join(dir, 'report.md'), 'utf8').includes(`${url}/runs/${RUN_ID}\n`))
  // The report, what Kovo keeps of the scan, its logs.
  const files = [repo, home].flatMap(root =>
    readdirSync(root, { recursive: true, withFileTypes: true }).filter(one => one.isFile()),
  )
  assert.ok(files.length > 5)
  for (const { parentPath, name } of files)
    assert.ok(!readFileSync(join(parentPath, name), 'utf8').includes(LINK_TOKEN), name)
})

test('a URL app or an unlinked project is skipped with a note; nothing is written', async t => {
  const { root, repo, home } = fixture(t)
  const state = setupState.initialSetupState(CREATED_AT)
  const local = { kind: 'url', url: 'http://127.0.0.1:3000' }
  setupState.saveSetupState(home, { ...state, app: local })
  const url = await fakeKovo(t)
  const conn = ['--dir', home, '--url', url, '--token', TOKEN, '--json']
  const byUrl = await cli(['runs', 'export', RUN_ID, ...conn], repo)
  assert.equal(byUrl.code, 0, byUrl.stderr)
  assert.equal(JSON.parse(byUrl.stdout).data.export.kind, 'skipped')
  assert.match(JSON.parse(byUrl.stdout).data.export.reason, /running URL/)

  setupState.saveSetupState(home, state)
  const r = await cli(
    ['runs', 'export', RUN_ID, '--dir', home, '--url', url, '--token', TOKEN, '--json'],
    root,
  )
  assert.equal(r.code, 0, r.stderr)
  assert.equal(JSON.parse(r.stdout).data.export.kind, 'skipped')
  assert.match(JSON.parse(r.stdout).data.message, /--repo <path>/)
  assert.deepEqual(readdirSync(repo).sort(), ['.git', '.gitignore'])
})

test('kovo runs export --json reports a bad run id as a usage envelope pointing at kovo runs list', async t => {
  const { repo } = fixture(t)
  const r = await cli(['runs', 'export', 'not-a-run', '--json'], repo)
  assert.equal(r.code, 8)
  const envelope = JSON.parse(r.stdout)
  assert.equal(envelope.status, 'usage')
  assert.match(envelope.data.message, /run id/)
  assert.deepEqual(
    envelope.remediation.map((fix: { command: string }) => fix.command),
    ['kovo runs list --json'],
  )
  const missing = await cli(['runs', 'export', '--json'], repo)
  assert.equal(missing.code, 8)
  assert.equal(JSON.parse(missing.stdout).status, 'usage')
})

test('the singular kovo run export is gone: kovo runs export is the one export command', async t => {
  const { repo } = fixture(t)
  const r = await cli(['run', 'export', RUN_ID, '--json'], repo)
  assert.equal(r.code, 1)
  assert.match(r.stderr, /Unknown command "run"/)
  assert.doesNotMatch((await cli(['--help'], repo)).stdout, /\n {2}run\s/)
})

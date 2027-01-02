/**
 * A user can follow the report: each finding prints its whole way in order, read from the evidence of the run, under a title in
 * plain words, and the list of routes nobody asked counts a page once however the app spells its address.
 * The real command, export, server handlers, finding sink and surface ledger run over a temp store: no network, no Docker.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { formatFixPrompt } from '../packages/cli/src/fix-prompt.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { createActionContext } from '../src/server/app/action-context.ts'
import { reportsRpc } from '../src/server/app/rpc/reports.ts'
import { runProjectionRpc } from '../src/server/app/rpc/run-projection.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { buildRunCoverageSummary } from '../src/server/orchestration/run-coverage-summary.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const APP = 'http://127.0.0.1:4310'
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const SESSIONS = { writer: 'writerSessionValue8823', reader: 'readerSessionValue9917' }

function tempDir(t, name) {
  const dir = mkdtempSync(join(tmpdir(), `kovo-${name}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A run with two test accounts. `send` records one exchange, `confirm` stores a finding the way a scan does. */
async function scan(t) {
  const dir = tempDir(t, 'followed-store')
  const store = openPrimedStore(dir)
  t.after(() => store.close())
  const personas = Object.entries(SESSIONS).map(([handle, secret]) => ({
    ...{ handle, roleLabel: `${handle} role`, authKind: 'cookie', headerName: 'cookie' },
    secret: `sid=${secret}`,
  }))
  const { run } = await setupApprovedRun(store, { seeds: [APP], personas })
  const assignment = store.makeWorker(run, 'investigation', run.candidates[0], 'steps', 'test')
  const factLog = createHostFactLog()
  const { sink } = createRecordingFindingSink({ storage: store, run, assignment, secrets: [] })
  const persist = bindHostReceiptPersistence({ sink, factLog, secrets: [] })
  const secrets = Object.entries(SESSIONS).map(([handle, value]) => ({
    ...{ value, placeholder: `[persona:${handle}:secret]` },
  }))
  const send = (as, op, given = {}) => {
    const [method, pathAndQuery] = op.split(' ')
    const { form, answer = '', status = 200, location, fork = 'fork-2', headers = {} } = given
    const text = form === undefined ? null : new URLSearchParams(form).toString()
    const { id } = store.recordExchange({
      ...{ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision },
      ...{ origin: APP, finalOrigin: APP, redirectOrigins: [], method, pathAndQuery },
      ...{
        personaHandle: as,
        status,
        mediaType: 'text/html',
        body: answer,
        extent: 'whole',
        durationMs: 5,
        secrets,
      },
      reqHeaders: {
        ...headers,
        ...(text === null ? {} : FORM),
        ...(as === null ? {} : { cookie: `sid=${SESSIONS[as]}` }),
      },
      respHeaders: location === undefined ? {} : { location },
      reqBody:
        text === null ? null : { text, wireBytes: Buffer.byteLength(text), truncated: false },
      attribution: { forkId: fork },
    })
    factLog.recordExchange({
      ...{ exchangeId: id, origin: APP, method, pathAndQuery, status },
      actor: as ?? 'anonymous',
    })
    return id
  }
  const confirm = (oracle, vulnClass, exchangeIds, { target, hypothesis, mode, placeOf } = {}) => {
    const receipt = {
      ...{ oracle, vulnClass, exchangeIds, confirmed: true, reasonCode: 'kernel_confirmed' },
      ...{ oobEventIds: [], settlement: 'two_round', ...(hypothesis ? { hypothesis } : {}) },
      target: target ?? { kind: 'probe_exchange', exchangeId: exchangeIds.at(-1) },
    }
    const ref = persist(receipt, placeOf)
    assert.ok(ref, 'the finding is stored')
    const finding = store.queryFindings(run.id).at(-1)
    if (mode !== undefined)
      store.findingsRepo.recordProveArtifact(run.id, finding.id, {
        ...{ version: 2, artifactJson: JSON.stringify({ oracle, mode }), createdAt: 1 },
      })
    return finding
  }
  const context = createActionContext({
    store: () => store,
    execution: () => ({ isRunTrackedActive: () => false, labRunner: { getTarget: () => null } }),
  })
  return { store, run, send, confirm, context }
}

/** `kovo runs export` against the server's own handlers: the report and the findings file it writes. */
async function exported(t, { run, context }) {
  const root = tempDir(t, 'followed-repo')
  const repo = join(root, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  const handlers = {
    runData: runProjectionRpc.runData,
    exportSarifAction: reportsRpc.exportSarif,
    findingReproductionsAction: reportsRpc.findingReproductions,
  }
  const nameOf = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const request = async url => {
    const { pathname, searchParams } = new URL(url)
    const { data } = wire.decodePayload(JSON.parse(searchParams.get('payload')))
    const result = await handlers[nameOf.get(pathname.split('/').at(-1))](context, data)
    const text = JSON.stringify(wire.encodePayload({ result }).t)
    return { status: 200, headers: { 'content-type': 'application/json' }, text }
  }
  let said = ''
  const print = text => (said += text)
  const args = [
    '--repo',
    repo,
    '--dir',
    root,
    '--url',
    'http://127.0.0.1:8000',
    '--token',
    'a'.repeat(64),
  ]
  const code = await runCli(['runs', 'export', run.id, ...args], {
    ...{ env: {}, homedir: root, cwd: repo, now: () => 1_800_000_000_000, request },
    ...{ stdout: print, stderr: print, sleep: async () => {} },
  })
  assert.equal(code, 0, said)
  const file = name => readFileSync(join(repo, '.kovo', 'runs', run.id, name), 'utf8')
  const report = file('report.md')
  for (const secret of Object.values(SESSIONS)) {
    assert.ok(!report.includes(secret), 'the report holds no session')
    assert.ok(!file('findings.json').includes(secret), 'the findings file holds no session')
  }
  return {
    report,
    findings: JSON.parse(file('findings.json')).findings,
    sarif: JSON.parse(file('findings.sarif')),
  }
}

/** Every cURL command of the report, also two in one block. */
const commandsOf = text =>
  [...text.matchAll(/```bash\n([\s\S]*?)\n```/g)].flatMap(m =>
    m[1].split(/^(?=curl )/m).filter(c => c.startsWith('curl ')),
  )

/** Each `**Step n.**` of the report with everything up to the next one. */
const stepsOf = report => report.split(/^\*\*Step \d+\.\*\* /m).slice(1)

const noTwoAreEqual = commands =>
  assert.equal(new Set(commands).size, commands.length, commands.join('\n\n'))

test('a stored script: who stores what, who opens the page, and what each redacted value is', async t => {
  const s = await scan(t)
  const store = (fork, mark) =>
    s.send('writer', 'POST /notes/add/', {
      ...{ status: 302, location: '/notes/7/change/', fork },
      form: { title: 'hello', text: `<img src=x onerror="__kovoAttestExecution('${mark}')">` },
    })
  const first = store('fork-1', 'mark1111')
  s.send('reader', 'GET /notes/7/', { fork: 'fork-1', answer: '<p>1</p>' })
  const second = store('fork-2', 'mark2222')
  s.send('reader', 'GET /notes/7/', { fork: 'fork-2', answer: '<p>2</p>' })
  s.confirm('xss_stored', 'xss_stored', [first, second], {
    hypothesis: 'writer-stored note executes in the reader browser through note_view (stored XSS)',
    target: {
      kind: 'executing_page',
      page: { navigationId: 'r2:1:nav:1', origin: APP, path: '/notes/7/' },
    },
  })
  const { report, findings } = await exported(t, s)
  const steps = stepsOf(report)
  assert.equal(steps.length, 2, 'one round of the proof, not both')
  assert.match(steps[0], /^As `writer`, send `POST \/notes\/add\/`\. It stores the content\./)
  assert.match(steps[0], /alert%28%27mark2222%27%29/, 'a normal browser can run the script')
  assert.match(steps[0], /- `cookie`: the session cookie of `writer`, after signing in\./)
  assert.match(steps[0], /-H 'cookie: \[redacted\]'/)
  assert.match(
    steps[1],
    /^Sign in to a browser as `reader` and open `http:\/\/127\.0\.0\.1:4310\/notes\/7\/`/,
  )
  assert.match(steps[1], /An alert box opens/)
  assert.doesNotMatch(report, /__kovoAttestExecution|persona:/)
  assert.match(
    report,
    /Test accounts: `writer` \(role: writer role\), `reader` \(role: reader role\)\./,
  )

  const heading = /^## 1\. (.*)$/m.exec(report)[1]
  assert.equal(
    heading,
    'Text that a user controls runs as a script in the browser of whoever opens the page (GET /notes/7/)',
  )
  assert.match(report, /What the scan itself wrote: writer-stored note executes/)
  assert.equal(findings[0].category, 'cross-site scripting')
  assert.match(
    findings[0].curl,
    /^# Step 1\. As `writer`[\s\S]*# Step 2\. Sign in to a browser as `reader`/,
  )
})

test('a race: the report prints the simultaneous requests of the last round, not its serial control alone', async t => {
  const s = await scan(t)
  const twin = (fork, n, statuses) =>
    statuses.map(status => s.send('writer', `POST /coupons/${n}/redeem`, { fork, status }))
  const round = n => [
    ...twin(`burst-${n}`, `${n}1`, [200, 200]),
    ...twin(`serial-${n}`, `${n}2`, [200, 409]),
  ]
  s.confirm('economic_conservation', 'race_condition', [...round(1), ...round(2)])
  const { report } = await exported(t, s)
  const steps = stepsOf(report)
  assert.equal(steps.length, 2, 'both halves of the last round, and nothing of the first')
  assert.match(steps[0], /`POST \/coupons\/21\/redeem` 2 times/)
  assert.match(steps[1], /`POST \/coupons\/22\/redeem` 2 times/)
})

test('a stored template: the control stores plain text, the next one shows that the app ran it', async t => {
  const s = await scan(t)
  const round = (fork, n, a, b) => {
    const read = answer =>
      s.send('writer', `GET /preview/?item=${n}`, { fork, answer: `<p>${answer}</p>` })
    const write = text =>
      s.send('writer', `POST /items/${n}/change/`, {
        ...{ status: 302, location: '/items/', fork, form: { name: 'mine', text } },
      })
    return [
      read('PLAIN'),
      write(`kovo_ctl_${n}ab`),
      read(`kovo_ctl_${n}ab`),
      write(`{{ ${a} * ${b} }}`),
      read(a * b),
    ]
  }
  const ids = [...round('canonical', 10, 533, 397), ...round('canonical', 11, 954, 557)]
  s.confirm('compute_expr', 'ssti', ids, { mode: 'stored' })
  const { report } = await exported(t, s)
  const steps = stepsOf(report)
  assert.equal(steps.length, 5, 'the second half of a proof on the live app is its second round')
  assert.match(steps[1], /`POST \/items\/11\/change\/`\. It stores the content/)
  assert.match(steps[2], /^As `writer`, send the request of step 1 again\./)
  assert.match(
    steps[2],
    /Look for `kovo_ctl_11ab` in the answer, where step 1 had `PLAIN`\. It is what step 2 sent in `text`\./,
  )
  assert.match(
    steps[3],
    /It is the request of step 2 with `\{\{ 954 \* 557 \}\}` instead of `kovo_ctl_11ab` in `text`\./,
  )
  assert.match(
    steps[4],
    /Look for `531378` in the answer, where step 3 had `kovo_ctl_11ab`\. No request sent this value: the app worked it out/,
  )
  const commands = commandsOf(report)
  assert.equal(commands.length, 3)
  noTwoAreEqual(commands)
})

test('a finding of one request prints one command, and a control says what it does differently', async t => {
  const one = await scan(t)
  one.confirm('missing_authentication', 'missing_authentication', [
    one.send(null, 'GET /admin/export', { answer: '{"total":3}' }),
  ])
  const alone = (await exported(t, one)).report
  assert.equal(commandsOf(alone).length, 1)
  assert.match(stepsOf(alone)[0], /^Without signing in, send `GET \/admin\/export`\./)

  const two = await scan(t)
  const go = next =>
    two.send(null, `GET /go?next=${encodeURIComponent(next)}`, { status: 302, location: next })
  two.confirm('header_contract', 'open_redirect', [go('https://other.invalid'), go('/home')])
  const { report } = await exported(t, two)
  const [probe, control] = stepsOf(report)
  assert.match(
    probe,
    /sends the browser on to `https:\/\/other\.invalid`\. That is the address sent in `next`\./,
  )
  assert.match(
    control,
    /the request of step 1 with `\/home` instead of `https:\/\/other\.invalid` in `next`\./,
  )
  noTwoAreEqual(commandsOf(report))
})

test('another account sends the same request: the command is not printed again', async t => {
  const s = await scan(t)
  const read = as => s.send(as, 'GET /orders/7', { answer: '{"owner":"writer"}' })
  s.confirm('cross_tenant_read', 'bola', [read('writer'), read('reader')])
  const { report } = await exported(t, s)
  const steps = stepsOf(report)
  assert.equal(commandsOf(report).length, 1)
  assert.match(steps[1], /^As `reader`, send the request of step 1 again\./)
  assert.match(steps[1], /- `cookie`: the session cookie of `reader`/)
  assert.match(steps[1], /The answer is the same as in step 1\./)
})

test('without the storing request the report says so and links the run, and prints no steps that show nothing', async t => {
  const s = await scan(t)
  const read = () => s.send('writer', 'GET /preview/?item=4', { answer: '<p>4</p>' })
  s.confirm('compute_expr', 'ssti', [read(), read()], { mode: 'stored' })
  const { report } = await exported(t, s)
  assert.match(
    report,
    /has the page that shows the content on record, but not the request that stored it\./,
  )
  assert.ok(report.includes(`http://127.0.0.1:8000/runs/${s.run.id}`))
  assert.deepEqual([commandsOf(report), stepsOf(report)], [[], []])
})

/** The routes a report lists for an app whose source and answers `tell` hands to the scan's own ledger. */
function routesOf(t, tell) {
  const root = tempDir(t, 'followed-routes')
  const files = {
    'app/urls.py': 'path("<int:id>/preview/", preview)\npath("<int:id>/export/", export)\n',
    'app/other.py': 'path("<int:id>/export/", other_export)\n',
  }
  mkdirSync(join(root, 'app'))
  for (const [path, text] of Object.entries(files)) writeFileSync(join(root, path), text)
  const ledger = new RunSurfaceLedger()
  const sink = new SourceRouteSink()
  const plane = { hostDir: join(root, 'shared') }
  const options = { target: APP, ledger, counter: () => {}, personas: [], onAnomaly: () => {} }
  const routeLedger = new RunSurfaceAdapter(options)
  sink.bind({ repoRoot: root, plane, routeLedger, spillRouteCoverage: () => {} })
  let n = 0
  tell({
    source: (...rows) => {
      const out = sink.registerRoutes('w1', rows.join('\n'))
      assert.equal(out.kind, 'registered', JSON.stringify(out))
    },
    answer: (path, status, locationTemplate = null) => {
      const id = `x${++n}`
      ledger.recordExchange({
        ...{ origin: APP, method: 'GET', path, status, locationTemplate, persona: 'writer' },
        ...{ authenticated: true, wireObservedServedIdParams: [], attestedOwners: [] },
        ...{ exchangeId: id, workerId: 'w1', roundId: id, liveExemplar: null },
        credentialBearing: { kind: 'none' },
        universe: { kind: 'fork', forkId: `fork-${id}`, baselineEpoch: { kind: 'unread' } },
      })
    },
    judge: path =>
      ledger.recordProve({
        ...{ origin: APP, method: 'GET', path, persona: 'writer', oracle: 'compute_expr' },
        ...{ wireObservedServedIdParams: [], attestedOwners: [], reasonCode: null },
        verdict: { kind: 'confirmed', receiptId: 'r1' },
      }),
  })
  // What a paused run saves and a later session reads back.
  const checkpoint = parseSurfaceCheckpoint(
    JSON.parse(JSON.stringify(surfaceCheckpointOf(ledger.snapshot()))),
  )
  assert.equal(checkpoint.kind, 'loaded')
  const { surface } = buildRunCoverageSummary({
    sensorHealth: { kind: 'not_recorded' },
    ...{ routes: [], moduleRoutes: [], observed: [], secrets: [], stopReason: 'completed' },
    checkpoint,
  })
  const { found, requested, proved, notRequested } = surface
  return { found, requested, proved, notRequested }
}

test('a page with and without its language in front is one route: the source has one handler for both', t => {
  const routes = routesOf(t, ({ source, answer, judge }) => {
    source(
      'GET /:id/preview app/urls.py:1',
      'GET /en/:id/preview app/urls.py:1',
      'GET /:id/export app/urls.py:2',
      'GET /en/:id/export app/urls.py:2',
    )
    answer('/en/123/preview', 200)
    judge('/en/123/preview')
  })
  assert.deepEqual(routes, {
    ...{ found: 2, requested: 1, proved: 1 },
    notRequested: ['GET /en/:id/export'],
  })
})

test('a page with and without its language in front is one route: the app redirects one to the other', t => {
  const routes = routesOf(t, ({ source, answer, judge }) => {
    source('GET /:id/preview app/urls.py:1', 'GET /:id/export app/other.py:1')
    source('GET /en/:id/preview app/urls.py:2', 'GET /en/:id/export app/urls.py:2')
    answer('/123/start', 302, '/en/:id/start')
    answer('/en/123/start', 200)
    answer('/en/123/preview', 200)
    judge('/en/123/preview')
  })
  assert.deepEqual(routes, {
    ...{ found: 2, requested: 1, proved: 1 },
    notRequested: ['GET /en/:id/export'],
  })
})

test('two routes that only look alike stay two', t => {
  const routes = routesOf(t, ({ source, answer }) => {
    source('GET /:id/export app/urls.py:2', 'GET /en/:id/export app/other.py:1')
    answer('/en/123/export', 200)
  })
  assert.deepEqual(routes, {
    ...{ found: 2, requested: 1, proved: 0 },
    notRequested: ['GET /:id/export'],
  })
  // One path of the area is served without the prefix, so a redirect of another one says nothing of the rest.
  const mixed = routesOf(t, ({ source, answer }) => {
    source('GET /:id/export app/urls.py:2', 'GET /en/:id/export app/other.py:1')
    answer('/123/start', 302, '/en/:id/start')
    answer('/en/123/start', 200)
    answer('/123/health', 200)
    answer('/en/123/export', 200)
  })
  assert.deepEqual([mixed.found, mixed.notRequested], [2, ['GET /:id/export']])
})

test('the plain title and the steps are those of the server, also for a report the server writes', async t => {
  const s = await scan(t)
  const read = as => s.send(as, 'GET /orders/7', { answer: '{"owner":"writer"}' })
  const { id } = s.confirm('cross_tenant_read', 'bola', [read('writer'), read('reader')])
  const [found] = reportsRpc.findingReproductions(s.context, { runId: s.run.id, findingId: id })
  assert.equal(found.className, 'broken object-level authorization')
  assert.equal(found.note, null, 'a title the server made itself is not repeated')
  const { findings } = await exported(t, s)
  assert.equal(findings[0].title, found.title)
  assert.equal(findings[0].curl, found.reproduction.script)
  assert.doesNotMatch(found.title, /writer|reader/)
})

test('a request forged by another website: the reads before and after are not printed as the whole way', async t => {
  const s = await scan(t)
  const read = answer => s.send('writer', 'GET /account', { answer })
  s.confirm('browser_csrf', 'csrf', [read('{"mail":"a@app"}'), read('{"mail":"b@app"}')])
  const { report } = await exported(t, s)
  assert.match(report, /A page of another website did this from the browser of a signed-in user\./)
  assert.match(report, /but not that page\. See the run: http:\/\/127\.0\.0\.1:8000\/runs\//)
  assert.deepEqual([commandsOf(report), stepsOf(report)], [[], []])
})

test('the places in the source come first, each with what the function there does, and reach every file', async t => {
  const s = await scan(t)
  const stored = s.send('writer', 'POST /notes/add/', { form: { text: 'hello' } })
  s.confirm('xss_stored', 'xss_stored', [stored], {
    target: {
      kind: 'executing_page',
      page: { navigationId: 'r2:1:nav:1', origin: APP, path: '/notes/7/' },
    },
    placeOf: ({ method }) => ({
      ...{ repo: 'acme/notes', file: 'notes/views.py' },
      ...(method === 'GET' ? { startLine: 4, endLine: 6 } : { startLine: 8, endLine: 10 }),
    }),
  })
  const { report, findings, sarif } = await exported(t, s)
  const [, ...section] = report.slice(report.indexOf('## 1. ')).split('\n').filter(Boolean)
  assert.deepEqual(section.slice(0, 2), [
    '- **Source:** `notes/views.py:4` (the function that answers this page)',
    '- **Source:** `notes/views.py:8` (the function that stores its content)',
  ])
  assert.doesNotMatch(report, /faulty line/)
  assert.deepEqual(
    findings[0].codeLocations.map(l => [l.file, l.startLine, l.label]),
    [
      ['notes/views.py', 4, 'the function that answers this page'],
      ['notes/views.py', 8, 'the function that stores its content'],
    ],
  )
  const places = sarif.runs[0].results[0].locations.map(l => l.physicalLocation)
  assert.deepEqual(
    places.map(p => [p.artifactLocation.uri, p.region.startLine]),
    [
      ['acme/notes/notes/views.py', 4],
      ['acme/notes/notes/views.py', 8],
    ],
  )
  const prompt = formatFixPrompt({ ...findings[0], observedFacts: [] })
  assert.match(
    prompt,
    /`notes\/views\.py:4-6` \(acme\/notes\) — the function that answers this page/,
  )
})

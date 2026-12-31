/**
 * Project schedules and Slack alerts, on the real store, scheduler, RPC handlers and egress gateway. Only the outer
 * edges are test doubles: a loopback HTTP server stands in for Slack, and most tests start a run row instead of a scan.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { promisify } from 'node:util'
import { newRun, type Finding } from '../src/domain.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { projectSchedulerOf, schedulesRpc } from '../src/server/app/rpc/schedules.ts'
import { AppRuntime } from '../src/server/app-runtime.ts'
import { computeFindingFingerprint } from '../src/server/core/dedup/finding-fingerprint.ts'
import { Execution } from '../src/server/execution.ts'
import { activateLicense } from '../src/server/license.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  computeNextRunAt,
  ProjectScheduler,
  type ProjectSchedulerDeps,
} from '../src/server/scheduler/project-scheduler.ts'
import {
  buildDeltaMessage,
  computeFindingDelta,
  postToSlack,
  redactWebhook,
  type SlackMessage,
} from '../src/server/scheduler/slack-delta-alert.ts'
import {
  parseSlackWebhookUrl,
  readProjectSchedule,
  saveProjectSchedule,
  type ConfirmedFindingRow,
} from '../src/server/storage/repos/schedules.ts'
import { writeStoreSetting } from '../src/server/storage/repos/telemetry-settings.ts'
import { Store } from '../src/server/store.ts'
import { licensePublicKeys, mintLicense } from './helpers/license-keys.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { withEnv } from './helpers/with-env.ts'

// `.test` has no public apex, so starting a run looks up no subdomains.
const ORIGIN = 'https://app-a.test'
const SECRET_PATH = '/services/T000/B000/hush-hush-token'
const TEST_POLICY = { allowLoopback: true }
const PROD_POLICY = { allowLoopback: false }
const NOW = Date.UTC(2026, 0, 7, 10, 30) // a Wednesday
const DASHBOARD = 'https://kovo.example.com'

function tempStore(t: TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-schedules-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}

const newProjectId = (store: Store, name = 'app-a'): string =>
  store.createProject({
    requestId: randomUUID(),
    name,
    environment: 'public',
    seeds: [ORIGIN],
  }).id

type RunStatusValue = 'running' | 'complete' | 'failed'

/** A run row in the given status, `createdAt` ms after the epoch. */
function addRun(
  store: Store,
  projectId: string,
  status: RunStatusValue,
  createdAt = Date.now(),
): string {
  const { id } = store.createRun(
    newRun.parse({ requestId: randomUUID(), projectId, goal: 'Check access control.' }),
  )
  store.client
    .prepare('UPDATE runs SET status = ?, created_at = ? WHERE id = ?')
    .run(status, createdAt, id)
  return id
}

const setStatus = (store: Store, runId: string, status: RunStatusValue): void => {
  store.client.prepare('UPDATE runs SET status = ? WHERE id = ?').run(status, runId)
}

const hashOf = (endpoint: string): string =>
  computeFindingFingerprint({ origin: ORIGIN, cwe: 'CWE-639', endpoint, method: 'GET' }).hash

function addConfirmed(store: Store, runId: string, endpoint: string): void {
  const run = store.run(runId)
  const id = randomUUID()
  const fingerprintHash = hashOf(endpoint)
  store.upsertFindingRecord({
    runId,
    assetId: ORIGIN,
    goalRevision: run.goalRevision,
    findingId: id,
    checkId: 'hsts',
    caseId: endpoint,
    findingKind: 'baseline_check',
    sourceOrigins: [ORIGIN],
    verificationTier: 'baseline_confirmed',
    verificationClass: 'runtime_confirmed',
    finding: {
      ...findingOf(`Cross-account read on GET ${endpoint}`),
      id,
      fingerprintHash,
      findingKind: 'baseline_check',
      verificationTier: 'baseline_confirmed',
    },
  })
}

const findingOf = (title: string, severity: Finding['severity'] = 'high'): Finding => ({
  id: title,
  origin: ORIGIN,
  title,
  status: 'confirmed',
  severity,
  cwe: 'CWE-639',
  reason: 'r',
  remediation: 'm',
  evidenceIds: [],
  scopeRevision: 0,
})

const row = (endpoint: string, severity?: Finding['severity']): ConfirmedFindingRow => ({
  fingerprintHash: hashOf(endpoint),
  finding: findingOf(endpoint, severity),
})

/** A loopback stand-in for Slack. It answers the statuses in order and repeats the last one. */
async function mockSlack(t: TestContext, ...statuses: [number, ...number[]]) {
  const received: SlackMessage[] = []
  const server = createServer((req, res) => {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => {
      body += chunk
    })
    req.on('end', () => {
      assert.equal(req.method, 'POST')
      assert.equal(req.url, SECRET_PATH)
      assert.equal(req.headers['content-type'], 'application/json')
      received.push(JSON.parse(body) as SlackMessage)
      res.writeHead(statuses[Math.min(received.length, statuses.length) - 1]!).end('answer')
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const { port } = server.address() as AddressInfo
  return { url: `http://127.0.0.1:${port}${SECRET_PATH}`, received }
}

function captureWarnings(t: TestContext): string[] {
  const lines: string[] = []
  t.mock.method(console, 'warn', (...args: unknown[]) => void lines.push(args.join(' ')))
  return lines
}

function schedulerFor(t: TestContext, store: Store, over: Partial<ProjectSchedulerDeps> = {}) {
  const launched: string[] = []
  const scheduler = new ProjectScheduler({
    client: () => store.client,
    launchScan: projectId => {
      launched.push(projectId)
      return Promise.resolve({ runId: addRun(store, projectId, 'running') })
    },
    isSchedulerEnabled: () => true,
    dashboardOrigin: () => DASHBOARD,
    webhookPolicy: TEST_POLICY,
    redactionPolicy: () => ({ zdr: false, secrets: [] }),
    now: () => NOW,
    ...over,
  })
  t.after(() => scheduler.stop())
  return { scheduler, launched }
}

function saveDue(store: Store, projectId: string, slackWebhookUrl: string | null = null): void {
  saveProjectSchedule(store.client, {
    projectId,
    enabled: true,
    cadence: 'daily',
    utcHour: 10,
    utcDayOfWeek: 0,
    slackWebhookUrl,
    nextRunAt: NOW - 1,
  })
}

describe('Slack webhook URL', () => {
  it('accepts only https in production, and loopback http only on a test server', () => {
    const https = `https://hooks.slack.com${SECRET_PATH}`
    assert.equal(parseSlackWebhookUrl(` ${https} `, PROD_POLICY), https)
    const loopback = ['http://127.0.0.1:9/x', 'http://localhost:9/x']
    for (const url of loopback) assert.equal(parseSlackWebhookUrl(url, TEST_POLICY), url)
    const always = [
      'http://169.254.169.254/latest',
      'http://10.0.0.1/x',
      'http://hooks.slack.com/x',
      'http://127.0.0.1.example.com/x',
      'file:///etc/passwd',
      'https://user:pw@hooks.slack.com/x',
      'not a url',
    ]
    for (const url of always) assert.throws(() => parseSlackWebhookUrl(url, TEST_POLICY), url)
    for (const url of loopback) assert.throws(() => parseSlackWebhookUrl(url, PROD_POLICY), url)
  })

  it('never repeats a rejected URL in the error', () => {
    assert.throws(
      () => parseSlackWebhookUrl(`http://hooks.slack.com${SECRET_PATH}`, PROD_POLICY),
      (error: Error) => !error.message.includes('hush-hush') && /https/.test(error.message),
    )
  })

  it('redacts the URL and its path from any text', () => {
    const url = `https://hooks.slack.com${SECRET_PATH}`
    const text = redactWebhook(`POST ${url} failed; path ${SECRET_PATH}`, url)
    assert.doesNotMatch(text, /hush-hush|T000/)
  })

  it('refuses to dial a private address behind an https name or a loopback URL in production', async () => {
    const ctx = { webhookPolicy: PROD_POLICY, signal: new AbortController().signal }
    const message: SlackMessage = { text: 'x', blocks: [] }
    for (const url of ['https://10.0.0.1/hush-hush', 'https://169.254.169.254/hush-hush']) {
      const outcome = await postToSlack(url, message, ctx)
      assert.equal(outcome.kind, 'failed')
      assert.doesNotMatch(JSON.stringify(outcome), /hush-hush/)
    }
    assert.equal((await postToSlack('http://127.0.0.1:9/x', message, ctx)).kind, 'failed')
  })
})

describe('computeNextRunAt', () => {
  const daily = { cadence: 'daily', utcDayOfWeek: 0 } as const
  const weekly = { cadence: 'weekly', utcHour: 10 } as const

  it('daily: today when the hour is ahead, else tomorrow, always strictly later', () => {
    assert.equal(computeNextRunAt({ ...daily, utcHour: 11 }, NOW), Date.UTC(2026, 0, 7, 11))
    assert.equal(computeNextRunAt({ ...daily, utcHour: 10 }, NOW), Date.UTC(2026, 0, 8, 10))
    const onTheHour = Date.UTC(2026, 11, 31, 10)
    assert.equal(computeNextRunAt({ ...daily, utcHour: 10 }, onTheHour), Date.UTC(2027, 0, 1, 10))
  })

  it('weekly: the next such weekday and hour', () => {
    assert.equal(computeNextRunAt({ ...weekly, utcDayOfWeek: 5 }, NOW), Date.UTC(2026, 0, 9, 10))
    assert.equal(computeNextRunAt({ ...weekly, utcDayOfWeek: 1 }, NOW), Date.UTC(2026, 0, 12, 10))
    assert.equal(computeNextRunAt({ ...weekly, utcDayOfWeek: 3 }, NOW), Date.UTC(2026, 0, 14, 10))
    assert.equal(
      computeNextRunAt({ ...weekly, utcDayOfWeek: 3, utcHour: 23 }, NOW),
      Date.UTC(2026, 0, 7, 23),
    )
  })
})

describe('finding delta', () => {
  it('splits new, still open and not re-observed by fingerprint, worst first', () => {
    const delta = computeFindingDelta(
      [row('/a'), row('/b', 'low'), row('/c', 'critical')],
      [row('/a'), row('/gone')],
    )
    const titles = (findings: readonly Finding[]) => findings.map(f => f.title)
    assert.deepEqual(titles(delta.newConfirmed), ['/c', '/b'])
    assert.deepEqual(titles(delta.stillOpen), ['/a'])
    assert.deepEqual(titles(delta.notReobserved), ['/gone'])
    assert.equal(computeFindingDelta([row('/a')], null).newConfirmed.length, 1)
  })

  it('keeps two rows without a stored fingerprint apart', () => {
    const bare = (title: string) => ({ fingerprintHash: null, finding: findingOf(title) })
    const delta = computeFindingDelta([bare('Read A'), bare('Read B')], [bare('Read A')])
    assert.deepEqual(
      delta.newConfirmed.map(f => f.title),
      ['Read B'],
    )
  })

  it('escapes finding text, says how many findings it left out, and fits the Slack limits', () => {
    const rows = Array.from({ length: 8 }, (_, i) => ({
      fingerprintHash: String(i),
      finding: findingOf(`<!channel> ${'&'.repeat(900)} ${i}`),
    }))
    const message = buildDeltaMessage({
      projectName: 'Acme Corp '.repeat(40),
      runUrl: `${DASHBOARD}/runs/r1`,
      delta: computeFindingDelta(rows, null),
      policy: { zdr: false, secrets: [] },
    })
    const sections = message.blocks.flatMap(b =>
      b.type === 'section' && 'text' in b ? [b.text.text] : [],
    )
    assert.equal(sections.length, 1)
    assert.ok(sections[0]!.length <= 3000)
    assert.match(sections[0]!, /3 more in the run/)
    assert.doesNotMatch(sections[0]!, /<!channel>|&(?!amp;|lt;|gt;)/)
    const header = message.blocks[0]!
    assert.ok(header.type === 'header' && header.text.text.length <= 150)
  })
})

describe('ProjectScheduler', () => {
  it('starts a due project once and moves it to the next slot', async t => {
    const store = tempStore(t)
    const due = newProjectId(store)
    const later = newProjectId(store, 'app-b')
    saveDue(store, due)
    saveProjectSchedule(store.client, {
      ...readProjectSchedule(store.client, due),
      projectId: later,
      nextRunAt: NOW + 1,
    })
    const { scheduler, launched } = schedulerFor(t, store)
    await Promise.all([scheduler.tick(), scheduler.tick()])
    await scheduler.tick()
    assert.deepEqual(launched, [due])
    const saved = readProjectSchedule(store.client, due)
    assert.equal(saved.lastRunAt, NOW)
    assert.equal(saved.nextRunAt, Date.UTC(2026, 0, 8, 10))
  })

  it('never overlaps a running scan; the slot stays due until that scan ends', async t => {
    const store = tempStore(t)
    const projectId = newProjectId(store)
    const manual = addRun(store, projectId, 'running')
    saveDue(store, projectId)
    const { scheduler, launched } = schedulerFor(t, store)
    await scheduler.tick()
    assert.deepEqual(launched, [])
    await assert.rejects(scheduler.runNow(projectId), /already running/)
    setStatus(store, manual, 'complete')
    await scheduler.tick()
    assert.deepEqual(launched, [projectId])
  })

  it('an expired license pauses scans and alerts and keeps every schedule', async t => {
    const store = tempStore(t)
    const slack = await mockSlack(t, 200)
    const projectId = newProjectId(store)
    saveDue(store, projectId, slack.url)
    const before = readProjectSchedule(store.client, projectId)
    let licensed = false
    const { scheduler, launched } = schedulerFor(t, store, { isSchedulerEnabled: () => licensed })
    await scheduler.tick()
    await assert.rejects(scheduler.runNow(projectId), /paused/)
    await assert.rejects(scheduler.sendTestAlert(projectId), /paused/)
    assert.deepEqual(launched, [])
    assert.equal(slack.received.length, 0)
    assert.deepEqual(readProjectSchedule(store.client, projectId), before)
    licensed = true
    await scheduler.tick()
    assert.deepEqual(launched, [projectId])
  })

  it('records a failed start, waits for the next slot, and still serves the other projects', async t => {
    const store = tempStore(t)
    const warnings = captureWarnings(t)
    const projects = [newProjectId(store), newProjectId(store, 'app-b')].sort()
    for (const id of projects) saveDue(store, id)
    const { scheduler } = schedulerFor(t, store, {
      launchScan: id =>
        id === projects[0]
          ? Promise.reject(new Error('no model configured'))
          : Promise.resolve({ runId: addRun(store, id, 'running') }),
    })
    await scheduler.tick()
    const [failed, started] = projects.map(id => readProjectSchedule(store.client, id))
    assert.equal(failed!.lastRunError, 'no model configured')
    assert.equal(failed!.nextRunAt, Date.UTC(2026, 0, 8, 10))
    assert.notEqual(started!.lastRunId, null)
    assert.equal(warnings.length, 1)
  })

  it('sends one Block Kit delta per completed run and retries a 503 once', async t => {
    const store = tempStore(t)
    const slack = await mockSlack(t, 503, 200)
    const projectId = newProjectId(store, 'Acme Corp')
    const previous = addRun(store, projectId, 'complete', NOW)
    for (const path of ['/a', '/gone']) addConfirmed(store, previous, path)
    // A later failed scan is never the baseline.
    addRun(store, projectId, 'failed', NOW + 1)
    saveDue(store, projectId, slack.url)
    const { scheduler } = schedulerFor(t, store)
    const { runId } = await scheduler.runNow(projectId)
    for (const path of ['/a', '/new']) addConfirmed(store, runId, path)
    await scheduler.tick()
    assert.equal(slack.received.length, 0, 'the run is still going')

    setStatus(store, runId, 'complete')
    // "Run now" and the timer reach the finished run together.
    await Promise.all([scheduler.runNow(projectId), scheduler.tick()])
    assert.equal(slack.received.length, 2, 'the 503 and its one retry')
    const [first, second] = slack.received
    assert.deepEqual(first, second)
    assert.match(second!.text, /Acme Corp: 1 new confirmed, 1 still open, 1 not re-observed$/)
    assert.deepEqual(
      second!.blocks.map(b => b.type),
      ['header', 'section', 'section', 'context', 'actions'],
    )
    const json = JSON.stringify(second)
    for (const part of ['*New confirmed*', '*Still open*', '*Not re-observed*', 'GET /new']) {
      assert.ok(json.includes(part), part)
    }
    // No retest ran, so the absence of `/gone` is never published as a fix.
    assert.doesNotMatch(json, /verified fixed/i)
    assert.match(json, /does not prove a fix/)
    assert.ok(json.includes(`"url":"${DASHBOARD}/runs/${runId}"`))
    assert.equal(readProjectSchedule(store.client, projectId).lastAlert.kind, 'ok')
  })

  it('a Slack outage is recorded without the URL and leaves the scan alone', async t => {
    const store = tempStore(t)
    const warnings = captureWarnings(t)
    const slack = await mockSlack(t, 500)
    const projectId = newProjectId(store)
    saveDue(store, projectId, slack.url)
    const { scheduler } = schedulerFor(t, store)
    const { runId } = await scheduler.runNow(projectId)
    setStatus(store, runId, 'complete')
    await scheduler.tick()
    await scheduler.tick()
    assert.equal(slack.received.length, 2, 'one retry, and no resend on the next pass')
    const { lastAlert } = readProjectSchedule(store.client, projectId)
    assert.ok(lastAlert.kind === 'failed' && /HTTP 500/.test(lastAlert.error))
    assert.equal(store.run(runId).status, 'complete')
    assert.equal(warnings.length, 1)
    assert.doesNotMatch(warnings.join(), /hush-hush/)
  })

  it('a failed scan sends no delta, so nothing is reported as fixed', async t => {
    const store = tempStore(t)
    const slack = await mockSlack(t, 200)
    const projectId = newProjectId(store)
    addConfirmed(store, addRun(store, projectId, 'complete', NOW), '/a')
    saveDue(store, projectId, slack.url)
    const { scheduler } = schedulerFor(t, store)
    const { runId } = await scheduler.runNow(projectId)
    setStatus(store, runId, 'failed')
    await scheduler.tick()
    assert.equal(slack.received.length, 0)
    assert.equal(readProjectSchedule(store.client, projectId).lastAlertRunId, runId)
  })

  it('stop() cuts a hanging delivery, and the next start sends that alert', async t => {
    const store = tempStore(t)
    const hanging = createServer(() => {})
    hanging.listen(0, '127.0.0.1')
    await once(hanging, 'listening')
    t.after(() => {
      hanging.closeAllConnections()
      hanging.close()
    })
    const projectId = newProjectId(store)
    saveDue(store, projectId, `http://127.0.0.1:${(hanging.address() as AddressInfo).port}/x`)
    const first = schedulerFor(t, store).scheduler
    const { runId } = await first.runNow(projectId)
    setStatus(store, runId, 'complete')
    const connected = once(hanging, 'request')
    const pass = first.tick()
    await connected
    await first.stop()
    await pass
    assert.equal(readProjectSchedule(store.client, projectId).lastAlertRunId, null)

    const slack = await mockSlack(t, 200)
    saveDue(store, projectId, slack.url)
    await schedulerFor(t, store).scheduler.tick()
    assert.equal(slack.received.length, 1)
  })
})

describe('schedule RPC on the real runtime', () => {
  const nowSec = () => Math.floor(Date.now() / 1000)

  function rpcHarness(t: TestContext, license: 'pro' | 'none' = 'pro') {
    const env = withEnv({
      KOVO_TEST_ALLOW_LOOPBACK_SLACK_WEBHOOK: '1',
      KOVO_OFFLINE: '1',
      KOVO_ALLOW_LOCAL_MODEL: '1',
    })
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-schedule-rpc-'))
    const runtime = new AppRuntime({ dataDir, maintenance: false, licensePublicKeys })
    if (license === 'pro') {
      activateLicense(runtime.store, mintLicense(nowSec()), { publicKeys: licensePublicKeys })
    }
    const execution = new Execution(runtime.store, { runtime, backend: new LocalJqBackend() })
    const ctx = createActionContext({ store: () => runtime.store, execution: () => execution })
    t.after(async () => {
      await execution.stop()
      await runtime.dispose()
      rmSync(dataDir, { recursive: true, force: true })
      env[Symbol.dispose]()
    })
    return { runtime, execution, ctx, projectId: newProjectId(runtime.store) }
  }

  const settings = { enabled: true, cadence: 'weekly', utcHour: 3, utcDayOfWeek: 2 } as const

  it('saves settings, never answers with the webhook URL, and sends the test alert', async t => {
    const { ctx, projectId } = rpcHarness(t)
    const slack = await mockSlack(t, 200)
    await assert.rejects(schedulesRpc.sendTestAlert(ctx, { projectId }), /Save a Slack webhook/)
    const saved = schedulesRpc.saveSchedule(ctx, {
      ...settings,
      projectId,
      webhook: { kind: 'replace', url: slack.url },
    })
    assert.deepEqual(saved.webhook, { kind: 'saved', host: new URL(slack.url).host })
    assert.equal(new Date(saved.nextRunAt!).getUTCDay(), 2)
    assert.deepEqual(await schedulesRpc.sendTestAlert(ctx, { projectId }), { kind: 'ok' })
    assert.match(slack.received[0]!.text, /test alert for app-a/)

    const paused = schedulesRpc.saveSchedule(ctx, {
      ...settings,
      enabled: false,
      projectId,
      webhook: { kind: 'keep' },
    })
    assert.equal(paused.nextRunAt, null)
    assert.equal(paused.webhook.kind, 'saved')
    assert.equal(paused.lastAlert.kind, 'ok')
    assert.doesNotMatch(JSON.stringify([saved, paused]), /hush-hush/)
    const removed = schedulesRpc.saveSchedule(ctx, {
      ...settings,
      projectId,
      webhook: { kind: 'remove' },
    })
    assert.deepEqual(removed.webhook, { kind: 'none' })
    assert.throws(() => schedulesRpc.getSchedule(ctx, { projectId: randomUUID() }), /not found/i)
  })

  it('cleans the project name in the test alert under ZDR, before and after the first scan', async t => {
    const { runtime, ctx } = rpcHarness(t)
    const zdr = withEnv({ KOVO_ZDR_MODE: '1' })
    t.after(() => zdr[Symbol.dispose]())
    const slack = await mockSlack(t, 200)
    const projectId = newProjectId(runtime.store, 'Portal of jane.doe@customer-mail.com')
    schedulesRpc.saveSchedule(ctx, {
      ...settings,
      projectId,
      webhook: { kind: 'replace', url: slack.url },
    })
    assert.deepEqual(await schedulesRpc.sendTestAlert(ctx, { projectId }), { kind: 'ok' })
    addRun(runtime.store, projectId, 'complete')
    assert.deepEqual(await schedulesRpc.sendTestAlert(ctx, { projectId }), { kind: 'ok' })
    assert.equal(slack.received.length, 2)
    for (const message of slack.received) {
      assert.match(message.text, /Portal of \[pii:email\]/)
      assert.doesNotMatch(JSON.stringify(message), /jane\.doe/)
    }
  })

  it('runs only while a stored license unlocks the scheduler, without a restart', async t => {
    const { runtime, ctx, projectId } = rpcHarness(t, 'none')
    const slack = await mockSlack(t, 200)
    schedulesRpc.saveSchedule(ctx, {
      ...settings,
      projectId,
      webhook: { kind: 'replace', url: slack.url },
    })
    const testAlert = () => schedulesRpc.sendTestAlert(ctx, { projectId })
    const store = (claims: Record<string, unknown>) =>
      writeStoreSetting(runtime.store, 'pro_license_key', mintLicense(nowSec(), claims))

    await assert.rejects(testAlert(), /paused: check the license/)
    await assert.rejects(schedulesRpc.runScheduleNow(ctx, { projectId }), /paused/)
    store({ features: ['team_auth', 'audit_log'] })
    await assert.rejects(testAlert(), /paused/)
    store({})
    assert.deepEqual(await testAlert(), { kind: 'ok' })
    store({ exp: nowSec() - 1 })
    await assert.rejects(testAlert(), /paused/)
    store({ kid: 'k9' })
    await assert.rejects(testAlert(), /paused/)
    store({})
    runtime.killSwitch.trigger('test')
    await assert.rejects(testAlert(), /paused/)
    assert.equal(slack.received.length, 1)
  })

  it('Run now says why a scan cannot start', async t => {
    const { ctx, projectId } = rpcHarness(t)
    await assert.rejects(schedulesRpc.runScheduleNow(ctx, { projectId }), /MODEL_REQUIRED/)
    assert.match(schedulesRpc.getSchedule(ctx, { projectId }).lastRunError ?? '', /MODEL_REQUIRED/)
  })

  it('Run now repeats the latest settings on the approved hosts only, without the yolo policy', async t => {
    const { runtime, execution, ctx, projectId } = rpcHarness(t)
    const db = runtime.store
    await saveModelProfile(
      {
        ...{ name: 'local', model: 'test/model', key: 'not-a-key', protocol: 'responses' },
        ...{ endpoint: 'http://127.0.0.1:9/v1', contextWindow: 128_000 },
        ...{ inputCostPerMtok: 1, cachedInputCostPerMtok: 0.1, outputCostPerMtok: 2 },
      },
      db,
      { skipConnectionCheck: true },
    )
    db.addProjectAsset({
      requestId: randomUUID(),
      projectId,
      origin: 'https://cdn.example.net',
      source: 'Manual entry',
      thirdParty: true,
    })
    const earlier = db.createRun(
      newRun.parse({
        requestId: randomUUID(),
        projectId,
        goal: 'Check the admin routes.',
        capabilityTier: 3,
        approvalPolicy: 'yolo',
        budgetUsd: 7,
      }),
    )
    // The scheduler only has to start the run; a stopped engine keeps it from working on it.
    await execution.stop()
    const { runId } = await schedulesRpc.runScheduleNow(ctx, { projectId })
    assert.notEqual(runId, earlier.id)
    const run = db.run(runId)
    assert.equal(run.status, 'running')
    assert.equal(run.goal, 'Check the admin routes.')
    assert.equal(run.capabilityTier, 3)
    assert.equal(run.budgetUsd, 7)
    assert.equal(run.approvalPolicy, 'auto_review')
    assert.deepEqual(
      run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin),
      [ORIGIN],
    )
    assert.equal(schedulesRpc.getSchedule(ctx, { projectId }).lastRunId, runId)
  })

  it('the server starts on a workspace that requires team sign-in', async t => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-schedule-boot-'))
    t.after(() => rmSync(dataDir, { recursive: true, force: true }))
    const entry = new URL('../src/server.ts', import.meta.url).href
    const boot = `const { initialize } = await import(${JSON.stringify(entry)})
      const runtime = initialize({ maintenance: false })
      await runtime.dispose()
      console.log('started')
      process.exit(0)`
    // The pinned keys refuse this license, and a refused license keeps team sign-in required.
    const { stdout } = await promisify(execFile)(
      process.execPath,
      ['--input-type=module', '-e', boot],
      {
        env: {
          ...process.env,
          KOVO_DATA_DIR: dataDir,
          KOVO_LICENSE_KEY: mintLicense(nowSec()),
          KOVO_OFFLINE: '1',
        },
      },
    )
    assert.match(stdout, /started/)
  })

  it('dispose() stops the scheduler, and deleting a project deletes its schedule', async t => {
    const { runtime, ctx, projectId } = rpcHarness(t)
    const scheduler = projectSchedulerOf(ctx)
    assert.equal(projectSchedulerOf(ctx), scheduler)
    schedulesRpc.saveSchedule(ctx, { ...settings, projectId, webhook: { kind: 'keep' } })
    runtime.store.deleteProject(projectId)
    assert.equal(readProjectSchedule(runtime.store.client, projectId).enabled, false)
    const report = await runtime.dispose()
    assert.deepEqual(report.errors, [])
    await assert.rejects(scheduler.runNow(projectId), /paused/)
  })
})

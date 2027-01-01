/**
 * A scheduled scan's Slack alert follows the clean-up rules of `runData` and the report exports: personal data goes under
 * `KOVO_ZDR_MODE`, the run's own secrets always, and findings of an earlier goal revision are not counted. Real store, scheduler and egress gateway; only a loopback HTTP server stands in for Slack.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { chmodSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { it, type TestContext } from 'node:test'
import { createPersona, newRun } from '../src/domain.ts'
import { loadExportRedactionPolicy } from '../src/server/app/export/export-redaction-policy.ts'
import { findingTextOf } from '../src/server/app/rpc/run-finding-text.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { ProjectScheduler } from '../src/server/scheduler/project-scheduler.ts'
import {
  confirmedFindingRows,
  readProjectSchedule,
  saveProjectSchedule,
} from '../src/server/storage/repos/schedules.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'

const ORIGIN = 'https://app-a.test'
const EMAIL = 'jane.doe@customer-mail.com'
const TITLE = `Cross-account read of the invoice of ${EMAIL}`

const PERSONA_SECRET = 'plain-looking-persona-value-0001'

interface FindingText {
  readonly title: string
  readonly origin?: string
}

/** A project with a due alert channel: its scheduler, a loopback Slack, and one persona every scan approves. */
async function scheduledProject(t: TestContext, zdr: '0' | '1', projectName = 'app-a') {
  const env = withEnv({ KOVO_ZDR_MODE: zdr })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-slack-zdr-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const posted: string[] = []
  const slack = createServer((req, res) => {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => {
      body += chunk
    })
    req.on('end', () => {
      posted.push(body)
      res.writeHead(200).end('ok')
    })
  })
  slack.listen(0, '127.0.0.1')
  await once(slack, 'listening')
  t.after(() => {
    slack.closeAllConnections()
    slack.close()
  })

  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: projectName,
    environment: 'public',
    seeds: [ORIGIN],
  })
  const persona = createProjectPersona(
    store,
    createPersona.parse({
      requestId: randomUUID(),
      projectId,
      handle: 'member',
      roleLabel: 'Member',
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      secret: PERSONA_SECRET,
    }),
  )
  const { cid } = store.client
    .prepare('SELECT credential_id AS cid FROM personas WHERE id = ?')
    .get(persona.id) as { cid: string }
  saveProjectSchedule(store.client, {
    projectId,
    enabled: true,
    cadence: 'daily',
    utcHour: 10,
    utcDayOfWeek: 0,
    slackWebhookUrl: `http://127.0.0.1:${(slack.address() as AddressInfo).port}/hook`,
    nextRunAt: Date.now() + 3_600_000,
  })
  const scheduler = new ProjectScheduler({
    client: () => store.client,
    launchScan: async id => {
      const { id: runId } = store.createRun(
        newRun.parse({
          requestId: randomUUID(),
          projectId: id,
          goal: 'Check access control.',
          capabilityTier: 2,
        }),
      )
      store.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
      const discovered = store.run(runId)
      store.command({
        requestId: randomUUID(),
        runId,
        action: 'scope',
        assetIds: discovered.candidates.map(c => c.id),
        expectedScopeRevision: discovered.scopeRevision,
        consent: true,
        capabilityTier: 2,
        approvedPersonaIds: [persona.id],
      })
      return { runId }
    },
    isSchedulerEnabled: () => true,
    dashboardOrigin: () => 'https://kovo.example.com',
    webhookPolicy: { allowLoopback: true },
    redactionPolicy: run =>
      loadExportRedactionPolicy(store, run, {
        zdr: undefined,
        extraSecrets: [],
        context: 'Slack alert',
      }),
    now: () => Date.now(),
  })
  t.after(() => scheduler.stop())

  const confirm = (runId: string, { title, origin = ORIGIN }: FindingText): void => {
    const findingId = randomUUID()
    store.upsertFindingRecord({
      runId,
      assetId: ORIGIN,
      goalRevision: store.run(runId).goalRevision,
      findingId,
      checkId: 'hsts',
      caseId: title,
      findingKind: 'baseline_check',
      sourceOrigins: [ORIGIN],
      verificationTier: 'baseline_confirmed',
      verificationClass: 'runtime_confirmed',
      finding: {
        id: findingId,
        origin,
        title,
        status: 'confirmed',
        severity: 'high',
        cwe: 'CWE-639',
        reason: 'r',
        remediation: 'm',
        evidenceIds: [],
        scopeRevision: 0,
        findingKind: 'baseline_check',
        verificationTier: 'baseline_confirmed',
      },
    })
  }
  const complete = (runId: string): void => {
    placeRun(store, runId, { status: 'complete' })
  }
  return {
    ...{ store, scheduler, projectId, posted, confirm, complete },
    credentialPath: join(dir, 'credentials', cid),
  }
}

/** Completes one scheduled run with one new confirmed finding; returns the posted body and the `runData` view of it. */
async function alertOfCompletedRun(
  t: TestContext,
  zdr: '0' | '1',
  finding: FindingText = { title: TITLE },
  projectName?: string,
) {
  const project = await scheduledProject(t, zdr, projectName)
  const { store, scheduler, projectId, posted } = project
  const { runId } = await scheduler.runNow(projectId)
  project.confirm(runId, finding)
  project.complete(runId)
  await scheduler.tick()

  assert.equal(posted.length, 1)
  assert.match(posted[0]!, /Cross-account read of/, 'the finding is in the alert')
  const findings = confirmedFindingRows(store.client, runId).map(row => row.finding)
  const runData = JSON.stringify(findingTextOf(store, { id: runId, projectId }, { findings }))
  return { alert: posted[0]!, runData }
}

it('without ZDR the Slack alert and runData keep the stored finding title', async t => {
  const { alert, runData } = await alertOfCompletedRun(t, '0')
  assert.ok(runData.includes(TITLE))
  assert.ok(alert.includes(TITLE))
})

it('with ZDR the Slack alert drops the personal data that runData drops from the title', async t => {
  const { alert, runData } = await alertOfCompletedRun(t, '1')
  assert.ok(!runData.includes(EMAIL), 'control: runData removes the email')
  assert.ok(!alert.includes(EMAIL), 'the email in the finding title was posted to Slack')
})

for (const address of [EMAIL, encodeURIComponent(EMAIL)]) {
  it(`only ZDR drops ${address} from the path of the origin`, async t => {
    const finding = {
      title: 'Cross-account read of an invoice',
      origin: `${ORIGIN}/users/${address}`,
    }
    assert.ok((await alertOfCompletedRun(t, '0', finding)).alert.includes(address))
    const { alert } = await alertOfCompletedRun(t, '1', finding)
    assert.ok(!alert.includes('jane.doe'), alert)
    assert.ok(alert.includes(`${ORIGIN}/users/`), alert)
  })
}

it('only ZDR drops personal data from the project name, in the header and the notification', async t => {
  const name = `Portal of ${EMAIL}`
  const kept = JSON.parse((await alertOfCompletedRun(t, '0', undefined, name)).alert)
  assert.ok(kept.text.includes(name) && kept.blocks[0].text.text.includes(name))
  const { alert } = await alertOfCompletedRun(t, '1', undefined, name)
  assert.ok(!alert.includes('jane.doe'), alert)
  const cleaned = JSON.parse(alert)
  assert.match(cleaned.text, /Portal of \[pii:email\]/)
  assert.match(cleaned.blocks[0].text.text, /Portal of \[pii:email\]/)
})

it('drops a secret of a persona of the run from the title, with and without ZDR', async t => {
  for (const zdr of ['0', '1'] as const) {
    const title = `Cross-account read of ${PERSONA_SECRET} by another member`
    const { alert } = await alertOfCompletedRun(t, zdr, { title })
    assert.ok(!alert.includes(PERSONA_SECRET), alert)
    assert.ok(alert.includes('by another member'), alert)
  }
})

it('leaves no half of an address where a long title is cut', async t => {
  // The cut of a line moves over every position of the address.
  const longTitle = (padding: number) =>
    `Cross-account read of ${'x'.repeat(padding)} ${EMAIL} ${'y'.repeat(600)}`
  const plain = (await alertOfCompletedRun(t, '0', { title: longTitle(0) })).alert
  const line = /• [^\n"\\]*…/.exec(plain)![0]
  const beforeAddress = line.indexOf(EMAIL)
  const padding = line.length - beforeAddress - Math.floor(EMAIL.length / 2)
  const title = longTitle(padding)
  const uncleaned = (await alertOfCompletedRun(t, '0', { title })).alert
  assert.match(uncleaned, /jane\.doe[^ ]*…/, 'control: the cut is inside the address')
  assert.ok(!uncleaned.includes(EMAIL), 'control: the cut is inside the address')
  const { alert } = await alertOfCompletedRun(t, '1', { title })
  assert.ok(!alert.includes('jane'), alert)
})

it('posts nothing while the secrets of the run cannot be read, records it, and sends the alert later', async t => {
  const warnings: string[] = []
  t.mock.method(console, 'warn', (...args: unknown[]) => void warnings.push(args.join(' ')))
  const project = await scheduledProject(t, '1')
  const { store, scheduler, projectId, posted } = project
  const { runId } = await scheduler.runNow(projectId)
  project.confirm(runId, { title: `${TITLE} ${PERSONA_SECRET}` })
  project.complete(runId)
  // The vault refuses a credential file that others can read.
  chmodSync(project.credentialPath, 0o644)
  await scheduler.tick()
  assert.equal(posted.length, 0)
  const failed = readProjectSchedule(store.client, projectId)
  assert.ok(failed.lastAlert.kind === 'failed')
  assert.match(failed.lastAlert.error, /Redaction keyring unavailable for Slack alert/)
  assert.equal(failed.lastAlertRunId, null, 'the run still owes its alert')
  assert.equal(warnings.length, 1)
  assert.equal((await scheduler.sendTestAlert(projectId)).kind, 'failed')
  assert.equal(posted.length, 0)

  chmodSync(project.credentialPath, 0o600)
  await scheduler.tick()
  await scheduler.tick()
  assert.equal(posted.length, 1)
  assert.ok(!posted[0]!.includes(EMAIL) && !posted[0]!.includes(PERSONA_SECRET))
  const sent = readProjectSchedule(store.client, projectId)
  assert.equal(sent.lastAlert.kind, 'ok')
  assert.equal(sent.lastAlertRunId, runId)
})

it('does not count findings of an earlier goal revision, in this run or in the previous one', async t => {
  const project = await scheduledProject(t, '0')
  const { store, scheduler, projectId, posted } = project
  for (const scan of ['first', 'second']) {
    const { runId } = await scheduler.runNow(projectId)
    project.confirm(runId, { title: `Old goal, ${scan} scan` })
    store.client
      .prepare('UPDATE runs SET goal_revision = goal_revision + 1 WHERE id = ?')
      .run(runId)
    project.confirm(runId, { title: `Current goal, ${scan} scan` })
    project.complete(runId)
    await scheduler.tick()
  }
  assert.equal(posted.length, 2)
  const [first, second] = posted.map(body => JSON.parse(body) as { text: string })
  assert.match(first!.text, /1 new confirmed, 0 still open, 0 not re-observed$/)
  assert.doesNotMatch(posted.join(), /Old goal/)
  assert.match(posted[1]!, /Current goal, second scan/)
  assert.match(second!.text, /1 new confirmed, 0 still open, 1 not re-observed$/)
})

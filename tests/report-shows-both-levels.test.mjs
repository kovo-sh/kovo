/**
 * The report in the app's folder and every answer to the agent hold both levels of findings that Kovo stands for: those its strict
 * proof confirmed and those it saw live and then judged. A run with only the second never reads as "no findings"; SARIF and the
 * exit code stay with the first.
 * The real command and MCP server, server handlers, exports and store run over temp folders: no network, no Docker.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { createMcpServer } from '../packages/cli/src/mcp.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { exportedTierSpec } from '../src/lead.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { leadsRpc } from '../src/server/app/rpc/leads.ts'
import { reportsRpc } from '../src/server/app/rpc/reports.ts'
import { runProjectionRpc } from '../src/server/app/rpc/run-projection.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { mintSourceEvidence } from './helpers/source-evidence-verdict.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const APP = 'http://127.0.0.1:4310'
const URL_OF_KOVO = 'http://127.0.0.1:8000'
const TOKEN = 'a'.repeat(64)
const SESSIONS = { owner: 'ownerSessionValue8823', other: 'otherSessionValue9917' }
const NONE = 'Kovo verified no findings in this run'
const nameOf = tier => {
  const { displayTier, label } = exportedTierSpec(tier)
  return `${displayTier} — ${label}`
}
const [PROVED, LIVE, SOURCE] = [
  nameOf('tier_1_proved'),
  nameOf('tier_2_live_verified'),
  nameOf('tier_3_source_evidenced'),
]
const MEANING =
  'Kovo saw this on the running app, and a second look judged it a fault, but the strict check did not prove it: look at it yourself.'

function tempDir(t, name) {
  const dir = mkdtempSync(join(tmpdir(), `kovo-${name}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The store orders by the millisecond, so what follows is later than what was. */
function nextMillisecond() {
  for (const now = Date.now(); Date.now() === now;);
}

/** A finished run of a booted lab. `prove`, `judge` and `argue` store one finding of each level the way a scan does. */
async function scanned(t) {
  const store = openPrimedStore(tempDir(t, 'levels-store'))
  t.after(() => store.close())
  const personas = Object.entries(SESSIONS).map(([handle, secret]) => ({
    ...{ handle, roleLabel: `${handle} role`, authKind: 'cookie', headerName: 'cookie' },
    secret: `sid=${secret}`,
  }))
  const { run } = await setupApprovedRun(store, { seeds: [APP], personas })
  const assignment = store.makeWorker(run, 'investigation', run.candidates[0], 'levels', 'test')
  const factLog = createHostFactLog()
  const { sink } = createRecordingFindingSink({ storage: store, run, assignment, secrets: [] })
  const persist = bindHostReceiptPersistence({ sink, factLog, secrets: [] })
  const secrets = Object.entries(SESSIONS).map(([handle, value]) => ({
    ...{ value, placeholder: `[persona:${handle}:secret]` },
  }))
  const send = (as, op, answer, fork = 'fork-1') => {
    nextMillisecond()
    const [method, pathAndQuery] = op.split(' ')
    const { id } = store.recordExchange({
      ...{ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision },
      ...{ origin: APP, finalOrigin: APP, redirectOrigins: [], method, pathAndQuery },
      ...{
        personaHandle: as,
        status: 200,
        mediaType: 'application/json',
        body: answer,
        extent: 'whole',
      },
      ...{ durationMs: 5, secrets, respHeaders: {}, reqBody: null },
      reqHeaders: { cookie: `sid=${SESSIONS[as]}` },
      attribution: { forkId: fork },
    })
    factLog.recordExchange({
      ...{ exchangeId: id, origin: APP, method, pathAndQuery, status: 200, actor: as },
    })
    return id
  }
  const prove = () => {
    const ids = ['owner', 'other'].map(as => send(as, 'GET /orders/7', '{"owner":"owner"}'))
    const ref = persist({
      ...{ oracle: 'cross_tenant_read', vulnClass: 'bola', exchangeIds: ids, confirmed: true },
      ...{ reasonCode: 'kernel_confirmed', oobEventIds: [], settlement: 'two_round' },
      target: { kind: 'probe_exchange', exchangeId: ids[1] },
    })
    assert.ok(ref, 'the finding is stored')
  }
  const leadOn = (method, path, exchangeIds, vulnClass) =>
    store.upsertVerificationLead({
      ...{ runId: run.id, origin: APP, method, pathTemplate: path, vulnClass, exchangeIds },
      ...{ operationKey: `${method} ${path}`, oracle: 'cross_tenant_read' },
      ...{ rejectCode: 'missing_victim_canary', admitClass: 'premise_gap', kisSnapshotId: 'kis-1' },
    })
  const judge = ({
    method = 'GET',
    path = '/notes/:id',
    vulnClass = 'bola',
    changed,
    ids,
  } = {}) => {
    const sent = ids ?? [
      // The request the lead is about comes first; the store holds them in the order they were sent.
      ...['owner', 'other'].map(as => send(as, 'GET /notes/7', '{"text":"of owner"}')).reverse(),
      send('other', 'GET /notes/7', '{"text":"of another copy"}', 'fork-9'),
    ]
    nextMillisecond()
    const lead = leadOn(method, path, sent, vulnClass)
    const digest = 'd'.repeat(64)
    // SYNTHETIC: the shape the Tier 2 gate mints.
    const row = store.recordPolicyCorroboratedAssessment(
      run.id,
      lead,
      {
        ...{ tier: 'judged', ciExitPolicy: 0, label: 'EXPLICIT_RESTRICTION_VIOLATED' },
        steelmanDefense: `Notes may be shared by design (cookie: sid=${SESSIONS.other}).`,
        citedSpans: [
          {
            ...{ spanId: 's1', path: 'src/notes.js', startLine: 12, endLine: 14 },
            ...{ commitSha: 'c'.repeat(40), fileSha256: digest, spanSha256: digest },
          },
        ],
        packetSha256: digest,
      },
      null,
    )
    store.event(run.id, TIER2_JUDGED_EVENT.leadJudged, 'Tier 2 Judged lead judged.', {
      ...{ leadId: lead.id, packetSha256: digest },
      violationCase: 'The list shows a user only their own notes, but this route reads any note.',
      effect: {
        probeExchangeId: sent[0],
        ...(changed ? { kind: 'state_delta', changed } : { kind: 'disclosure' }),
      },
    })
    return row
  }
  const argue = () =>
    store.recordSourceEvidencedFinding(
      run.id,
      {
        ...{ sourceLeadRef: 'board-1', origin: APP, method: 'POST', pathTemplate: '/hooks' },
        operationKey: 'POST /hooks',
      },
      {
        ...mintSourceEvidence({ intakeSource: 'board_lead', wireWitness: null }, 'No check.'),
        vulnClass: 'bola',
      },
      'test-model',
      () => false,
    )
  const context = createActionContext({
    store: () => store,
    execution: () => ({ isRunTrackedActive: () => false, labRunner: { getTarget: () => null } }),
  })
  return { store, run, send, prove, judge, argue, leadOn, context }
}

/** The command and the MCP server against the server's own handlers; `change` replaces some, `undefined` is one it lacks. */
function kovoOf(t, { store, run, context }, change = {}) {
  const root = tempDir(t, 'levels-repo')
  const [repo, home] = [join(root, 'repo'), join(root, 'home')]
  mkdirSync(join(repo, '.git'), { recursive: true })
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(
    join(home, 'labs', `${labProjectName(repo)}.json`),
    JSON.stringify({ projectId: run.projectId, origin: APP }),
  )
  const ended = { status: 'complete', phase: 'report' }
  const handlers = {
    projectData: () => ({ assets: [{ origin: APP, thirdParty: false }] }),
    createRun: () => ({ id: run.id }),
    workspaceData: () => ({
      projects: [],
      recentRuns: [{ id: run.id, confirmedCount: 0, findings: 0 }],
    }),
    runData: async (...asked) => {
      const data = await runProjectionRpc.runData(...asked)
      return { ...data, run: { ...data.run, ...ended } }
    },
    runShellData: runProjectionRpc.runShellData,
    exportSarifAction: reportsRpc.exportSarif,
    findingReproductionsAction: reportsRpc.findingReproductions,
    listVerificationLeadsAction: leadsRpc.listVerificationLeads,
    ...change,
  }
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const answer = (status, text) => ({
    ...{ status, text, headers: { 'content-type': 'application/json' } },
  })
  const request = async (url, { body } = {}) => {
    const { pathname, searchParams } = new URL(url)
    const handler = handlers[names.get(pathname.split('/').at(-1))]
    if (handler === undefined) return answer(404, '{}')
    const { data } = wire.decodePayload(JSON.parse(searchParams.get('payload') ?? body))
    const result = await handler(context, data)
    return answer(200, JSON.stringify(wire.encodePayload({ result }).t))
  }
  const given = { env: { KOVO_TOKEN: TOKEN }, homedir: root, cwd: repo, request, pollMs: 1 }
  const cli = async (...args) => {
    let said = ''
    const print = text => (said += text)
    const code = await runCli([...args, '--dir', home, '--url', URL_OF_KOVO], {
      ...{ ...given, now: () => 1_800_000_000_000, sleep: async () => {} },
      ...{ stdout: print, stderr: print },
    })
    return { code, said }
  }
  const file = name => readFileSync(join(repo, '.kovo', 'runs', run.id, name), 'utf8')
  /** `kovo scan --json` and the files it wrote. */
  const scan = async (...flags) => {
    const { code, said } = await cli(
      'scan',
      '--origin',
      APP,
      '--budget',
      'quick',
      '--json',
      ...flags,
    )
    const { data } = JSON.parse(said)
    const files = ['report.md', 'findings.json', 'findings.sarif'].map(file)
    for (const text of [said, ...files])
      for (const secret of Object.values(SESSIONS)) assert.ok(!text.includes(secret), text)
    const [report, findings, sarif] = files
    return { code, data, report, findings: JSON.parse(findings), sarif: JSON.parse(sarif) }
  }
  const tool = async (name, args) => {
    const ctx = createContext(given)
    const conn = { url: URL_OF_KOVO, origin: URL_OF_KOVO, token: TOKEN }
    const message = {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name, arguments: args },
    }
    const { result } = await createMcpServer({ ctx, conn }).handle(message)
    return { ...result, text: result.content[0].text }
  }
  return { cli, scan, tool, store }
}

const levelsOf = findings => findings.findings.map(f => [f.level, f.reportable])

test('only proved findings: they read as before, and the other level counts none', async t => {
  const s = await scanned(t)
  s.prove()
  const { code, data, report, findings } = await kovoOf(t, s).scan('--fail-on', 'medium')
  assert.equal(code, 2)
  assert.ok(report.includes(`- **${PROVED}:** 1 (`), report)
  assert.ok(report.includes(`- **${LIVE}:** 0\n`), report)
  assert.match(report, /^## 1\. A user can reach another user's data/m)
  assert.ok(!report.includes(`## ${LIVE}`) && !report.includes(NONE), report)
  assert.deepEqual(levelsOf(findings), [['tier_1_proved', true]])
  assert.ok(findings.findings[0].endpoint.includes(APP))
  assert.equal(
    data.verifiedFindings[0].route,
    findings.findings[0].endpoint,
    'without opening the report',
  )
  assert.deepEqual([data.findings.liveVerified, data.liveVerified.findings], [0, []])
  assert.doesNotMatch(data.message, /Live Verified/)
})

test('only findings seen live and judged: nothing says that there are none, and the gate does not change', async t => {
  const s = await scanned(t)
  const row = s.judge()
  const kovo = kovoOf(t, s)
  const { code, data, report, findings, sarif } = await kovo.scan()
  assert.equal(code, 0, 'the exit code stays with the proved findings')
  assert.ok(!report.includes(NONE), report)
  assert.ok(
    report.includes(`- **${PROVED}:** 0 (`) && report.includes(`- **${LIVE}:** 1\n`),
    report,
  )

  const [, part] = report.split(`\n## ${LIVE} (1)\n\n`)
  assert.ok(part.startsWith(`${MEANING}\n\n### 1. A user can reach another user's data`), part)
  for (const line of [
    '- **Source:** `src/notes.js:12`',
    '- **Class:** broken object-level authorization · CWE-639',
    `- **Route:** \`GET ${APP}/notes/:id\``,
    '- **Status:** seen on the running app and judged, not proven',
    'The list shows a user only their own notes, but this route reads any note.',
    'The best case for the app: Notes may be shared by design',
    '#### Fix\n\nEnforce an object-level authorization check',
  ])
    assert.ok(part.includes(line), `${line}\n\n${part}`)
  assert.ok(
    part.includes("  -H 'cookie: [redacted]'\n```"),
    `the command keeps its quotes\n\n${part}`,
  )
  const steps = part.split(/^\*\*Step \d+\.\*\* /m).slice(1)
  assert.equal(steps.length, 2, 'a request on another copy of the app is no step')
  assert.match(steps[0], /^As `owner`, send `GET \/notes\/7`\./)
  assert.match(steps[1], /^As `other`, send[\s\S]*The answer is the same as in step 1\./)

  assert.deepEqual(levelsOf(findings), [['tier_2_live_verified', false]])
  const [found] = findings.findings
  assert.deepEqual([found.id, found.severity, found.status], [row.id, null, 'live_verified'])
  assert.match(found.curl, /^# Step 1\. As `owner`[\s\S]*curl /)
  assert.equal(findings.levels.tier_2_live_verified.count, 1)
  assert.equal(findings.levels.tier_2_live_verified.name, LIVE)

  assert.doesNotMatch(data.message, /no verified findings|no findings/)
  assert.match(
    data.message,
    /^Run \S+ passed: no Tier 1 — Proved findings at or above high\. Kovo also has 1 finding/,
  )
  assert.match(data.message, /do not call them proven\./)
  assert.deepEqual([data.findings.verified, data.findings.liveVerified], [0, 1])
  assert.equal(data.liveVerified.findings[0].reason, found.reason)
  assert.deepEqual(data.liveVerified.findings[0].source, ['src/notes.js:12'])
  assert.equal(data.liveVerified.findings[0].route, `GET ${APP}/notes/:id`)
  // The log is the server's own: the level was in it before, as a review row that no gate counts.
  const own = JSON.parse(reportsRpc.exportSarif(s.context, { runId: s.run.id }).content)
  const rows = log => log.runs[0].results.map(r => [r.ruleId, r.kind, r.level])
  assert.deepEqual(rows(sarif), rows(own))

  const human = await kovo.cli('scan', '--origin', APP)
  assert.equal(human.code, 0)
  assert.ok(human.said.includes(`${LIVE}: 1. ${MEANING}`), human.said)
})

test('both levels, and one that rests on the source: each has its place in the report', async t => {
  const s = await scanned(t)
  s.prove()
  s.judge()
  s.argue()
  const { code, data, report, findings } = await kovoOf(t, s).scan('--fail-on', 'medium')
  t.diagnostic(`\n${report}`)
  assert.equal(code, 2)
  assert.ok(
    report.includes(`- **${PROVED}:** 1 (`) && report.includes(`- **${LIVE}:** 1\n`),
    report,
  )
  const at = ['\n## 1. ', `\n## ${LIVE} (1)\n`, '\n### 2. '].map(text => report.indexOf(text))
  assert.ok(
    at.every((place, i) => place > (at[i - 1] ?? 0)),
    `${at}`,
  )
  const aboutSource = report.split('\n').filter(line => line.includes(SOURCE))
  assert.deepEqual(aboutSource, [
    `${SOURCE}: 1 finding(s) rest on the source code alone; Kovo did not see them on the running app. ` +
      `See the dashboard: ${URL_OF_KOVO}/runs/${s.run.id}`,
  ])
  assert.deepEqual(levelsOf(findings), [
    ['tier_1_proved', true],
    ['tier_2_live_verified', false],
  ])
  assert.deepEqual(data.sourceOnly, { level: SOURCE, count: 1 })
  assert.match(
    data.message,
    /found 1 verified finding\(s\).* Kovo also has 1 finding\(s\) of Tier 2 — Live Verified/,
  )
})

test('neither level: the report says so, also beside findings that rest on the source alone', async t => {
  const s = await scanned(t)
  const none = await kovoOf(t, s).scan()
  assert.equal(none.code, 0)
  assert.ok(none.report.includes(`${NONE}.`), none.report)
  assert.ok(
    none.report.includes(`- **${LIVE}:** 0\n`) && !none.report.includes(SOURCE),
    none.report,
  )
  assert.deepEqual(none.findings.findings, [])
  assert.match(none.data.message, /passed: no verified findings at or above high\./)

  s.argue()
  const { report } = await kovoOf(t, s).scan()
  assert.ok(report.includes(`${NONE}.`) && report.includes(`${SOURCE}: 1 finding(s)`), report)
})

test('an older server that does not know the question: nothing says that there are no findings', async t => {
  const s = await scanned(t)
  s.judge()
  const olderData = async (...asked) => {
    const { reviewedLeads: _, ...data } = await runProjectionRpc.runData(...asked)
    return { ...data, run: { ...data.run, status: 'complete', phase: 'report' } }
  }
  const older = kovoOf(t, s, { listVerificationLeadsAction: undefined, runData: olderData })
  const { code, data, report, findings } = await older.scan()
  assert.equal(code, 0, 'a question that fails never changes the result of a scan')
  assert.ok(!report.includes(NONE), report)
  assert.ok(report.includes(`- **${LIVE}:** not known\n`), report)
  assert.match(
    report,
    /did not say whether it has findings of Tier 2 — Live Verified.* See the dashboard: http/,
  )
  assert.equal(findings.levels.tier_2_live_verified.count, null)
  assert.ok(findings.levels.tier_2_live_verified.notGiven)
  assert.deepEqual([data.liveVerified.kind, data.findings.liveVerified], ['not_given', null])
  assert.match(data.message, /did not say whether.* Do not tell the user that nothing was found/)
  assert.doesNotMatch(data.message, /no verified findings/)

  // The run counts them, only the list is missing.
  const counted = await kovoOf(t, s, { listVerificationLeadsAction: undefined }).scan()
  assert.ok(counted.report.includes(`- **${LIVE}:** 1\n`) && !counted.report.includes(NONE))
  assert.match(
    counted.report,
    /has 1 finding\(s\) of Tier 2 — Live Verified, but the server did not list them/,
  )
})

test('a server that lists them without the steps and the reason: what it gave is in the report', async t => {
  const s = await scanned(t)
  s.judge()
  const listVerificationLeadsAction = (context, { runId }) =>
    leadsRpc.listVerificationLeads(context, { runId })
  const { report } = await kovoOf(t, s, { listVerificationLeadsAction }).scan()
  assert.ok(report.includes(`## ${LIVE} (1)`) && !report.includes(NONE), report)
  assert.match(report, /^### 1\. bola on GET \/notes\/:id$/m)
  assert.match(
    report,
    /The Kovo server gave no steps: It is older than this command\. See the run: http/,
  )
})

test('kovo runs list, inspect and export know them', async t => {
  const s = await scanned(t)
  s.judge()
  // A lead that a proof settled since stands no more, on any surface.
  const settled = s.judge({ path: '/old/:id' })
  s.store.supersedeVerificationLeadByOperation(s.run.id, APP, 'GET /old/:id', 'f-1', () => true)
  const { cli } = kovoOf(t, s)
  const listed = JSON.parse((await cli('runs', 'list', '--json')).said).data.runs
  assert.deepEqual(
    listed.map(r => [r.id, r.liveVerified]),
    [[s.run.id, 1]],
  )
  const { data } = JSON.parse((await cli('runs', 'inspect', s.run.id, '--json')).said)
  assert.equal(data.run.liveVerified.findings.length, 1)
  assert.notEqual(data.run.liveVerified.findings[0].id, settled.id)
  assert.match(
    data.message,
    /1 finding\(s\) of Tier 2 — Live Verified \(data\.run\.liveVerified\.findings\)/,
  )
  const json = JSON.parse((await cli('runs', 'export', s.run.id, '--format', 'json')).said)
  assert.equal(json.findings.liveVerified, 1)
})

test('the prompt for a fix: listed by level, never called proven, and no replay is offered', async t => {
  const s = await scanned(t)
  const { id } = s.judge()
  const { tool } = kovoOf(t, s)
  const listed = await tool('kovo_list_findings', {})
  assert.ok(listed.text.includes(`[${LIVE}, not proven]`) && listed.text.includes(id), listed.text)
  assert.equal(listed.structuredContent.liveVerified.count, 1)
  // Found without a run id too, though this run counts no other finding.
  const { text } = await tool('kovo_get_finding', { findingId: id })
  assert.ok(text.includes(`**Level:** ${LIVE} (not proven, no severity)`), text)
  assert.ok(text.includes(`## What Kovo saw (not proven)\n\n${MEANING}`), text)
  assert.match(text, /- `src\/notes\.js:12-14`\n/)
  assert.match(
    text,
    /- \[ \] Check that this is a fault and not intended, before you change any code\./,
  )
  assert.match(text, /`kovo_verify_fix` cannot check it/)
  assert.doesNotMatch(text, /undefined|null|NULL|What Kovo confirmed|kovo_triage_finding/)
  const refused = await tool('kovo_verify_fix', { findingId: id, runId: s.run.id })
  assert.equal(refused.isError, true)
  assert.match(refused.text, /is of Tier 2 — Live Verified: Kovo has no replay of it/)
})

test('a write, an unknown class and a request that is gone: the report says what it can', async t => {
  const s = await scanned(t)
  const ids = [s.send('other', 'PUT /notes/7', '{"ok":true}')]
  s.judge({ method: 'PUT', vulnClass: 'no_such_class', changed: ['text', 'owner'], ids })
  s.judge({ path: '/gone/:id', ids: ['no-such-exchange'] })
  const { report } = await kovoOf(t, s).scan()
  assert.match(
    report,
    /^### 1\. The app lets a request do what its own code restricts \(PUT \/notes\/:id\)$/m,
  )
  assert.match(report, /Kovo saw a change in `text`, `owner`\./)
  assert.match(report, /#### Fix\n\nEnforce the restriction that the source lines above state/)
  assert.match(
    report,
    /^### 2\. [\s\S]*A request this finding rests on is no longer on record in full\. See the run/m,
  )
})

test('the levels have the names of the dashboard', async () => {
  const { LEVEL_NAMES } = await import('../packages/cli/src/finding-levels.mjs')
  for (const [tier, name] of Object.entries(LEVEL_NAMES)) assert.equal(name, nameOf(tier))
  const card = readFileSync(
    new URL('../src/components/run/views/reviewed-lead-cards.tsx', import.meta.url),
    'utf8',
  )
  assert.ok(
    card.includes('`${spec.displayTier} — ${spec.label}`'),
    'the dashboard joins them the same way',
  )
})

/**
 * A finished run whose findings cite recorded requests, stored the way a scan stores them, and every way their text leaves the
 * server: the real command, MCP server, server handlers and exports over a temp store. No network, no Docker.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { runCli } from '../../packages/cli/src/cli.mjs'
import { createMcpServer } from '../../packages/cli/src/mcp.mjs'
import { createContext } from '../../packages/cli/src/util.mjs'
import * as wire from '../../packages/cli/src/wire.mjs'
import { createActionContext } from '../../src/server/app/action-context.ts'
import { leadsRpc } from '../../src/server/app/rpc/leads.ts'
import { reportsRpc } from '../../src/server/app/rpc/reports.ts'
import { runProjectionRpc } from '../../src/server/app/rpc/run-projection.ts'
import { bindHostReceiptPersistence } from '../../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { recordWireExchange } from '../../src/server/verify/exchange-recorder.ts'
import { TIER2_JUDGED_EVENT } from '../../src/server/orchestration/run-session-judged.ts'
import { createHostFactLog } from '../../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { createRecordingFindingSink } from './finding-sink-fake.ts'
import { openPrimedStore } from './store-template.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'

const APP = 'http://127.0.0.1:4310'
const KOVO = 'http://127.0.0.1:8000'
const TOKEN = 'a'.repeat(64)
/** The secret of the run's one test account. */
export const SESSION = 'writerSessionValue8823'

function tempDir(t, name) {
  const dir = mkdtempSync(join(tmpdir(), `kovo-${name}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const multipartOf = parts =>
  `${Object.entries(parts)
    .map(
      ([name, value]) =>
        `--XX\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`,
    )
    .join('')}--XX--\r\n`

export async function repeatableRun(t, origin = APP) {
  const store = openPrimedStore(tempDir(t, 'repeatable-store'))
  t.after(() => store.close())
  const persona = { handle: 'writer', roleLabel: 'writer role', authKind: 'cookie' }
  const { run } = await setupApprovedRun(store, {
    seeds: [origin],
    personas: [{ ...persona, headerName: 'cookie', secret: `sid=${SESSION}` }],
  })
  const secrets = [{ value: SESSION, placeholder: '[persona:writer:secret]' }]
  const assignment = store.makeWorker(run, 'investigation', run.candidates[0], 'steps', 'test')
  const factLog = createHostFactLog()
  const { sink } = createRecordingFindingSink({ storage: store, run, assignment, secrets })
  const persist = bindHostReceiptPersistence({ sink, factLog, secrets })

  /** Records one request as the store gets it; a value the store does not know as a secret stays in the record. */
  const send = (op, { form, parts, json, answer = '{}', status = 200, headers = {} } = {}) => {
    const [method, pathAndQuery] = op.split(' ')
    const [type, text] = json
      ? ['application/json', JSON.stringify(json)]
      : parts
        ? ['multipart/form-data; boundary=XX', multipartOf(parts)]
        : ['application/x-www-form-urlencoded', form ? new URLSearchParams(form).toString() : null]
    const { id } = store.recordExchange({
      ...{ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision },
      ...{ origin: APP, finalOrigin: APP, redirectOrigins: [], method, pathAndQuery, status },
      ...{
        personaHandle: 'writer',
        mediaType: 'application/json',
        body: answer,
        extent: 'whole',
        durationMs: 0,
      },
      ...{ secrets: [], respHeaders: {}, attribution: { forkId: 'fork-1' } },
      reqHeaders: {
        ...headers,
        ...(text === null ? {} : { 'content-type': type }),
        cookie: `sid=${SESSION}`,
      },
      reqBody:
        text === null ? null : { text, wireBytes: Buffer.byteLength(text), truncated: false },
    })
    factLog.recordExchange({
      ...{ exchangeId: id, origin: APP, method, pathAndQuery, status, actor: 'writer' },
    })
    return id
  }
  /** Records what the broker got from an app that runs, as a scan does. */
  const record = exchange => {
    const { id } = recordWireExchange(store, {
      ...{ run, assignmentId: assignment.id, exchange, secrets, requestedPersona: 'writer' },
      attribution: { forkId: 'fork-1' },
    })
    const { method, pathAndQuery, status } = exchange
    factLog.recordExchange({
      exchangeId: id,
      origin,
      method,
      pathAndQuery,
      status,
      actor: 'writer',
    })
    return id
  }
  const confirm = (exchangeIds, hypothesis) => {
    const ref = persist({
      ...{ oracle: 'cross_tenant_read', vulnClass: 'bola', exchangeIds, confirmed: true },
      ...{ reasonCode: 'kernel_confirmed', oobEventIds: [], settlement: 'two_round' },
      ...(hypothesis ? { hypothesis } : {}),
      target: { kind: 'probe_exchange', exchangeId: exchangeIds.at(-1) },
    })
    assert.ok(ref, 'the finding is stored')
    return store.queryFindings(run.id).at(-1)
  }
  /** A finding seen live and then judged. */
  const judge = (exchangeIds, violationCase) => {
    const lead = store.upsertVerificationLead({
      ...{ runId: run.id, origin: APP, method: 'GET', pathTemplate: '/notes/:id' },
      ...{ vulnClass: 'bola', exchangeIds, operationKey: 'GET /notes/:id' },
      ...{ oracle: 'cross_tenant_read', rejectCode: 'missing_victim_canary' },
      ...{ admitClass: 'premise_gap', kisSnapshotId: 'kis-1' },
    })
    const digest = 'd'.repeat(64)
    const span = { spanId: 's1', path: 'src/notes.js', startLine: 12, endLine: 14 }
    // SYNTHETIC: the shape the Tier 2 gate mints.
    const row = store.recordPolicyCorroboratedAssessment(
      run.id,
      lead,
      {
        ...{ tier: 'judged', ciExitPolicy: 0, label: 'EXPLICIT_RESTRICTION_VIOLATED' },
        ...{
          confidence: 'high',
          reasoning: 'Notes may be shared by design.',
          packetSha256: digest,
        },
        citedSpans: [
          { ...span, commitSha: 'c'.repeat(40), fileSha256: digest, spanSha256: digest },
        ],
      },
      null,
    )
    store.event(run.id, TIER2_JUDGED_EVENT.leadJudged, 'Tier 2 Judged lead judged.', {
      ...{ leadId: lead.id, packetSha256: digest, reasoning: violationCase, confidence: 'high' },
      effect: { probeExchangeId: exchangeIds[0], kind: 'disclosure' },
    })
    return row
  }
  const context = createActionContext({
    store: () => store,
    execution: () => ({ isRunTrackedActive: () => false, labRunner: { getTarget: () => null } }),
  })
  const reproductionOf = findingId =>
    reportsRpc.findingReproductions(context, { runId: run.id, findingId })[0].reproduction
  return { store, run, send, record, confirm, judge, context, reproductionOf }
}

/** Every text about the findings `ids` that leaves the server, by the way it takes. */
export async function everyWayOut(t, { store, run, context }, ids) {
  const root = tempDir(t, 'repeatable-repo')
  const repo = join(root, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  const reportId = store.writeReport(store.run(run.id), false)
  const handlers = {
    runData: runProjectionRpc.runData,
    exportSarifAction: reportsRpc.exportSarif,
    downloadReportMarkdown: reportsRpc.downloadReportMarkdown,
    findingReproductionsAction: reportsRpc.findingReproductions,
    listVerificationLeadsAction: leadsRpc.listVerificationLeads,
  }
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const request = async (url, { body } = {}) => {
    const { pathname, searchParams } = new URL(url)
    const { data } = wire.decodePayload(JSON.parse(searchParams.get('payload') ?? body))
    const result = await handlers[names.get(pathname.split('/').at(-1))](context, data)
    const text = JSON.stringify(wire.encodePayload({ result }).t)
    return { status: 200, headers: { 'content-type': 'application/json' }, text }
  }
  const given = { env: { KOVO_TOKEN: TOKEN }, homedir: root, cwd: repo, request }
  const cli = async (...args) => {
    let said = ''
    const print = text => (said += text)
    const code = await runCli([...args, '--dir', root, '--url', KOVO], {
      ...{ ...given, now: () => 1_800_000_000_000, sleep: async () => {} },
      ...{ stdout: print, stderr: print },
    })
    assert.equal(code, 0, said)
    return said
  }
  const tool = async (name, args) => {
    const conn = { url: KOVO, origin: KOVO, token: TOKEN }
    const params = { name, arguments: { runId: run.id, ...args } }
    const message = { jsonrpc: '2.0', id: 1, method: 'tools/call', params }
    const server = createMcpServer({ ctx: createContext(given), conn })
    const { result } = await server.handle(message)
    assert.ok(!result.isError, JSON.stringify(result))
    return JSON.stringify(result)
  }
  await cli('runs', 'export', run.id, '--repo', repo)
  const file = name => readFileSync(join(repo, '.kovo', 'runs', run.id, name), 'utf8')
  const report = { runId: run.id, reportId }
  const details = await Promise.all(ids.map(id => tool('kovo_get_finding', { findingId: id })))
  return {
    'report.md': file('report.md'),
    'findings.json': file('findings.json'),
    'findings.sarif': file('findings.sarif'),
    'kovo runs inspect': await cli('runs', 'inspect', run.id, '--json'),
    'kovo runs export --format json': await cli('runs', 'export', run.id, '--format', 'json'),
    kovo_list_findings: await tool('kovo_list_findings', {}),
    kovo_get_finding: details.join('\n'),
    'dashboard: Markdown': reportsRpc.downloadReportMarkdown(context, report).content,
    'dashboard: text': reportsRpc.exportReportText(context, report).content,
    'dashboard: SARIF': reportsRpc.exportSarif(context, report).content,
    'dashboard: steps': JSON.stringify(reportsRpc.findingReproductions(context, { runId: run.id })),
    'dashboard: run findings': JSON.stringify(
      runProjectionRpc.runData(context, { runId: run.id }).findings,
    ),
    'dashboard: judged findings': JSON.stringify(
      leadsRpc.listVerificationLeads(context, { runId: run.id, includeWriteUps: true }),
    ),
  }
}

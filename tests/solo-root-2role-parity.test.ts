/**
 * A solo run reads and settles like a swarm does (Rung 1, `$0`): the real `scripts/cli.ts scan --worker-concurrency 1`
 * against a loopback app whose source is the mounted `--repo`; only the model is stood in for, by a scripted loopback
 * `/v1/responses` server, and the worker containers are host processes behind a `docker` on `PATH` (a CI runner has no
 * locally built worker image). With no sub-worker to delegate to, the Root's own turns carry the raw surface facts
 * (the directory its lead anchors, the route it named), its `kovo-board claim #<n>` takes the lead under the number the host printed, and its history stays
 * append-only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { it } from 'node:test'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import type { PlannedSynthReply, SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { RESULTS_EVENT } from '../src/server/observability/post-loop-results.ts'
import { readSurfaceCheckpoint } from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { bashReply, finishReply, lastResult, toolReply } from './helpers/engine-chaos-harness.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { startProcessContainerEngine } from './helpers/process-container-engine.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

interface ExportedFile {
  readonly filename: string
  readonly bytes: number
}

const REPO_ROOT = dirname(import.meta.dirname)
const SOURCE: Readonly<Record<string, string>> = {
  'src/billing/pay.js': 'export const pay = (user, bill) => bill.org === user.org\n',
  'src/exports/csv.js': 'export const csv = rows => rows.join()\n',
  'src/web/page.js': "export const page = () => '<p>ok</p>'\n",
}
const TOKENS = { ann: 'tok-ann-0123456789abcdef', ben: 'tok-ben-0123456789abcdef' }

async function listen(server: Server): Promise<string> {
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

/** The solo Root: post a lead, claim it by its printed number, acquit it on the guard line, read on, finish. */
function soloRoot(view: SynthRequestView): PlannedSynthReply {
  switch (view.results.length) {
    case 0:
      return bashReply(
        'lead',
        "kovo-board lead src/billing --route 'GET /api/bills/:id' --oracle cross_tenant_read --at src/billing/pay.js:1 owner check looks thin",
      )
    case 1: {
      const seq = /posted (?:lead )?(#\d+)|lead (#\d+)/.exec(lastResult(view))
      return bashReply('claim', `kovo-board claim ${seq?.[1] ?? seq?.[2] ?? '#missing'}`)
    }
    case 2:
      return bashReply('read', 'cat /repos/src/billing/pay.js')
    case 3: {
      const seq = /claimed #(\d+)/.exec(view.results[1]!.output)?.[1] ?? 'missing'
      return bashReply(
        'acquit',
        `kovo-board acquit #${seq} --basis source --at src/billing/pay.js:1 the org check isn't bypassable`,
      )
    }
    default:
      return finishReply('covered')
  }
}

/** The post-run reviewer, which still argues the lead the Root acquitted on the board: the org check holds. */
const REVIEWER_ACQUITS = toolReply('verdict', 'submit_verdict', {
  violationCase: 'The route could serve a bill of another org.',
  steelmanDefense: 'The handler compares the bill org with the caller org.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'unspecified',
  restrictionBasis: 'none',
  requirementBasis: 'none_found',
  label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  citations: [{ path: 'src/billing/pay.js', startLine: 1, endLine: 1, role: 'unguarded_path' }],
})

it('a solo Root claims #<n>, reads its raw surface facts and never drifts the KV prefix', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-solo-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'app-a')
  for (const [rel, text] of Object.entries(SOURCE)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  const app = createServer((req, res) => {
    const known = Object.values(TOKENS).some(tok => req.headers.authorization === `Bearer ${tok}`)
    res.writeHead(known || req.url === '/' ? 200 : 401, { 'content-type': 'application/json' })
    res.end('{"ok":true}')
  })
  t.after(() => {
    app.closeAllConnections()
    app.close()
  })
  const origin = await listen(app)

  let outputs: readonly string[] = []
  const model = await createSynthLlmServer({
    policy: {
      id: 'scripted',
      plan: view => {
        if (view.toolNames.includes('submit_verdict')) return REVIEWER_ACQUITS
        if (view.toolNames.includes('spawn_worker')) outputs = view.results.map(r => r.output)
        return soloRoot(view)
      },
    },
    seed: 'solo-root',
  })
  t.after(() => model.close())
  // The model endpoint the CLI dials: keeps the newest request's `[host progress]` lines, then relays the bytes.
  let progress: readonly string[] = []
  let opening = ''
  const upstream = model.baseUrlFor('default')
  const relay = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const body = Buffer.concat(chunks).toString()
    const { input = [] } = JSON.parse(body) as { input?: { role?: string; content?: unknown }[] }
    if (opening === '') opening = JSON.stringify(input)
    const lines = input
      .filter(item => item.role === 'user')
      .map(item => JSON.stringify(item.content))
      .filter(text => text.includes('[host progress]'))
    if (lines.length > progress.length) progress = lines
    const headers = { 'content-type': 'application/json' }
    const reply = await fetch(new URL(req.url!, upstream), { method: 'POST', headers, body })
    res.writeHead(reply.status, { 'content-type': reply.headers.get('content-type') ?? '' })
    res.end(Buffer.from(await reply.arrayBuffer()))
  })
  t.after(() => {
    relay.closeAllConnections()
    relay.close()
  })
  const endpoint = `${await listen(relay)}${new URL(upstream).pathname}`

  const out = join(dir, 'out')
  mkdirSync(join(out, 'data'), { recursive: true, mode: 0o700 })
  const seeded = new Store(join(out, 'data'))
  await saveModelProfile(
    {
      ...{
        name: 'loopback',
        endpoint,
        model: 'kovo-synth',
      },
      ...{ key: 'sk-synth-0123456789', protocol: 'responses', thinkingLevel: 'medium' },
      ...{ roleAffinity: 'any', priority: 100, enabled: true },
      ...{ contextWindow: 128_000, maxTokens: 4096 },
      ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
    },
    seeded,
    { skipConnectionCheck: true },
  )
  seeded.close()
  const engine = await startProcessContainerEngine(t, dir)
  const env = hermeticHostEnv(join(dir, 'host'), {
    ...engine.env,
    KOVO_DATA_DIR: join(dir, 'operator'),
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    PLAYWRIGHT_BROWSERS_PATH: join(dir, 'no-browsers'),
  })
  const admission = {
    'frozen-blind-targets.json': { targets: ['example/sealed-app'] },
    'oss-corpus-manifest.json': { schema: 'kovo.oss-corpus-manifest/v1', repos: {} },
  }
  for (const d of [join(env['HOME']!, '.config', 'kovo'), env['KOVO_STATE_DIR']!]) {
    mkdirSync(d, { recursive: true, mode: 0o700 })
    for (const [name, doc] of Object.entries(admission))
      writeFileSync(join(d, name), JSON.stringify(doc), { mode: 0o600 })
  }
  const personas = join(dir, 'personas.json')
  const entries = Object.entries(TOKENS).map(([handle, secret]) => ({
    ...{ handle, privilege: 'member', roleLabel: 'member', tenantRef: `org-${handle}` },
    ...{ authKind: 'bearer', secret, originAllowlist: [origin] },
  }))
  writeFileSync(personas, JSON.stringify({ version: 1, personas: entries }), { mode: 0o600 })

  const scan = (...extra: string[]) =>
    spawnAsync(
      t,
      process.execPath,
      [
        '--disable-proto=delete',
        '--enable-experimental-regexp-engine-on-excessive-backtracks',
        '--regexp-backtracks-before-fallback=10000',
        'scripts/cli.ts',
        ...['scan', '--local-lab', '--origin', origin, '--repo', repo, '--persona', `@${personas}`],
        ...['--output-dir', out, '--timeout-sec', '60', '--worker-concurrency', '1'],
        ...extra,
      ],
      { cwd: REPO_ROOT, env, signal: t.signal },
    )
  const cli = await scan()
  const report = [cli.stderr, ...engine.refusals, ...outputs, ...progress].join('\n')

  assert.match(outputs[1] ?? '', /claimed #\d+ target_mode=whitebox /, report)
  assert.match(outputs[3] ?? '', /acquitted #\d+ for \[GET \/api\/bills\/:id /, report)
  const facts = progress.flatMap(line => /anchored_dirs=\S+/.exec(line)?.[0] ?? [])
  assert.deepEqual([...new Set(facts)], ['anchored_dirs=1/unknown'], report)
  assert.match(progress[0] ?? '', / max_children=0 .* unsent_operations=[1-9]/, report)
  assert.match(progress[0] ?? '', / active_children=0 /, report)
  // The shipped scan's Root opens with the code graph inline; its lead anchored one of the three indexed files.
  assert.match(opening, /# code graph · 3 files/, report)
  assert.match(progress[0] ?? '', / unvisited_graph_dirs=2\/3 unvisited_graph_files=2\/3 /, report)
  assert.equal(model.getTelemetry('default').kvPrefixDriftCount, 0, report)

  const { runId } = JSON.parse(readFileSync(join(out, 'summary.json'), 'utf8')) as { runId: string }
  const store = new Store(join(out, 'data'), { autoRecover: false })
  const done = store.eventsAfter(runId, 0).findLast(e => e.kind === 'v9.option7.completed')
  const reviewed = store
    .eventsAfter(runId, 0)
    .filter(e => e.kind === TIER2_JUDGED_EVENT.leadAbstained)
  const exported = store.eventsOfKinds(runId, [RESULTS_EVENT]).flatMap(({ detail }) => {
    const { body } = detail as { body: Record<string, unknown> }
    return body['kind'] === 'file_exported' ? [body] : []
  })
  store.close() // the next scan needs the data directory
  assert.deepEqual(
    exported.map(body => body['artifact']),
    ['markdown', 'sarif', 'leads', 'summary'],
    report,
  )
  for (const { outcome } of exported as { outcome: { kind: string; file: ExportedFile } }[]) {
    assert.equal(outcome.kind, 'written')
    assert.equal(statSync(join(out, outcome.file.filename)).size, outcome.file.bytes)
  }
  const counters = done?.detail['engineCounters'] as Record<string, number>
  assert.deepEqual(
    [
      counters['coding_swarm.board.lead_claimed'],
      counters['coding_swarm.board.lead_acquitted_source'],
    ],
    [1, 1],
    report,
  )
  assert.deepEqual(
    reviewed.map(e => [e.detail['operation'], e.detail['reason']]),
    [['GET /api/bills/:id', 'label_intentionally_open']],
    'the board acquittal leaves the lead to the blind review, which settles it once',
  )
  // The surface the first scan checkpointed opens the second one, as the prior run's facts.
  const resumed = await scan('--resume-run', runId)
  const summary = JSON.parse(readFileSync(join(out, 'summary.json'), 'utf8')) as { runId: string }
  assert.notEqual(summary.runId, runId, resumed.stderr)
  const unknown = await scan('--resume-run', 'no-such-run')
  assert.notEqual(unknown.status, 0, 'an unknown prior run never becomes a silent fresh scan')
  const second = new Store(join(out, 'data'), { autoRecover: false })
  t.after(() => second.close())
  const events = second.eventsAfter(summary.runId, 0)
  const copied = events.find(
    e => e.kind === 'seam.frontier.resumed' && e.detail['priorRunId'] === runId,
  )
  assert.equal(copied?.detail['copied'], true, resumed.stderr)
  const ledger = readSurfaceCheckpoint({ db: second.client, runId: summary.runId })
  assert.ok(ledger.kind === 'loaded')
  const bills = ledger.surface.operations.find(
    o => o.identity.operation.key === 'GET /api/bills/:id',
  )
  assert.deepEqual(bills?.sources, ['source_attested'])
})

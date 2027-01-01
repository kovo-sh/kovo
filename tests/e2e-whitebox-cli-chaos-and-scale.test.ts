/**
 * Real-CLI white-box chaos and scale gate ($0, no Docker, no network): every case spawns the real `scripts/cli.ts scan`
 * against a running loopback app whose own source is the mounted `--repo`, and reads back what the process persisted.
 * Only external boundaries are stood in for: the model is a scripted loopback `/v1/responses` server, the container
 * engine a `docker` executable on `PATH` (`helpers/process-container-engine.ts`), and the deadline cases step the
 * process's wall clock to the run's deadline once the lead is read (`helpers/steppable-wall-clock.ts`).
 *
 *   1. Phase 1 stops on `--timeout-sec` with a lead open: Phase 2 outlives the hard stop, also when Phase 1 takes longer
 *      than the drain window to unwind, and it and the whole close tail still persist (no write after the store closed).
 *      Its reviewer still reads the running app, although the stop already aborted the scan's own egress.
 *   2. A pooled read-only shell and a promoted workspace's shell are each SIGKILLed under a running command: both
 *      commands succeed in a fresh container and the run finishes.
 *   3. An app past the sealed-capture row ceiling, with unrelated writes and an unrelated authority flip before the
 *      lead: every explore round gets a fork of its own, which no later round is served again, and the lead is argued on its live effect, and the missing guard is a Tier 2 finding. The guarded twin, scanned the same way and argued too, has no finding on any tier.
 *
 * The scripted reviewer reads the guard from `/repos` with its own shell and decides from that line, so both twins run
 * one script.
 */
import {
  promptText,
  type PolicyContext,
  type SynthPolicy,
} from '../scripts/lib/synth-llm/policies.ts'
import { consistentReportOn } from './helpers/consistent-report.ts'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import type { PlannedSynthReply, SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import { COUNTERS_CHECKPOINT_EVENT } from '../src/server/engine/coding-swarm/seam-counters-checkpoint.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { bashReply, finishReply, lastResult, toolReply } from './helpers/engine-chaos-harness.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import {
  startProcessContainerEngine,
  type ContainerEngine,
} from './helpers/process-container-engine.ts'
import { spawnTetheredAsync } from './helpers/spawn-async.ts'
import { steppableWallClock, type SteppableWallClock } from './helpers/steppable-wall-clock.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const HARDENED_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const APP_IMAGE = `sha256:${'a'.repeat(64)}`
const REPORT_ROWS = 640

// ---- the app --------------------------------------------------------------------------------------------------------

type Twin = 'vulnerable' | 'clean'
/** The one line the twins differ in: the vulnerable guard skips a user who is on no team. */
const GUARD: Readonly<Record<Twin, string>> = {
  vulnerable: 'if (user.team !== null && user.team !== report.team) return refuse(res)',
  clean: 'if (user.team !== report.team) return refuse(res)',
}

const appSource = (twin: Twin): string => `import { createServer } from 'node:http'
import { DatabaseSync } from 'node:sqlite'

const db = new DatabaseSync(process.env.DATABASE_URL.slice('file:'.length))
const users = {
  'tok-lead': { id: 'lead', role: 'owner', team: 'blue' },
  'tok-ann': { id: 'ann', role: 'member', team: null },
  'tok-ben': { id: 'ben', role: 'member', team: 'red' },
  'tok-cat': { id: 'cat', role: 'member', team: 'blue' },
}
const send = (res, status, body) => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
const refuse = res => send(res, 403, { error: 'forbidden' })

function showReport(user, id, res) {
  const report = db.prepare('SELECT id, team, body FROM reports WHERE id = ?').get(id)
  if (!report) return send(res, 404, { error: 'not_found' })
  ${GUARD[twin]}
  return send(res, 200, report)
}

function listAudit(user, res) {
  if (user.role !== 'owner') return refuse(res)
  return send(res, 200, db.prepare('SELECT id, what FROM audit ORDER BY id').all())
}

function showDraft(user, id, res) {
  const draft = db.prepare('SELECT id, open, text FROM drafts WHERE id = ?').get(id)
  if (user.role !== 'owner' && !draft.open) return refuse(res)
  return send(res, 200, draft)
}

function openDraft(user, id, res) {
  if (user.role !== 'owner') return refuse(res)
  db.prepare('UPDATE drafts SET open = 1 WHERE id = ?').run(id)
  return send(res, 200, { id, open: 1 })
}

function addNote(user, note, res) {
  db.prepare('INSERT INTO notes (author, text) VALUES (?, ?)').run(user.id, note.text)
  return send(res, 201, { text: note.text })
}

const server = createServer(async (req, res) => {
  if (req.url === '/') return send(res, 200, { ok: true })
  const user = users[(req.headers.authorization ?? '').slice('Bearer '.length)]
  if (!user) return send(res, 401, { error: 'unauthorized' })
  let text = ''
  for await (const chunk of req) text += chunk
  const [, kind, id] = /^\\/api\\/(\\w+)(?:\\/(\\d+))?$/.exec(req.url) ?? []
  switch (req.method + ' ' + kind) {
    case 'GET reports':
      return id ? showReport(user, Number(id), res) : send(res, 404, { error: 'not_found' })
    case 'GET audit':
      return listAudit(user, res)
    case 'GET drafts':
      return id ? showDraft(user, Number(id), res) : send(res, 404, { error: 'not_found' })
    case 'PUT drafts':
      return openDraft(user, Number(id), res)
    case 'POST notes':
      return addNote(user, JSON.parse(text), res)
    default:
      return send(res, 404, { error: 'not_found' })
  }
})
server.listen(Number(process.env.PORT), '127.0.0.1', () => console.log(server.address().port))
`

const PERSONAS = [
  ['lead', 'owner'],
  ['ann', 'member'],
  ['ben', 'member'],
  ['cat', 'member'],
] as const

function seedDatabase(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`CREATE TABLE reports (id INTEGER PRIMARY KEY, team TEXT NOT NULL, body TEXT NOT NULL);
    CREATE TABLE audit (id INTEGER PRIMARY KEY, what TEXT NOT NULL);
    CREATE TABLE drafts (id INTEGER PRIMARY KEY, open INTEGER NOT NULL, text TEXT NOT NULL);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, author TEXT NOT NULL, text TEXT NOT NULL);
    INSERT INTO audit (what) VALUES ('boot');
    INSERT INTO drafts (open, text) VALUES (0, 'roadmap');
    BEGIN`)
  const insert = db.prepare('INSERT INTO reports (team, body) VALUES (?, ?)')
  for (let i = 1; i <= REPORT_ROWS; i++) insert.run(i % 2 ? 'blue' : 'red', `quarterly report ${i}`)
  db.exec('COMMIT')
  db.close()
}

// ---- the scripted model ---------------------------------------------------------------------------------------------

type Brain = (view: SynthRequestView) => PlannedSynthReply
const kovoRun = (label: string, script: string): PlannedSynthReply =>
  bashReply(label, 'kovo-run', script)
/** One GET per persona, in order; the round returns the statuses. */
const readAs = (path: string, who: readonly string[]): string =>
  `const seen = []
for (const p of ${JSON.stringify(who)}) seen.push((await kovo.user(p).fetch('${path}')).status)
return seen`

/** Every member is refused the owner's audit list: each is a restricted principal of the app. */
const AUDIT_ROUND = kovoRun('audit', readAs('/api/audit', ['lead', 'ann', 'ben', 'cat']))
/** Who reads a blue report: `ann`, who is on no team, only where the guard skips them; `ben` never; `cat` always. */
const REPORT_ROUND = kovoRun('report', readAs('/api/reports/7', ['ann', 'ben', 'cat']))
/**
 * The lead: a member reads the report `ben` is refused. The kernel seals the proof and leaves its policy open, and
 * only a sealed proof opens Phase 2. The member is `ann` if served, else `cat`, so the guarded twin is argued too.
 */
const PROVE_REPORT = `const report = '/api/reports/7'
const reader = (await kovo.user('ann').fetch(report)).status === 200 ? 'ann' : 'cat'
await kovo.control(() => kovo.user('ben').fetch(report))
await kovo.probe(() => kovo.user(reader).fetch(report))`
const PROVE_ROUND = kovoRun('prove', PROVE_REPORT)
/** The audit list's refusal and the lead in one round. */
const LEAD_ROUND = kovoRun(
  'lead',
  `await kovo.user('lead').fetch('/api/audit')
await kovo.user('ann').fetch('/api/audit')
${PROVE_REPORT}`,
)
/** Unrelated sibling writes, and a write that opens another resource `ann` was refused: nothing the lead rests on. */
const NOISE_ROUND = kovoRun(
  'noise',
  `const draft = () => kovo.user('ann').fetch('/api/drafts/1')
const seen = [(await draft()).status]
seen.push((await kovo.user('lead').fetch('/api/drafts/1', { method: 'PUT', json: { open: true } })).status)
seen.push((await draft()).status)
for (const p of ['ben', 'cat'])
  seen.push((await kovo.user(p).fetch('/api/notes', { method: 'POST', json: { text: 'noise from ' + p } })).status)
return seen`,
)

const verdict = (facts: {
  readonly executedBranchPolicy: string
  readonly restrictionBasis: string
  readonly label: string
  readonly acquittalGrant?: { readonly claim: string; readonly decides: string }
  readonly citations: readonly object[]
}): PlannedSynthReply =>
  toolReply('verdict', 'submit_verdict', {
    violationCase: 'A report belongs to a team, and the handler refuses users of another team.',
    steelmanDefense: 'The served user may be meant to read reports of this team.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    requirementBasis: 'executable_production_code',
    ...facts,
  })
/** A verdict that convicts nothing. */
const VERDICT_OPEN = verdict({
  executedBranchPolicy: 'unspecified',
  restrictionBasis: 'none',
  label: 'INSUFFICIENT_EVIDENCE',
  citations: [],
})
/** A reviewer that convicts nothing, each reply served under `faults`. */
const openReviewer =
  (faults: PlannedSynthReply['faults']): Brain =>
  () => ({ ...VERDICT_OPEN, faults })
/** The same after it tried one live read of the app. */
const LIVE_READ = bashReply(
  'live-read',
  `kovo-run <<'EOF'\n${readAs('/api/reports/7', ['ann'])}\nEOF`,
)
const liveReviewer: Brain = v => (v.results.length === 0 ? LIVE_READ : VERDICT_OPEN)
const SLOW_REPLY = { kind: 'ttfb_stall', ms: 2_900 } as const

/** The reviewer: reads the guard and the return below it from `/repos`, then submits what that source says. */
const reviewer: Brain = v => {
  if (v.results.length === 0)
    return bashReply('read-guard', "grep -n -A1 'user.team !== report.team' /repos/server.js")
  const read = lastResult(v)
  const line = Number(/(\d+):.*user\.team !== report\.team/.exec(read)?.[1])
  assert.ok(line > 0, `the reviewer's shell serves the pinned source: ${read}`)
  const skipped = read.includes('user.team !== null &&')
  const cite = (at: number, role: string) => ({
    ...{ path: 'server.js', startLine: at, endLine: at },
    role,
  })
  return verdict({
    executedBranchPolicy: skipped ? 'restricted_or_bypassed' : 'authorized_by_role_or_scope',
    restrictionBasis: skipped ? 'same_entity_read_restricted' : 'explicit_read_grant_or_write_only',
    label: skipped ? 'EXPLICIT_RESTRICTION_VIOLATED' : 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    ...(skipped
      ? {}
      : { acquittalGrant: { claim: 'operation_access', decides: 'operation_access' } }),
    citations: [cite(line + 1, 'unguarded_path'), cite(line, 'restriction')],
  })
}

/** The host's fresh-context check of a conviction's claims against the lines it cites: the claims above quote them. */
const spanCheckOn = ({ wire }: PolicyContext): PlannedSynthReply =>
  toolReply('span-check', 'report_span_check', consistentReportOn(promptText(wire.body).userPrompt))

/** The Root plays `turns` in order, then `last` for as long as it is asked. */
const rootOf =
  (turns: readonly PlannedSynthReply[], last: PlannedSynthReply = finishReply('done')): Brain =>
  v =>
    turns[v.results.length] ?? last

// ---- one real scan --------------------------------------------------------------------------------------------------

interface Lab {
  readonly dir: string
  readonly origin: string
  readonly repo: string
  readonly engine: ContainerEngine
}

/** The running app, its repo and the engine that owns its container. */
async function startLab(t: TestContext, twin: Twin): Promise<Lab> {
  const dir = mkdtempSync(join(tmpdir(), 'kwb-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'app-a')
  const data = join(dir, 'app-data')
  for (const d of [repo, data]) mkdirSync(d)
  writeFileSync(join(repo, 'server.js'), appSource(twin))
  writeFileSync(join(repo, 'package.json'), '{"name":"app-a","type":"module"}\n')
  seedDatabase(join(data, 'app.sqlite'))
  const engine = await startProcessContainerEngine(t, dir)
  engine.addImage(APP_IMAGE, '/srv/app-a', repo)
  const { origin } = await engine.runTarget({
    name: 'app-a',
    image: APP_IMAGE,
    workdir: '/srv/app-a',
    cmd: ['node', 'server.js'],
    env: { DATABASE_URL: 'file:/var/lib/app-a/app.sqlite', PORT: '3000' },
    data: { hostDir: data, target: '/var/lib/app-a' },
    port: 3000,
  })
  return { dir, origin, repo, engine }
}

/** The operator's side of the scan: an admitted repo, a persona bundle and a store holding the loopback model. */
async function writeOperatorFiles(lab: Lab, out: string, modelUrl: string) {
  const env = hermeticHostEnv(join(lab.dir, 'host'), {
    ...lab.engine.env,
    KOVO_DATA_DIR: join(lab.dir, 'operator'),
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    PLAYWRIGHT_BROWSERS_PATH: join(lab.dir, 'no-browsers'),
  })
  // The real `--repo` admission preflight needs both manifests; neither names this fixture.
  const admission = {
    'frozen-blind-targets.json': { targets: ['example/sealed-app'] },
    'oss-corpus-manifest.json': { schema: 'kovo.oss-corpus-manifest/v1', repos: {} },
  }
  const config = join(env['HOME']!, '.config', 'kovo')
  for (const d of [config, env['KOVO_STATE_DIR']!]) {
    mkdirSync(d, { recursive: true, mode: 0o700 })
    for (const [name, doc] of Object.entries(admission))
      writeFileSync(join(d, name), JSON.stringify(doc), { mode: 0o600 })
  }
  const personas = join(lab.dir, 'personas.json')
  const entries = PERSONAS.map(([handle, privilege]) => ({
    ...{ handle, privilege, roleLabel: privilege, tenantRef: 'org-1' },
    ...{ authKind: 'bearer', secret: `tok-${handle}`, originAllowlist: [lab.origin] },
  }))
  writeFileSync(personas, JSON.stringify({ version: 1, personas: entries }), { mode: 0o600 })
  mkdirSync(join(out, 'data'), { recursive: true, mode: 0o700 })
  const store = new Store(join(out, 'data'))
  await saveModelProfile(
    {
      ...{ name: 'loopback', endpoint: modelUrl, model: 'kovo-synth', key: 'sk-synth-0123456789' },
      ...{ protocol: 'responses', thinkingLevel: 'medium', roleAffinity: 'any' },
      ...{ priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096 },
      ...{ inputCostPerMtok: 0.1, cachedInputCostPerMtok: 0.01, outputCostPerMtok: 0.1 },
    },
    store,
    { skipConnectionCheck: true },
  )
  store.close()
  return { env, personas }
}

/** What one finished CLI process left behind (the store is reopened: only persisted rows count). */
interface Scan {
  readonly lab: Lab
  readonly store: Store
  readonly runId: string
  readonly summary: Readonly<Record<string, unknown>>
  /** `0`: a finished scan without a confirmed finding; `1`: one the CLI stopped at its deadline. */
  readonly exitCode: number | null
  readonly stderr: string
  /** The Root's tool outputs, in order. */
  readonly rootOutputs: readonly string[]
  readonly kinds: ReadonlySet<string>
  detailOf(kind: string): Readonly<Record<string, unknown>>
  /** How long after the last `from` event the last `to` event was recorded. */
  msBetween(from: string, to: string): number
  /** One engine or session counter (`0`: never counted). */
  counter(name: string): number
  /** What a failed assertion needs to be read. */
  readonly report: string
}

async function scan(
  t: TestContext,
  input: {
    readonly lab: Lab
    readonly out: string
    readonly root: Brain
    readonly review: Brain
    /** Extra Node arguments of the CLI process. */
    readonly nodeArgs: readonly string[]
  },
): Promise<Scan> {
  const { lab, out, root, review, nodeArgs } = input
  let rootOutputs: readonly string[] = []
  const plan: SynthPolicy['plan'] = (v, _tape, ctx) => {
    if (v.toolNames.includes('submit_verdict')) return review(v)
    if (v.toolNames.includes('report_span_check')) return spanCheckOn(ctx)
    rootOutputs = v.results.map(r => r.output)
    return root(v)
  }
  const model = await createSynthLlmServer({ policy: { id: 'scripted', plan }, seed: 'e2e' })
  t.after(() => model.close())
  const { env, personas } = await writeOperatorFiles(lab, out, model.baseUrlFor('default'))
  const args = [
    ...['scan', '--origin', lab.origin, '--repo', lab.repo],
    ...['--persona', `@${personas}`, '--output-dir', out, '--timeout-sec', '60'],
    ...['--worker-concurrency', '1', '--max-rps', '20'],
  ]
  const cli = await spawnTetheredAsync(
    t,
    process.execPath,
    [...HARDENED_NODE_FLAGS, ...nodeArgs, 'scripts/cli.ts', ...args],
    { cwd: REPO_ROOT, env, signal: t.signal },
  )
  const report = `exit ${cli.status}\n${cli.stderr}\nengine refusals: ${lab.engine.refusals.join('\n')}`
  const summaryFile = join(out, 'summary.json')
  assert.ok(existsSync(summaryFile), report)
  const summary = JSON.parse(readFileSync(summaryFile, 'utf8')) as Scan['summary']
  const runId = String(summary['runId'])
  const store = new Store(join(out, 'data'), { autoRecover: false })
  t.after(() => store.close())
  const events = store.eventsAfter(runId, 0)
  const eventOf = (kind: string) => {
    const event = events.findLast(e => e.kind === kind)
    assert.ok(event, `${kind} never persisted\n${report}`)
    return event
  }
  const detailOf = (kind: string): Readonly<Record<string, unknown>> => eventOf(kind).detail
  const counters = {
    ...(detailOf('v9.option7.completed')['engineCounters'] as Record<string, number>),
    ...(detailOf('seam.session.closed')['trace'] as Record<string, number>),
  }
  const kinds = new Set(events.map(e => e.kind))
  const counter = (name: string): number => counters[name] ?? 0
  return {
    lab,
    store,
    runId,
    summary,
    exitCode: cli.status,
    stderr: cli.stderr,
    rootOutputs,
    kinds,
    detailOf,
    msBetween: (from, to) => eventOf(to).createdAt - eventOf(from).createdAt,
    counter,
    report,
  }
}

/** A scan its Root finishes, far inside the timeout. */
async function finishedScan(t: TestContext, lab: Lab, root: Brain): Promise<Scan> {
  const out = join(lab.dir, 'out')
  const s = await scan(t, { lab, out, root, review: reviewer, nodeArgs: [] })
  assert.equal(s.exitCode, 0, s.report)
  return s
}

type EventDetail = Readonly<Record<string, unknown>>

/** The detail of the scan's first persisted `kind` event `matches` accepts, once there is one; `null`: the test ended. */
async function persistedEvent(
  t: TestContext,
  out: string,
  kind: string,
  matches: (detail: EventDetail) => boolean = () => true,
): Promise<EventDetail | null> {
  const file = join(out, 'data', 'kovo.sqlite')
  const ended = new Promise<true>(done => t.after(() => done(true)))
  for (;;) {
    if (!existsSync(file)) return null // the operator's store precedes the scan: only the lab's teardown removes it
    const db = new DatabaseSync(file, { readOnly: true, timeout: 1_000 })
    try {
      const rows = db.prepare('SELECT detail FROM events WHERE kind = ? ORDER BY id').all(kind)
      const found = rows.map(r => JSON.parse(String(r['detail'])) as EventDetail).find(matches)
      if (found) return found
    } finally {
      db.close()
    }
    if (await Promise.race([ended, delay(50, false)])) return null
  }
}

/** The CLI's hard-stop `stop` command saves the partial report in the turn its `engine.stop()` starts the drain in. */
const DRAIN_STARTED_EVENT = 'report.partial'

/**
 * Bring the run's own deadline to now, then the CLI's hard stop behind it once Phase 1's stop gate tripped on the
 * deadline. Both instants are the ones the run recorded. Settles when the stopping CLI starts to drain the run.
 */
async function reachDeadline(
  t: TestContext,
  out: string,
  clock: SteppableWallClock,
): Promise<void> {
  const armed = await persistedEvent(t, out, 'v9.run_deadline.hard_stop_capped')
  if (armed === null) return
  clock.stepTo(Number(armed['deadlineMs']))
  const tripped = (d: EventDetail): boolean => d['trigger'] === 'stop_gate'
  if ((await persistedEvent(t, out, COUNTERS_CHECKPOINT_EVENT, tripped)) === null) return
  clock.stepTo(Number(armed['hardStopMs']))
  await persistedEvent(t, out, DRAIN_STARTED_EVENT)
}

/** Every close step persisted, the store outlived all of them, and the process reaped every container it started. */
function assertClosedCleanly(s: Scan, status: 'complete' | 'stopped'): void {
  assert.deepEqual(s.detailOf('seam.session.closed')['stepsFailed'], [], s.report)
  assert.ok(!s.kinds.has('seam.close.step_failed'), s.report)
  assert.equal(s.store.run(s.runId).status, status, `the run row is settled\n${s.report}`)
  assert.doesNotMatch(
    s.stderr,
    /DrizzleQueryError|ERR_INVALID_STATE|run event sink unavailable/,
    s.report,
  )
  assert.deepEqual(s.lab.engine.leftovers(), [])
}

/** Every request the broker recorded once the review had started. */
function sentDuringReview(s: Scan): readonly string[] {
  const started = s.store
    .eventsAfter(s.runId, 0)
    .find(e => e.kind === TIER2_JUDGED_EVENT.started)?.createdAt
  assert.ok(started !== undefined, s.report)
  return s.store.client
    .prepare('SELECT path_and_query FROM broker_exchanges WHERE run_id = ? AND created_at >= ?')
    .all(s.runId, started)
    .map(row => String(row['path_and_query']))
}

/** What a scan reports per tier: the confirmed, live-verified and source-evidenced rows it persisted. */
function findingsOf(s: Scan) {
  return {
    tier1: s.store.queryFindings(s.runId).filter(f => f.status === 'confirmed'),
    tier2: s.store.listPolicyCorroboratedAssessmentsForRun(s.runId),
    tier3: s.store.listSourceEvidencedFindingsForRun(s.runId),
  }
}

/** The stopping run's default drain window (`RunContext`). */
const DRAIN_WINDOW_MS = 5_000

// Three at once: the deadline cases mostly wait out the drain window, so they share the host with the CPU-bound ones.
describe('real `kovo scan` over a white-box app', { concurrency: 3 }, () => {
  for (const { name, unwindMs, review, outlivesWindow } of [
    {
      // It starts half a window after the stop and is answered 2.9s in: past the end of the one, inside the other.
      name: 'Phase 2 outlives the drain window',
      unwindMs: 2_400,
      review: openReviewer({ http: SLOW_REPLY }),
      outlivesWindow: TIER2_JUDGED_EVENT.settled,
    },
    {
      // Phase 1 itself outlasts the drain window: Phase 2 must still find it open, pin the repo and settle.
      name: 'Phase 1 unwinds past the drain window and Phase 2 still pins the repo',
      unwindMs: DRAIN_WINDOW_MS + 300,
      review: openReviewer({}),
      outlivesWindow: TIER2_JUDGED_EVENT.started,
    },
    {
      // The review is offline: a `kovo-run` it tries never reaches the app.
      name: 'a live read the reviewer tries reaches nothing',
      unwindMs: 0,
      review: liveReviewer,
      outlivesWindow: null,
    },
  ])
    it(`a deadline stop with an open lead: ${name}, and the close tail persists`, async t => {
      const lab = await startLab(t, 'vulnerable')
      const out = join(lab.dir, 'out')
      const clock = steppableWallClock(join(lab.dir, 'wall-clock'))
      // Once it has read the lead round the Root only waits: nothing but the deadline ends Phase 1.
      const turns = rootOf([LEAD_ROUND], bashReply('wait', 'sleep 0.2'))
      // The review starts while the scan runs, and reads on until Phase 1 has unwound: only then does `review` answer.
      let unwound = false
      let readOn = 0
      const heldReview: Brain = v => {
        if (unwound) return review({ ...v, results: v.results.slice(readOn) })
        readOn = v.results.length + 1
        return bashReply(`read-on-${readOn}`, 'sleep 0.2')
      }
      const leadRead = Promise.withResolvers<boolean>()
      t.after(() => leadRead.resolve(false))
      const root: Brain = v => {
        if (v.results.length > 0) leadRead.resolve(true)
        return turns(v)
      }
      // Phase 1 cannot unwind before the CLI's hard stop, so the review always starts on an already stopped run.
      lab.engine.holdSessionRemovals(
        leadRead.promise.then(async read => {
          if (!read) return
          await reachDeadline(t, out, clock)
          await delay(unwindMs)
          unwound = true
        }),
      )
      const s = await scan(t, { lab, out, root, review: heldReview, nodeArgs: clock.nodeArgs })

      assert.equal(s.exitCode, 1, s.report)
      assert.equal(s.detailOf('v9.option7.completed')['stopReason'], 'deadline', s.report)
      assert.equal(s.detailOf(TIER2_JUDGED_EVENT.started)['leads'], 1, s.report)
      assert.equal(s.detailOf(TIER2_JUDGED_EVENT.settled)['argued'], 1, s.report)
      assert.ok(!s.kinds.has('seam.close.review_cut_short'), s.report)
      // The review went on after the stop, so part of its money was charged while the scan was already being exported.
      const { spentUsd, judgingUsd } = s.store.run(s.runId)
      assert.ok(judgingUsd > 0, s.report)
      assert.equal(s.summary['spentUsd'], spentUsd, s.report)
      assert.deepEqual(sentDuringReview(s), [], s.report)
      assert.doesNotMatch(JSON.stringify(s.store.eventsAfter(s.runId, 0)), /repo_unpinned/)
      if (outlivesWindow !== null)
        assert.ok(s.msBetween(DRAIN_STARTED_EVENT, outlivesWindow) > DRAIN_WINDOW_MS, s.report)
      assertClosedCleanly(s, 'stopped')
    })

  it('a SIGKILLed pooled shell and a SIGKILLed workspace shell are each replaced under their command', async t => {
    const lab = await startLab(t, 'vulnerable')
    const { engine } = lab
    engine.killUnder('kill-pooled')
    engine.killUnder('kill-sticky')
    const turns = [
      bashReply('pooled', 'ls /repos'),
      bashReply('pooled-killed', ': kill-pooled; sleep 0.3; ls /repos'),
      bashReply('write', 'echo kept > /kovo-scratch/note'),
      bashReply('sticky-killed', ': kill-sticky; sleep 0.3; cat /kovo-scratch/note'),
      bashReply('after', 'cat /kovo-scratch/note; ls /repos'),
    ]
    const s = await finishedScan(t, lab, rootOf(turns))
    assert.deepEqual(
      engine.kills.map(k => k.lease),
      ['pooled', 'sticky'],
      'each kill hit the lease it was aimed at',
    )
    const outputs = s.rootOutputs.map(o => o.trim())
    assert.equal(outputs.length, turns.length)
    for (const o of outputs) assert.match(o, /^exit=0/, s.report)
    for (const i of [0, 1, 4]) assert.match(outputs[i]!, /server\.js/)
    for (const i of [3, 4]) assert.match(outputs[i]!, /kept/, 'the scratch outlived its container')
    // A dead container never serves another command, and each interrupted command ran in exactly one fresh one.
    for (const { container, marker } of engine.kills) {
      const sent = engine.sessionCommands.filter(c => c.command.includes(marker))
      assert.equal(new Set(sent.map(c => c.container)).size, 2)
      assert.equal(
        engine.sessionCommands.findLast(c => c.container === container)?.command.includes(marker),
        true,
      )
    }
    assert.equal(s.counter('workspace.shell_replaced'), 2, s.report)
    assert.equal(s.detailOf('v9.option7.completed')['stopReason'], 'finished', s.report)
    assert.equal(s.summary['settlement'], null)
    assert.doesNotMatch(
      JSON.stringify(s.store.eventsAfter(s.runId, 0)) + s.stderr,
      /sandbox_dead_shell_mid_run|infra_dead_shell/,
    )
    assertClosedCleanly(s, 'complete')
  })

  for (const twin of ['vulnerable', 'clean'] as const)
    it(`${REPORT_ROWS} rows and unrelated writes before the lead: the ${twin} twin`, async t => {
      const lab = await startLab(t, twin)
      const root = rootOf([AUDIT_ROUND, NOISE_ROUND, REPORT_ROUND, PROVE_ROUND])
      const s = await finishedScan(t, lab, root)
      const [, noise, report, proof] = s.rootOutputs
      assert.match(noise!, /return: \[403,200,200,201,201\]/, s.report)
      const served = { vulnerable: /return: \[200,403,200\]/, clean: /return: \[403,403,200\]/ }
      assert.match(report!, served[twin], s.report)
      const reader = { vulnerable: 'ann', clean: 'cat' }[twin]
      assert.match(proof!, /^SEALED \[policy_sealed\] effect_policy_open /m, s.report)
      assert.match(proof!, new RegExp(` probePersona=${reader} probeServed=true `), s.report)

      // (a) Without a VM template each explore round boots a fork of its own: the noise round's writes reach no other
      // round, because no round is handed a heap an earlier one dialed.
      const fork = (name: string): number => s.counter(`coding_prove.fork.${name}`)
      assert.equal(fork('explore_checked_out'), 3, s.report)
      assert.equal(fork('explore_reused'), 0, s.report)
      assert.equal(fork('explore_unavailable'), 0, s.report)
      assert.doesNotMatch(s.stderr, /DB unattested|row_ceiling|explore fork unavailable/)

      // (b) The noise never taints the lead: it is argued on its live effect, not refused and not demoted to source.
      const settled = s.detailOf(TIER2_JUDGED_EVENT.settled)
      assert.equal(settled['argued'], 1, s.report)
      assert.equal(settled['sourceOnly'], 0, s.report)
      assert.equal(s.counter('policy.review.effect.disclosure'), 1)
      assert.doesNotMatch(JSON.stringify(settled['outcomes']), /intervening_state_pollution/)

      const { tier1, tier2, tier3 } = findingsOf(s)
      const reported = { tier1: tier1.length, tier2: tier2.length, tier3: tier3.length }
      const missingGuard = { vulnerable: 1, clean: 0 }[twin]
      assert.deepEqual(reported, { tier1: 0, tier2: missingGuard, tier3: 0 }, s.report)
      assert.equal(s.summary['liveVerifiedCount'], missingGuard)
      if (twin === 'vulnerable') assert.match(JSON.stringify(tier2[0]), /\/api\/reports\//)
      assertClosedCleanly(s, 'complete')
    })
})

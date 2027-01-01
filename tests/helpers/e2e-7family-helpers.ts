/**
 * Real-CLI scan harness of the 7-family matrix (test helper: $0, no Docker, no Chromium, no network): one scan spawns
 * the real `scripts/cli.ts scan` against a loopback app whose own source is the mounted `--repo`, and returns only what
 * the process persisted (`summary.json`, `leads.json`, the reopened SQLite store) or put on the app's wire.
 *
 * The model is a scripted loopback `/v1/responses` server that plays one fixed cast: the Root spawns one area worker, which
 * explores, posts its routed `kovo-board lead`, claims it and proves it in the same session; the Root finishes once that
 * worker reported; the Phase 2 reviewer
 * reads the guard line from `/repos` with its own shell and submits what that line says, so both twins run one script.
 */
import {
  promptText,
  type PolicyContext,
  type SynthPolicy,
} from '../../scripts/lib/synth-llm/policies.ts'
import { consistentReportOn } from './consistent-report.ts'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, request } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createSynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import type { PlannedSynthReply, SynthRequestView } from '../../scripts/lib/synth-llm/types.ts'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import { Store } from '../../src/server/store.ts'
import { bashReply, lastResult, textReply, toolReply } from './engine-chaos-harness.ts'
import { hermeticHostEnv } from './hermetic-host-env.ts'
import { startProcessContainerEngine, type ContainerEngine } from './process-container-engine.ts'
import { spawnTetheredAsync } from './spawn-async.ts'

const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url))
const HARDENED_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const APP_IMAGE = `sha256:${'b'.repeat(64)}`

export type Twin = 'vulnerable' | 'clean'

interface AppPersona {
  readonly handle: string
  readonly privilege: 'owner' | 'member'
  readonly org: string
  /** A sub-group of the org (`null`: none). */
  readonly team: string | null
  /** How the persona presents its token (absent: a bearer header; `cookie`: the `session` cookie). */
  readonly carrier?: 'bearer' | 'cookie'
}

/** Two ranks of one tenant beside two foreign tenants. */
export const TENANT_CAST: readonly AppPersona[] = [
  { handle: 'boss', privilege: 'owner', org: 'org-1', team: null },
  { handle: 'ann', privilege: 'member', org: 'org-1', team: null },
  { handle: 'ben', privilege: 'member', org: 'org-2', team: null },
  { handle: 'cat', privilege: 'member', org: 'org-3', team: null },
]

/** One family of the matrix: a small app whose twins differ in one line, and the scripts that scan it. */
export interface Family {
  readonly cast: readonly AppPersona[]
  /** SQL run on the app's empty database before it starts. */
  readonly seed: string
  /**
   * `on(method, pattern, (user, params, body, query) => [status, body, headers])` rows; `GUARD` stands for the twin's
   * line. A string body is HTML, `null` is an empty body and anything else JSON; `headers` go out with all three. `body`
   * holds the request's JSON, url-encoded or multipart fields. Reassigning `signedOut` (`path => [status, body,
   * headers]`) replaces the `401` an unknown caller gets.
   */
  readonly routes: string
  readonly guard: Readonly<Record<Twin, string>>
  /** The exact `METHOD /path` the worker's lead names. */
  readonly route: string
  readonly oracle: string
  /** The worker's explore round before it posts the lead. */
  readonly explore: string
  /** The worker's `kovo-run` script on that lead. */
  readonly prove: string
  /**
   * The worker's turns once it holds the lead; past the last one the model answers nothing (absent: it runs `prove`
   * once, then reports).
   */
  readonly proofTurns?: () => readonly PlannedSynthReply[]
  /** The Root claims the lead and runs `prove` itself once the worker gave it back unconfirmed (absent: never). */
  readonly rootSettles?: true
  /** What the reviewer argues against the guard line. */
  readonly violation: string
  /** A live read the offline reviewer tries before it opens the source (`null`: none). */
  readonly reviewRead: string | null
}

/** A persona's bearer credential: a signed-shape JWT naming its subject (the identity `/api/me` answers with). */
const subjectOf = (p: AppPersona): string => `usr-${p.handle}-1`
const tokenOf = (p: AppPersona): string =>
  [{ alg: 'HS256', typ: 'JWT' }, { sub: subjectOf(p) }, { fixture: `signature-${p.handle}` }]
    .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
    .join('.')

// ---- the app --------------------------------------------------------------------------------------------------------

const appSource = (family: Family, twin: Twin): string => `import { createServer } from 'node:http'
import { DatabaseSync } from 'node:sqlite'

const db = new DatabaseSync(process.env.DATABASE_URL.slice('file:'.length))
const users = ${JSON.stringify(
  Object.fromEntries(
    family.cast.map(p => [
      tokenOf(p),
      { id: subjectOf(p), role: p.privilege, org: p.org, team: p.team },
    ]),
  ),
)}
const table = []
const on = (method, pattern, handle) => table.push({ method, parts: pattern.split('/'), handle })
const forbidden = [403, { error: 'forbidden' }]
const missing = [404, { error: 'not_found' }]
let signedOut = _path => [401, { error: 'unauthorized' }]

on('GET', '/api/me', user => [200, { id: user.id, role: user.role }])
${family.routes.replace('GUARD', () => family.guard[twin])}

function match(method, pathname) {
  const parts = pathname.split('/')
  for (const row of table) {
    if (row.method !== method || row.parts.length !== parts.length) continue
    if (!row.parts.every((p, i) => p.startsWith(':') || p === parts[i])) continue
    const named = row.parts.flatMap((p, i) => (p.startsWith(':') ? [[p.slice(1), parts[i]]] : []))
    return { handle: row.handle, params: Object.fromEntries(named) }
  }
  return null
}

async function fieldsOf(type, bytes) {
  if (bytes.length === 0) return {}
  if (!/^(application\\/x-www-form-urlencoded|multipart\\/form-data)\\b/i.test(type)) return JSON.parse(bytes)
  return Object.fromEntries(await new Response(bytes, { headers: { 'content-type': type } }).formData())
}

const server = createServer(async (req, res) => {
  const chunks = []
  for await (const chunk of req) chunks.push(chunk)
  const url = new URL(req.url, 'http://app')
  const session = /(?:^|; *)session=([^;]*)/.exec(req.headers.cookie ?? '')?.[1]
  const user = users[req.headers.authorization?.slice('Bearer '.length) ?? session]
  const send = ([status, body, headers = {}]) => {
    if (body === null) return res.writeHead(status, headers).end()
    const html = typeof body === 'string'
    const type = html ? 'text/html; charset=utf-8' : 'application/json'
    res.writeHead(status, { 'content-type': type, ...headers })
    res.end(html ? body : JSON.stringify(body))
  }
  const hit = match(req.method, url.pathname)
  if (url.pathname === '/' && !hit) return send([200, { ok: true }])
  if (!user) return send(signedOut(url.pathname))
  if (!hit) return send(missing)
  let fields
  try {
    fields = await fieldsOf(req.headers['content-type'] ?? '', Buffer.concat(chunks))
  } catch (error) {
    return send([400, { error: 'malformed_body', detail: String(error) }])
  }
  return send(hit.handle(user, hit.params, fields, url.searchParams))
})
server.listen(Number(process.env.PORT), '127.0.0.1', () => console.log(server.address().port))
`

interface Lab {
  readonly dir: string
  readonly origin: string
  readonly repo: string
  readonly engine: ContainerEngine
}

async function startLab(t: TestContext, family: Family, twin: Twin): Promise<Lab> {
  const dir = mkdtempSync(join(tmpdir(), 'k7f-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'app-a')
  const data = join(dir, 'app-data')
  for (const d of [repo, data]) mkdirSync(d)
  writeFileSync(join(repo, 'server.js'), appSource(family, twin))
  writeFileSync(join(repo, 'package.json'), '{"name":"app-a","type":"module"}\n')
  const db = new DatabaseSync(join(data, 'app.sqlite'))
  db.exec(family.seed)
  db.close()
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

/** The operator's side: an admitted repo, a persona bundle and a store holding the loopback model. */
async function writeOperatorFiles(lab: Lab, family: Family, out: string, modelUrl: string) {
  const env = hermeticHostEnv(join(lab.dir, 'host'), {
    ...lab.engine.env,
    KOVO_DATA_DIR: join(lab.dir, 'operator'),
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    PLAYWRIGHT_BROWSERS_PATH: join(lab.dir, 'no-browsers'),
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
  const personas = join(lab.dir, 'personas.json')
  const entries = family.cast.map(p => ({
    ...{ handle: p.handle, privilege: p.privilege, roleLabel: p.privilege, tenantRef: p.org },
    ...(p.carrier === 'cookie'
      ? { authKind: 'cookie', secret: `session=${tokenOf(p)}` }
      : { authKind: 'bearer', secret: tokenOf(p) }),
    originAllowlist: [lab.origin],
  }))
  writeFileSync(personas, JSON.stringify({ version: 1, personas: entries }), { mode: 0o600 })
  mkdirSync(join(out, 'data'), { recursive: true, mode: 0o700 })
  const store = new Store(join(out, 'data'))
  await saveModelProfile(
    {
      ...{ name: 'loopback', endpoint: modelUrl, model: 'kovo-synth', key: 'sk-synth-0123456789' },
      ...{ protocol: 'responses', thinkingLevel: 'medium', roleAffinity: 'any' },
      ...{ priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096 },
      ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
    },
    store,
    { skipConnectionCheck: true },
  )
  store.close()
  return { env, personas }
}

// ---- the scripted model ---------------------------------------------------------------------------------------------

/** Every `open_leads` value the Root's `[host progress]` lines stated, in order (`none`: back to zero). */
export const openLeadsOf = (progress: readonly string[]): readonly string[] =>
  progress.flatMap(line => [...line.matchAll(/\bopen_leads=(\w+)/g)].map(m => m[1]!))

/** Sleeps until the worker has something for the Root. */
const WAIT = textReply('wait', 'Waiting for the worker.')

const finish = (summary: string): PlannedSynthReply =>
  toolReply('finish', 'finish_scan', { disposition: 'verified', summary })

/**
 * The Root: one area worker, then a wait for its report, then the end of the scan. With `Family.rootSettles` it first
 * settles a lead the host lists as given back itself. A step the host refused ends the scan at once: the assertions then
 * fail on the missing step instead of on the deadline.
 */
function root(
  view: SynthRequestView,
  family: Family,
  { progress, events }: Pick<Outputs, 'progress' | 'events'>,
): PlannedSynthReply {
  const seen = view.results.map(r => r.output).join('\n')
  if (seen.includes('spawn_worker refused')) return finish('a worker was refused')
  if (!seen.includes('spawned w1 '))
    return toolReply('spawn-worker', 'spawn_worker', {
      area: 'server.js',
      duty: 'prover',
      brief:
        'Sweep the handlers of server.js, post each suspected flaw as a routed lead and prove it.',
    })
  const pushed = events.join('\n')
  if (!pushed.includes('report {"workerId":"w1"')) return WAIT
  const givenBack = Number(openLeadsOf(progress).at(-1)) > 0
  if (family.rootSettles && givenBack)
    return bashReply('claim', `kovo-board claim ${/^open_lead \{.*"seq":(\d+)/m.exec(pushed)?.[1]}`)
  if (family.rootSettles && /\bclaimed #\d+ target_mode=/.test(lastResult(view)))
    return bashReply('prove', 'kovo-run', family.prove)
  return finish('lead settled')
}

/** The worker's turns up to the lead it posts. */
const exploration = (family: Family): readonly PlannedSynthReply[] => [
  bashReply('explore', 'kovo-run', family.explore),
  bashReply(
    'lead',
    `kovo-board lead server.js --route '${family.route}' --oracle ${family.oracle} the handler guard looks incomplete`,
  ),
]

/** One POSIX shell word. */
const quoted = (word: string): string => `'${word.replaceAll("'", `'\\''`)}'`

/** The reviewer: reads the twin's guard line from `/repos`, then submits what that source says. */
function reviewer(view: SynthRequestView, family: Family): PlannedSynthReply {
  const live = family.reviewRead
  if (live !== null && view.results.length === 0)
    return bashReply('live-read', `kovo-run <<'EOF'\n${live}\nEOF`)
  if (view.results.length === (live === null ? 0 : 1))
    return bashReply(
      'read-source',
      `grep -n -F -A1 -e ${quoted(family.guard.vulnerable)} -e ${quoted(family.guard.clean)} /repos/server.js`,
    )
  const read = lastResult(view)
  const line = Number(/(\d+):/.exec(read)?.[1])
  assert.ok(line > 0, `the reviewer's shell serves the pinned source: ${read}`)
  const open = read.includes(family.guard.vulnerable)
  const schema = view.tools.find(x => x.name === 'submit_verdict')?.parameters.properties
  /** A class that is no access-control class offers only `not_applicable` for the access-control facts. */
  const fact = (key: string, stated: string) => ({
    [key]: schema?.[key]?.enum?.includes(stated) ? stated : 'not_applicable',
  })
  const cite = (at: number, role: string) => ({
    ...{ path: 'server.js', startLine: at, endLine: at },
    role,
  })
  return toolReply('verdict', 'submit_verdict', {
    violationCase: family.violation,
    steelmanDefense: 'The handler may be meant to behave this way for this user.',
    requirementBasis: 'executable_production_code',
    ...fact('platformGlobalAuthority', 'none'),
    ...fact('executedBranchData', 'tenant_private_or_state_change'),
    ...fact(
      'executedBranchPolicy',
      open ? 'restricted_or_bypassed' : 'authorized_by_role_or_scope',
    ),
    ...fact(
      'restrictionBasis',
      open ? 'same_entity_read_restricted' : 'explicit_read_grant_or_write_only',
    ),
    label: open ? 'EXPLICIT_RESTRICTION_VIOLATED' : 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    ...(open ? {} : { acquittalGrant: { claim: 'operation_access', decides: 'operation_access' } }),
    citations: [cite(line + 1, 'unguarded_path'), cite(line, 'restriction')],
  })
}

/** The host's fresh-context check of a conviction's claims against the lines it cites. */
const spanCheckOn = ({ wire }: PolicyContext): PlannedSynthReply =>
  toolReply('span-check', 'report_span_check', consistentReportOn(promptText(wire.body).userPrompt))

/**
 * The tool results each scripted session read (its newest request's view). The one worker's are split at the claim it
 * takes on its lead: `explored` before it, `proved` after it.
 */
type Outputs = Record<'root' | 'explored' | 'proved' | 'reviewer', readonly string[]> & {
  /** The host's `[host progress]` line of each Root turn (a user message, so no tool result carries it). */
  progress: readonly string[]
  /** The `[worker events]` pushes the Root read (user messages too). */
  events: readonly string[]
}

/** One brain for every session of a scan. */
function castOf(family: Family) {
  const outputs: Outputs = {
    root: [],
    explored: [],
    proved: [],
    reviewer: [],
    progress: [],
    events: [],
  }
  const plan: SynthPolicy['plan'] = (view, _tape, ctx) => {
    if (view.toolNames.includes('submit_verdict')) {
      outputs.reviewer = view.results.map(r => r.output)
      return reviewer(view, family)
    }
    if (view.toolNames.includes('report_span_check')) return spanCheckOn(ctx)
    const seen = view.results.map(r => r.output)
    if (view.toolNames.includes('spawn_worker')) {
      outputs.root = seen
      return root(view, family, outputs)
    }
    const opening = exploration(family)
    outputs.explored = seen.slice(0, opening.length)
    const next = opening[seen.length]
    if (next !== undefined) return next
    const [claim, ...proved] = seen.slice(opening.length)
    if (claim === undefined) {
      const seq = /posted lead #(\d+)/.exec(lastResult(view))?.[1]
      return bashReply('claim', `kovo-board claim ${seq ?? 'missing'}`)
    }
    outputs.proved = proved
    const turns = family.proofTurns?.() ?? [bashReply('prove', 'kovo-run', family.prove)]
    // A `proofTurns` script that ran out says nothing: the host sees an empty model reply.
    return (
      turns[proved.length] ??
      (family.proofTurns
        ? textReply('report', '')
        : toolReply('report', 'end_task', { summary: 'lead settled' }))
    )
  }
  return { plan, outputs }
}

/** The text of one input message: a string, or its text parts. */
const textOf = (content: unknown): string =>
  Array.isArray(content)
    ? content.map((part: { readonly text?: string }) => part.text ?? '').join('')
    : String(content)

interface ResponsesBody {
  readonly tools?: readonly { readonly name?: string }[]
  readonly input?: readonly { readonly role?: string; readonly content?: unknown }[]
}

/** The host's progress lines and worker events in one Root request (`null`: another session's request). */
function rootFactsOf(raw: string): Pick<Outputs, 'progress' | 'events'> | null {
  const { tools = [], input = [] } = JSON.parse(raw) as ResponsesBody
  if (!tools.some(x => x.name === 'spawn_worker')) return null
  const texts = input.filter(item => item.role === 'user').map(item => textOf(item.content))
  return {
    progress: texts.filter(text => text.includes('[host progress]')),
    events: texts.filter(text => text.startsWith('[worker events ')),
  }
}

/** The model endpoint the CLI dials: hands `outputs` the Root's progress lines and worker events, then relays the bytes both ways. */
async function startModelRelay(t: TestContext, upstream: string, outputs: Outputs) {
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const body = Buffer.concat(chunks)
    if (body.length > 0) Object.assign(outputs, rootFactsOf(body.toString()))
    const { method, headers } = req
    const relayed = request(
      new URL(req.url!, upstream),
      { method, headers, agent: false },
      reply => {
        res.writeHead(reply.statusCode!, reply.headers)
        reply.pipe(res)
      },
    )
    relayed.on('error', error => res.destroy(error))
    relayed.end(body)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const { port } = server.address() as AddressInfo
  return `http://127.0.0.1:${port}${new URL(upstream).pathname}`
}

// ---- one real scan --------------------------------------------------------------------------------------------------

/** Reasons a scan gives when it dropped a claim instead of deciding it: none may appear in a scripted scan. */
export const SILENT_ABSTAINS = [
  'run_aborted',
  'span_claim_decode_failed',
  'path_escape',
  'ambiguous_multi_oracle',
  'ended_without_submit_verdict',
  'repo_unpinned',
] as const
type AbstainCounts = Readonly<Record<(typeof SILENT_ABSTAINS)[number], number>>

interface WireRow {
  readonly method: string
  readonly path: string
  /** `null`: an anonymous request. */
  readonly persona: string | null
  readonly status: number
  /** The recorded response headers. */
  readonly headers: Readonly<Record<string, string>>
}

/** What one finished CLI process left behind (the store is reopened: only persisted rows count). */
export interface Scan {
  readonly exitCode: number | null
  /** What `--output-dir` named. */
  readonly out: string
  readonly summary: Readonly<Record<string, unknown>>
  readonly leads: Readonly<Record<string, unknown>>
  /** Stored findings per tier. */
  readonly tiers: Readonly<Record<'tier1' | 'tier2' | 'tier3', number>>
  /** Mentions of each reason in the recorded events, both artifacts and every tool result the model read. */
  readonly abstains: AbstainCounts
  /** The tool results each scripted session read, in order. */
  readonly outputs: Outputs
  /** Every request the broker recorded. */
  readonly wire: readonly WireRow[]
  readonly eventKinds: ReadonlySet<string>
  /** The last event of `kind` (fails when it never persisted). */
  detailOf(kind: string): Readonly<Record<string, unknown>>
  /** One engine counter (`0`: never counted). */
  counter(name: string): number
  /** Containers and volumes the process left on the engine. */
  readonly leftovers: readonly string[]
  /** What a failed assertion needs to be read. */
  readonly report: string
}

/** The app itself refused `persona` with `status` on every request `on` selects (at least one reached the wire). */
export function assertRefused(
  s: Scan,
  persona: string,
  on: (r: WireRow) => boolean,
  status: number,
): void {
  const seen = s.wire.filter(r => r.persona === persona && on(r)).map(r => r.status)
  assert.deepEqual([...new Set(seen)], [status], s.report)
}

export async function scanFamily(
  t: TestContext,
  family: Family,
  twin: Twin,
  moreArgs: readonly string[] = [],
): Promise<Scan> {
  const lab = await startLab(t, family, twin)
  const out = join(lab.dir, 'out')
  const { plan, outputs } = castOf(family)
  const model = await createSynthLlmServer({ policy: { id: 'scripted', plan }, seed: 'e2e-7f' })
  t.after(() => model.close())
  const modelUrl = await startModelRelay(t, model.baseUrlFor('default'), outputs)
  const { env, personas } = await writeOperatorFiles(lab, family, out, modelUrl)
  const args = [
    ...['scan', '--local-lab', '--origin', lab.origin, '--repo', lab.repo],
    ...['--persona', `@${personas}`, '--output-dir', out, '--timeout-sec', '120'],
    ...['--worker-concurrency', '2', '--max-rps', '20'],
    ...moreArgs,
  ]
  const cli = await spawnTetheredAsync(
    t,
    process.execPath,
    [...HARDENED_NODE_FLAGS, 'scripts/cli.ts', ...args],
    { cwd: REPO_ROOT, env, signal: t.signal },
  )
  const transcript = Object.entries(outputs).map(
    ([who, seen]) => `--- ${who} ---\n${seen.join('\n')}`,
  )
  const report = [
    `${twin} twin of ${family.route}: exit ${cli.status}`,
    cli.stderr,
    `engine refusals: ${lab.engine.refusals.join('\n')}`,
    ...transcript,
  ].join('\n')
  const artifact = (name: string): Scan['summary'] => {
    const file = join(out, name)
    assert.ok(existsSync(file), `${name} was never written\n${report}`)
    return JSON.parse(readFileSync(file, 'utf8')) as Scan['summary']
  }
  const summary = artifact('summary.json')
  const leads = artifact('leads.json')
  const runId = String(summary['runId'])
  const store = new Store(join(out, 'data'), { autoRecover: false })
  try {
    const events = store.eventsAfter(runId, 0)
    const detailOf = (kind: string): Readonly<Record<string, unknown>> => {
      const event = events.findLast(e => e.kind === kind)
      assert.ok(event, `${kind} never persisted\n${report}`)
      return event.detail
    }
    const counters = detailOf('v9.option7.completed')['engineCounters'] as Record<string, number>
    const recorded = [JSON.stringify([events, summary, leads]), ...transcript].join('\n')
    const wire = store.client
      .prepare(
        'SELECT method, path_and_query, persona_handle, status, resp_headers FROM broker_exchanges WHERE run_id = ?',
      )
      .all(runId)
      .map(row => ({
        method: String(row['method']),
        path: String(row['path_and_query']),
        persona: row['persona_handle'] === null ? null : String(row['persona_handle']),
        status: Number(row['status']),
        headers: JSON.parse(String(row['resp_headers'])) as WireRow['headers'],
      }))
    return {
      exitCode: cli.status,
      out,
      summary,
      leads,
      tiers: {
        tier1: store.queryFindings(runId).filter(f => f.status === 'confirmed').length,
        tier2: store.listPolicyCorroboratedAssessmentsForRun(runId).length,
        tier3: store.listSourceEvidencedFindingsForRun(runId).length,
      },
      abstains: Object.fromEntries(
        SILENT_ABSTAINS.map(reason => [reason, recorded.split(reason).length - 1]),
      ) as AbstainCounts,
      outputs,
      wire,
      eventKinds: new Set(events.map(e => e.kind)),
      detailOf,
      counter: name => counters[name] ?? 0,
      leftovers: lab.engine.leftovers(),
      report,
    }
  } finally {
    store.close()
  }
}

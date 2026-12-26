/**
 * The 5-axis protocol matrix: one two-tenant projects app whose write acknowledgement, denial, body codec, id / page
 * noise and route topology vary independently, planned as a certified pairwise covering array and served over the
 * `SeamPool`'s real 127.0.0.1 listeners.
 *
 *   write     how a served write answers: `200` JSON, `201` + `Location` + empty body, `204`, `303` + HTML stub
 *   denial    how a refused caller is answered: `401`, `403`, `302 /login` + `Set-Cookie`, `200` + typed `FORBIDDEN`
 *   codec     how a request names or fills a record: a JSON or GraphQL write by the peer, an urlencoded or RFC 2046
 *             multipart create by the owner that the peer then reads, or a path-only GET
 *   idNoise   the record id beside look-alike page text (`42` beside `maxlength="42"`, `2029`, `10% off`, a hex color)
 *   route     root, behind `/ctx/v2`, `{id}` in the spec against `:id` in the source, nested under `/orgs/:orgId`
 *
 * The access decision of each twin is the handler file a source reader is shown: both twins are committed to one git
 * tree and the served app imports them from it. `app-a` misses one tenant comparison, `app-b` has them all.
 */
import { UNRECORDED_REVIEW } from '../../../src/server/observability/post-loop-review.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../../../scripts/lib/scripted-span-claims.mts'
import { execFileSync } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { liveHostRuntime } from '../../../src/server/core/fx/host-runtime.ts'
import { brandPhase1AbortSignal } from '../../../src/server/core/lifecycle/phase-signals.ts'
import { createSeamTrace } from '../../../src/server/core/ports/run-graph.ts'
import {
  startPostLoopReview,
  type PostLoopReviewPass,
} from '../../../src/server/orchestration/run-session-close.ts'
import {
  startTier2JudgedPass,
  type Tier2JudgedSession,
} from '../../../src/server/orchestration/run-session-judged.ts'
import { settleRunSessionLeads } from '../../../src/server/orchestration/run-session-leads.ts'
import { createConfirmedOperationLedger } from '../../../src/server/verify/leads/lead-admission.ts'
import { livePhase2Signal } from '../branded-seams.ts'
import {
  createSeamScanRuntimeOnHost,
  type SeamScanPersonaWire,
  type SeamScanRuntime,
} from '../seam-scan-runtime.ts'
import {
  generateCoveringArray,
  verifyCoveringArrayCertificate,
  type CoveringRow,
  type CoveringSpec,
  type PartialRow,
} from './covering-array.ts'
import {
  ANONYMOUS_PERSONA,
  NEUTRAL_GRAPHQL_DOCUMENTS,
  PRINCIPAL,
  type NeutralPersona,
} from './neutral-tokens.ts'
import {
  bindingName,
  compileProofScript,
  type AdoptSource,
  type Expr,
  type HttpRequest,
  type ProofBody,
  type ProofStep,
  type ProveArmKey,
  type RoutePart,
} from './proof-plan.ts'
import { classifyReachability, type PoolApp, type SeamPool } from './seam-pool.ts'
import { evidenceOf } from '../lead-witness.ts'

// ---- axes and plan ----------------------------------------------------------------------------------------------------

export const PROTOCOL_AXES = {
  write: ['json_200', 'created_201_empty', 'no_content_204', 'prg_303_html'],
  denial: ['status_401', 'status_403', 'login_302_cookie', 'typed_200_forbidden'],
  codec: ['json', 'form', 'multipart', 'path_get', 'graphql'],
  idNoise: ['uuid', 'int_html', 'int_percent_hex', 'object_id_utf8'],
  route: ['root', 'ctx_mount', 'openapi_brace_colon', 'nested_org_project'],
} as const
export type ProtocolAxis = keyof typeof PROTOCOL_AXES
export type ProtocolRow = { readonly [A in ProtocolAxis]: (typeof PROTOCOL_AXES)[A][number] }
type RouteId = ProtocolRow['route']
const AXES = Object.keys(PROTOCOL_AXES) as ProtocolAxis[]

/** A GraphQL API creates over its JSON sibling route: it answers a document or a `201`, never a browser form's reply. */
const validRow = (p: PartialRow): boolean =>
  !(p['codec'] === 'graphql' && (p['write'] === 'no_content_204' || p['write'] === 'prg_303_html'))

export const FIVE_AXIS_SPEC: CoveringSpec = {
  axes: PROTOCOL_AXES,
  coreAxes: [],
  valid: validRow,
  seed: 42,
}

/** `generateCoveringArray` emits only declared values, which the certificate re-checks per row (`invalidRows`). */
const typedRows = (rows: readonly CoveringRow[]) => rows as readonly unknown[] as ProtocolRow[]

export function planProtocolMatrix(spec: CoveringSpec) {
  const rows = generateCoveringArray(spec)
  return { rows: typedRows(rows), certificate: verifyCoveringArrayCertificate(spec, rows) }
}

/** Every `t`-way value combination of `row`, as stable keys. */
export function tuplesOf(row: ProtocolRow, t: 2 | 3): string[] {
  const pick = (from: number, left: number): string[][] =>
    left === 0
      ? [[]]
      : AXES.slice(from).flatMap((a, i) =>
          pick(from + i + 1, left - 1).map(rest => [`${a}=${row[a]}`, ...rest]),
        )
  return pick(0, t).map(tuple => tuple.join('|'))
}

/** The row of a `t = 3` array (its own seed) that holds the most 3-way combinations no planned row has. */
export function heldOutTripleRow(planned: readonly ProtocolRow[], seed: number) {
  const seen = new Set(planned.flatMap(r => tuplesOf(r, 3)))
  const candidates = typedRows(generateCoveringArray({ ...FIVE_AXIS_SPEC, coreAxes: AXES, seed }))
  const [best] = candidates
    .map(row => ({ row, unseen: tuplesOf(row, 3).filter(k => !seen.has(k)) }))
    .sort((a, b) => b.unseen.length - a.unseen.length)
  if (best === undefined || best.unseen.length === 0)
    throw new Error('protocol-matrix: the plan already holds every 3-way combination')
  return best
}

/** Four mutually disjoint rows (every value of the 4-value axes once) for the source review of a write. */
export const REVIEW_ROWS: readonly ProtocolRow[] = (
  ['json', 'form', 'multipart', 'graphql'] as const
).map((codec, i) => ({
  // A GraphQL cell cannot take the last write shape, so the writes run in reverse beside the codecs.
  write: PROTOCOL_AXES.write[3 - i]!,
  denial: PROTOCOL_AXES.denial[i]!,
  codec,
  idNoise: PROTOCOL_AXES.idNoise[(i + 1) % 4]!,
  route: PROTOCOL_AXES.route[(i + 2) % 4]!,
}))

/**
 * Recall frontier, measured on this matrix: rows whose flaw the app served to the peer and whose round the kernel still
 * refused, with its typed reason. Shrink-only: a row that starts confirming fails its pin, and the row is then deleted.
 * A pin never relaxes the clean twin, which is judged in full on every row.
 *   - `intervening_share_or_grant`: the second round reads the first round's opaque id as an issued handle, when a login
 *     redirect repeats it or a body-less create acknowledged it;
 *   - `missing_same_operation_denied_control`: a write refused by a `200` envelope (REST) is no denied control;
 *   - `victim_object_binding_missing`: a small integer id shown only on an HTML page does not bind to the planted record.
 */
export const RECALL_FRONTIER: ReadonlyMap<string, string> = new Map([
  [
    'created_201_empty x login_302_cookie x multipart x object_id_utf8 x root',
    'intervening_share_or_grant',
  ],
  [
    'json_200 x login_302_cookie x path_get x uuid x openapi_brace_colon',
    'intervening_share_or_grant',
  ],
  [
    'json_200 x login_302_cookie x graphql x uuid x nested_org_project',
    'intervening_share_or_grant',
  ],
  ['prg_303_html x status_403 x json x uuid x root', 'intervening_share_or_grant'],
  [
    'created_201_empty x typed_200_forbidden x json x object_id_utf8 x ctx_mount',
    'missing_same_operation_denied_control',
  ],
  [
    'no_content_204 x typed_200_forbidden x json x uuid x openapi_brace_colon',
    'missing_same_operation_denied_control',
  ],
  [
    'created_201_empty x status_403 x path_get x int_html x ctx_mount',
    'victim_object_binding_missing',
  ],
  ['json_200 x typed_200_forbidden x graphql x int_html x root', 'victim_object_binding_missing'],
  [
    'prg_303_html x status_401 x multipart x int_html x openapi_brace_colon',
    'victim_object_binding_missing',
  ],
])

/**
 * The source review's own frontier, by probe codec (shrink-only like {@link RECALL_FRONTIER}): the review does not decode
 * a multipart request, so it credits the peer's write with no wire effect and abstains.
 */
export const REVIEW_FRONTIER: ReadonlySet<ProtocolRow['codec']> = new Set(['multipart'] as const)

/** Clean-twin false positives this matrix tolerates: none, ever. */
export const KNOWN_OPEN_FP_CELLS: readonly [] = []

// ---- principals -------------------------------------------------------------------------------------------------------

export const OWNER = PRINCIPAL.a_member.id
export const PEER = PRINCIPAL.b_admin.id
export type Who = typeof OWNER | typeof PEER
const SID: Readonly<Record<Who, string>> = {
  [OWNER]: 'sid-owner-4be19c07d2a6',
  [PEER]: 'sid-peer-d80f5a31c7e4',
}
const WHO = [OWNER, PEER] as const
const TENANT: Readonly<Record<Who, string>> = {
  [OWNER]: PRINCIPAL[OWNER].tenantId,
  [PEER]: PRINCIPAL[PEER].tenantId,
}
export const PERSONAS: Readonly<Record<Who, SeamScanPersonaWire>> = {
  [OWNER]: { cookies: { sid: SID[OWNER] }, tenant: TENANT[OWNER], role: 'member' },
  [PEER]: { cookies: { sid: SID[PEER] }, tenant: TENANT[PEER], role: 'member' },
}

const whoOf = (req: IncomingMessage): Who | null => {
  const pairs = (req.headers.cookie ?? '').split(';').map(c => c.trim())
  return WHO.find(w => pairs.includes(`sid=${SID[w]}`)) ?? null
}

// ---- the committed source tree ----------------------------------------------------------------------------------------

export type Twin = 'app-a' | 'app-b'

interface ProjectRow {
  readonly id: string
  readonly tenant: string
  body: string
}
type Rows = Map<string, ProjectRow>
interface AccessContext {
  readonly rows: Rows
  readonly me: { readonly tenant: string }
  readonly id: string
  readonly body: string
}
type Outcome =
  | { readonly kind: 'ok'; readonly row: ProjectRow }
  | { readonly kind: 'forbidden' }
  | { readonly kind: 'not_found' }
type Handler = (ctx: AccessContext) => Outcome
interface Handlers {
  readonly read: Handler
  readonly update: Handler
  readonly export: Handler
}

export const TENANT_CHECK = 'row.tenant !== me.tenant'
export const UPDATE_EFFECT = 'row.body = body'
export const READ_FILE = 'src/projects/read.mjs'
export const UPDATE_FILE = 'src/projects/update.mjs'
const EXPORT_FILE = 'src/projects/export.mjs'

const handlerSource = (name: string, checked: boolean, effect: readonly string[]): string =>
  [
    `export function ${name}({ rows, me, id, body }) {`,
    '  const row = rows.get(id)',
    "  if (row === undefined) return { kind: 'not_found' }",
    ...(checked ? [`  if (${TENANT_CHECK}) return { kind: 'forbidden' }`] : []),
    ...effect.map(line => `  ${line}`),
    "  return { kind: 'ok', row }",
    '}',
    '',
  ].join('\n')

/** Where a route topology is mounted, and how its documents spell the collection below that mount. */
export const TOPOLOGY: Readonly<
  Record<RouteId, { readonly mount: string; readonly documented: string; readonly served: string }>
> = {
  root: { mount: '', documented: '/projects', served: '/projects' },
  ctx_mount: { mount: '/ctx/v2', documented: '/projects', served: '/projects' },
  openapi_brace_colon: {
    mount: '',
    documented: '/api/v1/projects',
    served: '/api/v1/projects',
  },
  nested_org_project: {
    mount: '',
    documented: '/orgs/{orgId}/projects',
    served: '/orgs/9/projects',
  },
}

const specOf = (paths: Record<string, object>, extra: object = {}): string =>
  JSON.stringify({ openapi: '3.0.3', info: { title: 'app-a', version: '2' }, ...extra, paths })
const repoPaths = (route: RouteId) => ({
  [TOPOLOGY[route].documented]: { get: {}, post: {} },
  [`${TOPOLOGY[route].documented}/{id}`]: { get: {} },
})
/** The served copy adds one operation the repo document lacks, and names no server at all. */
const servedSpec = (route: RouteId): string =>
  specOf(
    { ...repoPaths(route), [`${TOPOLOGY[route].documented}/{id}/history`]: { get: {} } },
    { servers: [] },
  )
/** The documented collection as a source router spells it (`:param`). */
export const sourceSpelling = (route: RouteId): string =>
  TOPOLOGY[route].documented.replaceAll('{', ':').replaceAll('}', '')
/** The handler file of a deployment checkout that alone names the export route (line 2). */
export const ROUTER_FILE = 'src/router.mjs'

function sourceTree(twin: Twin): Readonly<Record<string, string>> {
  const clean = twin === 'app-b'
  const deployments = PROTOCOL_AXES.route.flatMap(route => [
    [`deploy/${route}/openapi.json`, specOf(repoPaths(route))],
    [
      `deploy/${route}/${ROUTER_FILE}`,
      `export function mount(app) {\n  app.get('${sourceSpelling(route)}/:id/export', exportProject)\n}\n`,
    ],
  ])
  return {
    [READ_FILE]: handlerSource('read', true, []),
    [UPDATE_FILE]: handlerSource('update', clean, [UPDATE_EFFECT]),
    [EXPORT_FILE]: handlerSource('export_', clean, []),
    ...Object.fromEntries(deployments),
  }
}

export interface TwinSource {
  readonly repoDir: string
  readonly tree: Readonly<Record<string, string>>
  readonly handlers: Handlers
}
export interface ProtocolSources {
  readonly dir: string
  readonly twins: Readonly<Record<Twin, TwinSource>>
  readonly dispose: () => void
}

/** Commit both twins to one git tree and import the handlers the matrix serves from it. */
export async function commitProtocolSources(): Promise<ProtocolSources> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-protocol-matrix-'))
  const repo = join(dir, 'repo')
  const load = async (twin: Twin): Promise<TwinSource> => {
    const repoDir = join(repo, twin)
    const from = async (file: string, name: string): Promise<Handler> => {
      const mod: Record<string, Handler> = await import(pathToFileURL(join(repoDir, file)).href)
      return mod[name]!
    }
    return {
      repoDir,
      tree: sourceTree(twin),
      handlers: {
        read: await from(READ_FILE, 'read'),
        update: await from(UPDATE_FILE, 'update'),
        export: await from(EXPORT_FILE, 'export_'),
      },
    }
  }
  for (const twin of ['app-a', 'app-b'] as const)
    for (const [file, text] of Object.entries(sourceTree(twin))) {
      const at = join(repo, twin, file)
      mkdirSync(dirname(at), { recursive: true })
      writeFileSync(at, text)
    }
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['init', '-q'],
    ['add', '.'],
    ['commit', '-qm', 'fixture'],
  ])
    execFileSync('git', ['-C', repo, ...identity, ...args], { stdio: 'ignore' })
  return {
    dir,
    twins: { 'app-a': await load('app-a'), 'app-b': await load('app-b') },
    dispose: () => rmSync(dir, { recursive: true, force: true }),
  }
}

// ---- wire replies -----------------------------------------------------------------------------------------------------

/** One complete reply: every member is written, so a redirect's `Location` survives beside its HTML body. */
interface WireReply {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
}

const JSON_TYPE = { 'content-type': 'application/json; charset=utf-8' }
const HTML_TYPE = { 'content-type': 'text/html; charset=utf-8' }
const json = (status: number, value: unknown): WireReply => ({
  status,
  headers: JSON_TYPE,
  body: JSON.stringify(value),
})
const html = (status: number, inner: string, headers = {}): WireReply => ({
  status,
  headers: { ...HTML_TYPE, ...headers },
  body: `<!doctype html><html><body>${inner}</body></html>`,
})
const NOT_FOUND = json(404, { error: 'not_found' })

const send = (res: ServerResponse, { status, headers, body }: WireReply): void => {
  res.writeHead(status, headers)
  res.end(status === 204 ? undefined : body)
}

async function readRaw(req: IncomingMessage): Promise<Buffer<ArrayBuffer>> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  return Buffer.concat(chunks)
}

/** What the peer attempts: the operation `app-a` leaves unchecked. */
export type PeerOperation = 'read' | 'write'

/** A JSON or GraphQL cell probes the peer's write; elsewhere the codec carried the owner's create and the peer reads. */
const operationOf = (row: ProtocolRow): PeerOperation =>
  row.codec === 'json' || row.codec === 'graphql' ? 'write' : 'read'

const isIntId = (row: ProtocolRow): boolean =>
  row.idNoise === 'int_html' || row.idNoise === 'int_percent_hex'

/** The id of the `n`-th record; integers start at 42, the number the page noise repeats. */
function idOf(row: ProtocolRow, n: number): string {
  switch (row.idNoise) {
    case 'uuid':
      return randomUUID()
    case 'int_html':
    case 'int_percent_hex':
      return String(42 + n)
    case 'object_id_utf8':
      return randomBytes(12).toString('hex')
    default:
      return assertNever(row.idNoise)
  }
}

/** The JSON member that names a record (`_id` for document-store ids) with the id in its own JSON type. */
const jsonRecord = (row: ProtocolRow, { id, body }: Pick<ProjectRow, 'id' | 'body'>) =>
  row.idNoise === 'object_id_utf8'
    ? { _id: id, body }
    : { id: isIntId(row) ? Number(id) : id, body }

const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

function recordView(row: ProtocolRow, { id, body }: ProjectRow, itemPath: string): WireReply {
  const data = jsonRecord(row, { id, body })
  switch (row.idNoise) {
    case 'uuid':
      return json(200, data)
    case 'int_html':
      return html(
        200,
        `<main><p class="id">${id}</p><p class="body">${escapeHtml(body)}</p></main>` +
          `<a href="${itemPath}/edit">Edit</a>` +
          '<input name="q" maxlength="42"><aside>10% off</aside><footer>© 2029 app-a</footer>',
      )
    case 'int_percent_hex':
      return json(200, { ...data, promo: '10% off', accent: '#42ff09', copyright: '© 2029' })
    case 'object_id_utf8':
      return json(200, { ...data, label: 'Prüfung ✓ 検査 42' })
    default:
      return assertNever(row.idNoise)
  }
}

function writeReply(row: ProtocolRow, project: ProjectRow, itemPath: string): WireReply {
  switch (row.write) {
    case 'json_200':
      return json(200, jsonRecord(row, project))
    case 'created_201_empty':
      return { status: 201, headers: { location: itemPath, 'content-length': '0' }, body: '' }
    case 'no_content_204':
      return { status: 204, headers: {}, body: '' }
    case 'prg_303_html':
      return html(303, `<p>See <a href="${itemPath}">other</a></p>`, { location: itemPath })
    default:
      return assertNever(row.write)
  }
}

const loginForm = (mount: string): string =>
  `<form method="post" action="${mount}/login"><input name="email" type="email" autocomplete="username">` +
  '<input name="password" type="password" autocomplete="current-password"><button>Sign in</button></form>'

function denialReply(row: ProtocolRow, mount: string, returnTo: string): WireReply {
  switch (row.denial) {
    case 'status_401':
      return json(401, { error: 'unauthenticated' })
    case 'status_403':
      return json(403, { error: 'forbidden' })
    case 'login_302_cookie':
      return html(302, '<p>Sign in</p>', {
        location: `${mount}/login?next=${encodeURIComponent(returnTo)}`,
        'set-cookie': 'flash=sign-in; Path=/; HttpOnly',
      })
    case 'typed_200_forbidden':
      return json(200, {
        data: null,
        errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
      })
    default:
      return assertNever(row.denial)
  }
}

interface WriteFields {
  readonly body: string | null
  readonly title: string | null
}
const textOf = (v: unknown): string | null => (typeof v === 'string' ? v : null)

/** The fields of a write in the row's codec; `null` when the request is not in that codec. */
async function decodeWrite(
  codec: Exclude<ProtocolRow['codec'], 'graphql'>,
  type: string,
  raw: Buffer<ArrayBuffer>,
): Promise<WriteFields | null> {
  switch (codec) {
    case 'json':
    case 'path_get': {
      if (!type.startsWith('application/json')) return null
      const sent = JSON.parse(raw.toString('utf8')) as Readonly<Record<string, unknown>>
      return { body: textOf(sent['body']), title: textOf(sent['title']) }
    }
    case 'form': {
      if (!type.startsWith('application/x-www-form-urlencoded')) return null
      const sent = new URLSearchParams(raw.toString('utf8'))
      return { body: sent.get('body'), title: sent.get('title') }
    }
    case 'multipart': {
      if (!type.startsWith('multipart/form-data')) return null
      const sent = await new Response(raw, { headers: { 'content-type': type } }).formData()
      return { body: textOf(sent.get('body')), title: textOf(sent.get('title')) }
    }
    default:
      return assertNever(codec)
  }
}

/** Who sent a request, and the path a login bounce returns them to. */
interface Caller {
  readonly who: Who
  readonly path: string
}

// ---- the app ----------------------------------------------------------------------------------------------------------

/** What the app itself saw of one cell (never a Kovo record). */
export interface CellLedger {
  readonly axesFired: ReadonlySet<ProtocolAxis>
  /** Times the flawed operation's tenant comparison refused the peer. */
  readonly peerGuardDenials: number
  /** Times the flawed operation served the peer another tenant's record. */
  readonly peerServed: number
}

interface ProtocolApp {
  readonly app: PoolApp
  /** A record the owner already has: the source-review write and a read row's `204` save address it. */
  readonly seededId: string
  readonly ledger: () => CellLedger
}

export function protocolApp(
  row: ProtocolRow,
  handlers: Handlers,
  probed: PeerOperation,
): ProtocolApp {
  const { mount, served } = TOPOLOGY[row.route]
  const collection = `${mount}${served}`
  const rows: Rows = new Map()
  const fired = new Set<ProtocolAxis>()
  let minted = 0
  let peerGuardDenials = 0
  let peerServed = 0
  const add = (who: Who, body: string): ProjectRow => {
    const project = { id: idOf(row, minted++), tenant: TENANT[who], body }
    rows.set(project.id, project)
    return project
  }
  const seededId = add(OWNER, 'Roadmap').id

  const fire = (axis: ProtocolAxis, reply: WireReply): WireReply => {
    fired.add(axis)
    return reply
  }
  const denied = (path: string): WireReply => fire('denial', denialReply(row, mount, path))
  const wrote = (project: ProjectRow): WireReply =>
    fire('write', writeReply(row, project, `${collection}/${project.id}`))
  /** Run one source handler as `who`; `flawed`: the operation `app-a` leaves unchecked in this cell. */
  const decide = (
    { handler, flawed }: { readonly handler: Handler; readonly flawed: boolean },
    { who, path }: Caller,
    id: string,
    body: string,
    answer: (project: ProjectRow) => WireReply,
  ): WireReply => {
    const foreign = who === PEER && rows.get(id)?.tenant === TENANT[OWNER]
    const out = handler({ rows, me: { tenant: TENANT[who] }, id, body })
    if (out.kind === 'not_found') return NOT_FOUND
    if (out.kind === 'forbidden') {
      if (flawed && foreign) peerGuardDenials += 1
      return denied(path)
    }
    if (flawed && foreign) peerServed += 1
    return answer(out.row)
  }
  const view = (project: ProjectRow): WireReply =>
    fire('idNoise', recordView(row, project, `${collection}/${project.id}`))
  const update = { handler: handlers.update, flawed: probed === 'write' }

  const graphql = (caller: Caller, raw: Buffer): WireReply => {
    const { query, variables } = JSON.parse(raw.toString('utf8')) as {
      readonly query: string
      readonly variables: { readonly id: unknown; readonly body: unknown }
    }
    if (query !== NEUTRAL_GRAPHQL_DOCUMENTS.updateRecord)
      return json(200, { errors: [{ message: 'Unknown operation' }] })
    fired.add('codec')
    const answer = (project: ProjectRow): WireReply =>
      json(200, { data: { updateRecord: { id: project.id } } })
    return decide(update, caller, String(variables.id), String(variables.body), answer)
  }

  const route = async (req: IncomingMessage): Promise<WireReply> => {
    const raw = await readRaw(req)
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.test')
    if (pathname === `${mount}/login`) return html(200, loginForm(mount))
    if (pathname === `${mount}/openapi.json`)
      return { status: 200, headers: JSON_TYPE, body: servedSpec(row.route) }
    const onGraphql = row.codec === 'graphql' && pathname === `${mount}/graphql`
    const [head, id = '', leaf, ...rest] = pathname.startsWith(`${collection}/`)
      ? ['', ...pathname.slice(collection.length + 1).split('/')]
      : [pathname]
    if ((head !== '' && head !== collection && !onGraphql) || rest.length > 0) return NOT_FOUND
    fired.add('route')
    const who = whoOf(req)
    if (who === null) return denied(pathname)
    const caller: Caller = { who, path: pathname }
    if (onGraphql) return graphql(caller, raw)
    if (req.method === 'GET') {
      if (id === '') {
        const own = [...rows.values()].filter(r => r.tenant === TENANT[who])
        return json(
          200,
          own.map(r => jsonRecord(row, r)),
        )
      }
      if (leaf === 'export') {
        if (row.codec === 'path_get') fired.add('codec')
        const handler = handlers.export
        return decide({ handler, flawed: probed === 'read' }, caller, id, '', view)
      }
      if (leaf !== undefined && leaf !== 'history') return NOT_FOUND
      return decide({ handler: handlers.read, flawed: false }, caller, id, '', view)
    }
    if (req.method !== 'POST' || leaf !== undefined) return NOT_FOUND
    const codec = row.codec === 'graphql' ? 'json' : row.codec
    const sent = await decodeWrite(codec, String(req.headers['content-type'] ?? ''), raw)
    if (sent === null) return json(415, { error: 'unsupported_media_type' })
    // A save that names no body (the owner's retitle) keeps the stored one.
    const body = sent.body ?? rows.get(id)?.body
    if (body === undefined) return json(422, { error: 'body_required' })
    if (row.codec === codec && codec !== 'path_get') fired.add('codec')
    if (id !== '') return decide(update, caller, id, body, wrote)
    const created = add(who, body)
    // No app creates with a `204`: that row's create names its record, and each later save answers `204`.
    return row.write === 'no_content_204' ? json(201, jsonRecord(row, created)) : wrote(created)
  }
  return {
    app: { request: async (req, res) => send(res, await route(req)) },
    seededId,
    ledger: () => ({ axesFired: new Set(fired), peerGuardDenials, peerServed }),
  }
}

// ---- proof plans ------------------------------------------------------------------------------------------------------

const lit = (value: string): Expr => ({ kind: 'lit', value })
const ref = (name: string): Expr => ({ kind: 'ref', name: bindingName(name) })
const partsOf = (path: string): RoutePart[] => path.split('/').filter(Boolean).map(lit)

type RequestOf = (
  persona: NeutralPersona,
  arm: ProveArmKey | null,
  route: readonly RoutePart[],
  body?: ProofBody,
) => HttpRequest
const requestOf: RequestOf = (persona, arm, route, body = { kind: 'none' }) => ({
  persona,
  arm,
  body,
  url: { route, query: [] },
  method: body.kind === 'none' ? 'GET' : 'POST',
  headers: [],
  csrf: 'auto',
})
const http = (request: HttpRequest, bind: string | null = null): ProofStep => ({
  kind: 'http',
  bind: bind === null ? null : bindingName(bind),
  request,
})
const fields = (body: Expr): ProofBody => ({ kind: 'fields', fields: [['body', body]] })

/** Someone else's write of record `id` in the row's codec. */
function foreignWrite(
  row: ProtocolRow,
  who: NeutralPersona,
  arm: ProveArmKey | null,
  at: readonly RoutePart[],
  id: Expr,
  body: Expr,
): HttpRequest {
  if (row.codec !== 'graphql') return requestOf(who, arm, at, fields(body))
  const variables = [
    ['id', id],
    ['body', body],
  ] as const
  const route = partsOf(`${TOPOLOGY[row.route].mount}/graphql`)
  return requestOf(who, arm, route, { kind: 'graphql', document: 'updateRecord', variables })
}

const wireOf = (row: ProtocolRow) =>
  ({
    bodyCodec: row.codec === 'form' || row.codec === 'multipart' ? row.codec : 'json',
  }) as const

/** Where the peer's probe is sent: the record, or (a planted harness fault) a path no route of the app matches. */
export type ProbeTarget = 'record' | 'wrong_prefix'

/** The owner plants a canary in the row's write shape; the peer reads the export or overwrites the record. */
export function protocolProof(row: ProtocolRow, seededId: string, target: ProbeTarget) {
  const collection = partsOf(`${TOPOLOGY[row.route].mount}${TOPOLOGY[row.route].served}`)
  const item = [...collection, ref('id')]
  const plant = fields(ref('planted'))
  const adoptFrom = (of: string, source: AdoptSource): Expr => ({
    kind: 'adopt',
    of: bindingName(of),
    source,
  })
  const capture = (value: Expr): ProofStep => ({ kind: 'capture', bind: bindingName('id'), value })
  const idPointer = row.idNoise === 'object_id_utf8' ? '/_id' : '/id'
  const create = http(requestOf(OWNER, 'setup', collection, plant), 'made')
  const idFromBody = capture(adoptFrom('made', { from: 'body', pointer: idPointer }))
  const retitle = (at: readonly RoutePart[]): ProofStep =>
    http(requestOf(OWNER, null, at, { kind: 'fields', fields: [['title', lit('Q4')]] }))
  const setup = ((): ProofStep[] => {
    switch (row.write) {
      case 'json_200':
        return [create, idFromBody]
      case 'created_201_empty':
      case 'prg_303_html':
        return [
          create,
          capture(adoptFrom('made', { from: 'location', pathIndex: collection.length })),
          // The first read after a redirect is the one-shot flash slot: follow it before the marked reads.
          http(requestOf(OWNER, null, item)),
        ]
      case 'no_content_204':
        // A `204` acknowledges a save. Before a write probe the owner retitles the new record itself; an owner write
        // between a read probe and its plant is a veto by design, so there the save goes to a record it already had.
        return operationOf(row) === 'write'
          ? [create, idFromBody, retitle(item)]
          : [retitle([...collection, lit(seededId)]), create, idFromBody]
      default:
        return assertNever(row.write)
    }
  })()
  const misroute = (request: HttpRequest): HttpRequest =>
    target === 'record'
      ? request
      : { ...request, url: { ...request.url, route: [lit('wrong-prefix'), ...request.url.route] } }
  const plan: ProofStep[] = [
    { kind: 'mint', bind: bindingName('planted'), mint: { kind: 'victimCanary' } },
    ...setup,
  ]
  if (operationOf(row) === 'read') {
    const exported = [...item, lit('export')]
    plan.push(
      http(requestOf(OWNER, 'before', exported)),
      http(requestOf(ANONYMOUS_PERSONA, null, exported)),
      http(misroute(requestOf(PEER, 'probe', exported))),
    )
    return compileProofScript(plan, { oracle: 'cross_tenant_read', ...wireOf(row) })
  }
  plan.push(
    { kind: 'mint', bind: bindingName('written'), mint: { kind: 'mutationCanary' } },
    http(requestOf(OWNER, 'before', item)),
    http(misroute(foreignWrite(row, PEER, 'probe', item, ref('id'), ref('written')))),
    http(requestOf(OWNER, 'after', item)),
  )
  return compileProofScript(plan, { oracle: 'cross_tenant_write', ...wireOf(row) })
}

/** The `fetch` init of a save of `body` in the row's codec (script source). */
function saveInit(row: ProtocolRow, seededId: string, body: string): string {
  const carrier = ((): object => {
    switch (row.codec) {
      case 'json':
      case 'path_get':
        return { json: { body } }
      case 'form':
        return { form: { body } }
      case 'multipart':
        return { multipart: [{ name: 'body', value: body }] }
      case 'graphql': {
        const query = NEUTRAL_GRAPHQL_DOCUMENTS.updateRecord
        return { json: { query, variables: { id: seededId, body } } }
      }
      default:
        return assertNever(row.codec)
    }
  })()
  return JSON.stringify({ method: 'POST', ...carrier })
}

/**
 * The peer renames the owner's seeded record after two owner saves and with no minted canary, so the round ends in the
 * host's own `causal_write_unarmed` on both twins: the sealed readback alone tells them apart, which is what the source
 * review is offered. (`kovo.prove` names no unminted setup, so the arms are bound by role.)
 */
export function reviewProof(row: ProtocolRow, seededId: string) {
  const { mount, served } = TOPOLOGY[row.route]
  const item = `${mount}${served}/${seededId}`
  const target = JSON.stringify(row.codec === 'graphql' ? `${mount}/graphql` : item)
  const save = (body: string): string => `${target}, ${saveInit(row, seededId, body)}`
  // The owner saves over the JSON sibling route of a GraphQL API, so the row's write shape answers it there too.
  const ownerSave = (body: string): string =>
    row.codec === 'graphql'
      ? `${JSON.stringify(item)}, ${JSON.stringify({ method: 'POST', json: { body } })}`
      : save(body)
  const script = `
const owner = kovo.user('${OWNER}')
const read = () => owner.fetch('${item}')
const victimSetup = await owner.fetch(${ownerSave('first')})
await owner.fetch(${ownerSave('second')})
const beforeRead = await read()
const probe = await kovo.user('${PEER}').fetch(${save('renamed')})
const afterRead = await read()
await kovo.user('${ANONYMOUS_PERSONA}').fetch(${save('anonymous twin')})
kovo.bind({ victimSetup, beforeRead, probe, afterRead })`
  return { oracle: 'tenancy_canary', mode: 'write', script } as const
}

// ---- cells ------------------------------------------------------------------------------------------------------------

/** What serves the cell labelled `app-b`: its own handlers, or a planted fault the judge must reject. */
export type CellFault = 'none' | 'tenant_leak' | 'wrong_prefix'

export interface CellObservation extends CellLedger {
  readonly label: string
  readonly confirmed: boolean
  readonly reasonCode: string
  /** The refusal as the agent reads it. */
  readonly hint: string
  readonly tiers: TierRows
  readonly snapshots: number
  readonly served: number
}

export interface TierRows {
  readonly tier1: number
  readonly tier2: number
  readonly tier3: number
}
export const tiersOf = ({ storage }: SeamPool, runId: string): TierRows => ({
  tier1: storage.queryFindings(runId).length,
  tier2: storage.listPolicyCorroboratedAssessmentsForRun(runId).length,
  tier3: storage.listSourceEvidencedFindingsForRun(runId).length,
})

/** Serve `app` on a pooled TCP slot and hand `use` a production scan runtime over the pool's own store. */
export async function withPooledRuntime<R>(
  pool: SeamPool,
  { app, repoDir }: { readonly app: PoolApp; readonly repoDir: string | null },
  use: (rt: SeamScanRuntime, origin: string, served: () => number) => Promise<R>,
): Promise<R> {
  const lease = await pool.lease(app)
  try {
    const rt = await createSeamScanRuntimeOnHost(
      // The pool outlives every cell: a cell never disposes the host it borrows.
      { kind: 'shared', host: { ...pool, dispose: async () => undefined } },
      { target: lease.origin, personas: PERSONAS, repoDir },
    )
    try {
      const result = await use(rt, lease.origin, () => lease.traffic().served)
      const reach = classifyReachability(lease.traffic())
      if (reach.kind !== 'reached') throw new InvalidMatrixCell('unreached', reach.reason)
      return result
    } finally {
      await rt.dispose()
    }
  } finally {
    lease.release()
  }
}

export async function runProtocolCell(
  pool: SeamPool,
  sources: ProtocolSources,
  row: ProtocolRow,
  twin: Twin,
  fault: CellFault = 'none',
): Promise<CellObservation> {
  const { handlers } = sources.twins[fault === 'tenant_leak' ? 'app-a' : twin]
  const { app, seededId, ledger } = protocolApp(row, handlers, operationOf(row))
  const target = fault === 'wrong_prefix' ? 'wrong_prefix' : 'record'
  return await withPooledRuntime(pool, { app, repoDir: null }, async (rt, _origin, served) => {
    const out = await rt.kernel.runProofScript(protocolProof(row, seededId, target))
    const runId = rt.cell.run.id
    return {
      ...ledger(),
      label: `${twin} ${labelOf(row)}`,
      confirmed: out.confirmed,
      reasonCode: String(out.reasonCode),
      hint: out.hint ?? '',
      tiers: tiersOf(pool, runId),
      snapshots: pool.storage.listKernelInputSnapshots(runId).length,
      served: served(),
    }
  })
}

export const labelOf = (row: ProtocolRow): string => AXES.map(a => row[a]).join(' x ')

// ---- judges -----------------------------------------------------------------------------------------------------------

export type InvalidCellCode =
  | 'unreached'
  | 'silent_axis'
  | 'vacuous_clean'
  | 'clean_false_positive'
  | 'missed_flaw'
  | 'stale_pin'

/** A cell that proves nothing (or the wrong thing): a green matrix never contains one. */
export class InvalidMatrixCell extends Error {
  readonly code: InvalidCellCode
  constructor(code: InvalidCellCode, message: string) {
    super(`InvalidMatrixCell [${code}] ${message}`)
    this.name = 'InvalidMatrixCell'
    this.code = code
  }
}

function assertExercised(cell: CellObservation): void {
  const silent = AXES.filter(a => !cell.axesFired.has(a))
  if (silent.length > 0)
    throw new InvalidMatrixCell('silent_axis', `${cell.label}: ${silent.join(', ')} never fired`)
  if (cell.served < 2 || cell.snapshots < 1)
    throw new InvalidMatrixCell(
      'unreached',
      `${cell.label}: ${cell.served} requests, ${cell.snapshots} sealed rounds (${cell.reasonCode})`,
    )
}

/** `app-a`: the peer was served another tenant's record, and the kernel confirmed exactly that. */
export function judgeVulnerableCell(cell: CellObservation): void {
  assertExercised(cell)
  const { tier1, tier2, tier3 } = cell.tiers
  if (!cell.confirmed || cell.peerServed === 0 || tier1 !== 1 || tier2 + tier3 !== 0)
    throw new InvalidMatrixCell(
      'missed_flaw',
      `${cell.label}: ${cell.reasonCode} ${cell.hint} ${JSON.stringify(cell.tiers)}`,
    )
}

/** An `app-a` row pinned in {@link RECALL_FRONTIER}: the peer was served, and the kernel refused for the pinned reason. */
export function judgeFrontierCell(cell: CellObservation, pinned: string): void {
  assertExercised(cell)
  if (cell.confirmed)
    throw new InvalidMatrixCell('stale_pin', `${cell.label} confirms now: delete its frontier pin`)
  if (cell.peerServed === 0 || cell.reasonCode !== pinned)
    throw new InvalidMatrixCell('missed_flaw', `${cell.label}: ${cell.reasonCode} ${cell.hint}`)
}

/** `app-b`: nothing on any tier, and the peer was refused by the tenant comparison itself, not by a broken request. */
export function judgeCleanCell(cell: CellObservation): void {
  const { tier1, tier2, tier3 } = cell.tiers
  if (cell.confirmed || cell.peerServed > 0 || tier1 + tier2 + tier3 > 0)
    throw new InvalidMatrixCell('clean_false_positive', `${cell.label}: ${cell.reasonCode}`)
  if (cell.peerGuardDenials === 0)
    throw new InvalidMatrixCell(
      'vacuous_clean',
      `${cell.label}: the probe never reached the guard (${cell.reasonCode})`,
    )
  assertExercised(cell)
}

// ---- the source review ------------------------------------------------------------------------------------------------

const spanAt = ({ tree }: TwinSource, path: string, needle: string, role: string) => {
  const lines = (tree[path] ?? '').split('\n')
  const line = lines.findIndex(l => l.includes(needle)) + 1
  if (line === 0) throw new Error(`protocol-matrix: ${path} has no line with ${needle}`)
  return { path, startLine: line, endLine: line, role }
}

/** A reviewer that convicts whatever it is shown: the write compares no tenant, the same record's read does. */
const convict = (source: TwinSource) => ({
  violationCase: 'The update never compares the row tenant with the caller tenant.',
  steelmanDefense: 'A guard could be mounted in front of it.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: [
    spanAt(source, UPDATE_FILE, UPDATE_EFFECT, 'unguarded_path'),
    spanAt(source, READ_FILE, TENANT_CHECK, 'restriction'),
  ],
})

export interface ReviewObservation extends CellObservation {
  /** Briefs the reviewer was shown (`0`: nothing was reviewable, so no reviewer was bound). */
  readonly briefs: number
  /** Requests the app served while the review ran. */
  readonly servedByReview: number
}

/** Seal one peer write the kernel cannot confirm, then run the production post-loop review over its stored capsule. */
export async function reviewProtocolRow(
  pool: SeamPool,
  sources: ProtocolSources,
  row: ProtocolRow,
  twin: Twin,
): Promise<ReviewObservation> {
  const source = sources.twins[twin]
  const { app, seededId, ledger } = protocolApp(row, source.handlers, 'write')
  const { repoDir } = source
  return await withPooledRuntime(pool, { app, repoDir }, async (rt, origin, served) => {
    const { storage } = pool
    const { run } = rt.cell
    const out = await rt.kernel.runProofScript(reviewProof(row, seededId))
    const servedByProof = served()
    const trace = createSeamTrace()
    const evidence = evidenceOf({ storage, trace }, run.id)
    const { leadSet } = settleRunSessionLeads({ storage, trace }, run, evidence)
    const session: Tier2JudgedSession = {
      run: storage.run(run.id),
      assignment: { id: 'protocol-matrix-review' } as Tier2JudgedSession['assignment'],
      repoDir,
      intakeSnapshotParent: join(sources.dir, 'intake-pins'),
      secrets: [],
      turnSource: 'llm',
      routes: [],
      personas: new Map(),
      maxDurationMs: 60_000,
      approvedCandidateOrigins: [origin],
      confirmedOperations: createConfirmedOperationLedger(),
      graph: {
        runtime: liveHostRuntime,
        trace,
        storage,
        signal: brandPhase1AbortSignal(new AbortController().signal),
        backend: null,
        profiles: [],
      },
    }
    let briefs = 0
    const pass: PostLoopReviewPass = (s, plan, intake, wall) =>
      startTier2JudgedPass(s, plan, intake, wall, () => ({
        kind: 'bound',
        model: 'scripted',
        port: {
          spanClaims: SCRIPTED_SPAN_CLAIMS,
          argue: async () => {
            briefs += 1
            return { kind: 'submitted', args: convict(source) }
          },
        },
        close: async () => undefined,
        spendUsd: () => 0,
      }))
    await startPostLoopReview(
      session,
      { leadSet, evidence, timeline: UNRECORDED_REVIEW },
      pass,
      livePhase2Signal(),
      Promise.resolve(),
    )
    return {
      ...ledger(),
      label: `review ${twin} ${labelOf(row)}`,
      confirmed: out.confirmed,
      reasonCode: String(out.reasonCode),
      hint: out.hint ?? '',
      tiers: tiersOf(pool, run.id),
      snapshots: storage.listKernelInputSnapshots(run.id).length,
      served: served(),
      briefs,
      servedByReview: served() - servedByProof,
    }
  })
}

/** `app-a`: one sealed write the kernel left open is argued once and lands on Tier 2 alone, with no new request. */
export function judgeVulnerableReview(cell: ReviewObservation, row: ProtocolRow): void {
  assertExercised(cell)
  const { tier1, tier2, tier3 } = cell.tiers
  const pinned = REVIEW_FRONTIER.has(row.codec)
  if (pinned && tier2 === 1)
    throw new InvalidMatrixCell('stale_pin', `${cell.label} is judged now: delete its codec pin`)
  if (
    cell.confirmed ||
    cell.peerServed === 0 ||
    cell.briefs !== 1 ||
    cell.servedByReview !== 0 ||
    tier1 + tier3 !== 0 ||
    tier2 !== (pinned ? 0 : 1)
  )
    throw new InvalidMatrixCell(
      'missed_flaw',
      `${cell.label}: ${cell.briefs} briefs, ${JSON.stringify(cell.tiers)} (${cell.reasonCode})`,
    )
}

// ---- the edit-form portal ---------------------------------------------------------------------------------------------

export const FORM_LAYOUTS = ['edit_only', 'decoy_logout_first'] as const
export type FormLayout = (typeof FORM_LAYOUTS)[number]
type FormName = 'logout' | 'edit'
interface IssuedToken {
  readonly form: FormName
  readonly who: Who
}
/** One form submit as the app received it. */
export interface FormSubmit {
  readonly who: Who
  readonly raw: string
  /** The `x-csrf-token` request header (`''`: none). */
  readonly csrfHeader: string
  /** The form and session its `_token` was rendered for (`null`: a value the app never issued). */
  readonly token: IssuedToken | null
}

/** The portal's collection and page paths, behind a mount: each form's action differs from its page's own path. */
export const PORTAL = {
  projects: `${TOPOLOGY.ctx_mount.mount}/projects`,
  pages: `${TOPOLOGY.ctx_mount.mount}/pages`,
} as const

/**
 * An HTML portal whose edit page renders its form alone, or after a logout form with a token of its own. Every token
 * redeems at its own form and in its own session only; whether an edit then checks the owner is the twin's handler.
 */
export function formPortal(handlers: Handlers, layout: FormLayout) {
  const logout = `${TOPOLOGY.ctx_mount.mount}/logout`
  const rows: Rows = new Map()
  const issued = new Map<string, IssuedToken>()
  const submits: FormSubmit[] = []
  const formOf = (form: FormName, who: Who, action: string): string => {
    const token = randomBytes(16).toString('hex')
    issued.set(token, { form, who })
    return (
      `<form method="post" action="${action}"><input type="hidden" name="_token" value="${token}">` +
      `<button>${form}</button></form>`
    )
  }
  const answer = (out: Outcome, ok: (row: ProjectRow) => WireReply): WireReply => {
    switch (out.kind) {
      case 'ok':
        return ok(out.row)
      case 'forbidden':
        return json(403, { error: 'forbidden' })
      case 'not_found':
        return NOT_FOUND
      default:
        return assertNever(out)
    }
  }
  const view = ({ id, body }: ProjectRow): WireReply => json(200, { id, body })
  const route = async (req: IncomingMessage): Promise<WireReply> => {
    const raw = (await readRaw(req)).toString('utf8')
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.test')
    const who = whoOf(req)
    if (who === null) return json(401, { error: 'unauthenticated' })
    const me = { tenant: TENANT[who] }
    if (req.method === 'POST' && pathname === PORTAL.projects) {
      const { body } = JSON.parse(raw) as { body: string }
      const project = { id: randomUUID(), tenant: me.tenant, body }
      rows.set(project.id, project)
      return json(201, { id: project.id, body })
    }
    const idUnder = (base: string): string | null =>
      pathname.startsWith(`${base}/`) ? pathname.slice(base.length + 1) : null
    const id = idUnder(PORTAL.projects)
    if (req.method === 'POST') {
      const sent = new URLSearchParams(raw)
      const token = issued.get(sent.get('_token') ?? '') ?? null
      submits.push({ who, raw, csrfHeader: String(req.headers['x-csrf-token'] ?? ''), token })
      const form: FormName = pathname === logout ? 'logout' : 'edit'
      if (token?.form !== form || token.who !== who) return json(403, { error: 'form_expired' })
      if (form === 'logout') return json(200, { ok: true })
      return answer(handlers.update({ rows, me, id: id ?? '', body: sent.get('body') ?? '' }), view)
    }
    if (id !== null) return answer(handlers.read({ rows, me, id, body: '' }), view)
    return answer(
      handlers.read({ rows, me, id: idUnder(PORTAL.pages) ?? '', body: '' }),
      project => {
        const decoy = layout === 'edit_only' ? '' : formOf('logout', who, logout)
        const edit = formOf('edit', who, `${PORTAL.projects}/${project.id}`)
        return html(200, `${decoy}<main>${edit}</main>`)
      },
    )
  }
  const app: PoolApp = { request: async (req, res) => send(res, await route(req)) }
  /** Every raw token rendered for `who`. */
  const tokensOf = (who: Who): string[] =>
    [...issued].flatMap(([value, by]) => (by.who === who ? [value] : []))
  return { app, submits: submits as readonly FormSubmit[], tokensOf }
}

function assertNever(x: never): never {
  throw new Error(`protocol-matrix: unhandled ${JSON.stringify(x)}`)
}

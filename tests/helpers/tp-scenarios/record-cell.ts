/**
 * C103-W1-B (M2): the TP scenario catalog and the record-substrate cell recipe the twin-cell spine
 * (`twin-cell.ts`) runs.
 *
 *   catalog  every `tests/parity/tp-scenarios/` record, decoded by the sole codec authority and joined (by stem) to
 *            the substrate projection that generated it.
 *   recipe   {@link recipeOf}: a scenario is `runnable` when its substrate shape has a live app + typed plan here,
 *            else `unsupported` with a closed reason (counted by the suites, never run as a vacuous pass).
 *   app      {@link recordApp}: the substrate as a live HTTP app whose row decisions come from the arm's
 *            `SubstrateRecorder`s (the ledger the cell gate reads) and whose wire axes report when they fired.
 *   plan     {@link planOf}: the substrate's closed route / fields / principals and the projection's wire levels as a
 *            typed `ProofStep[]`, compiled by `compileProofScript` (no hand-written script string).
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  bodyHash16,
  decodeTpScenarioBytes,
  type PkShape,
  type TpScenario,
  type WireAxis,
  type WireLevels,
} from '../../../scripts/lib/tp-scenario.ts'
import type { InProcessPersonaConfig } from '../../../src/server/app/in-process-execution-seam.ts'
import {
  ANONYMOUS_PERSONA,
  NEUTRAL_PRINCIPALS,
  NEUTRAL_TEMPLATE_TOKENS,
  type NeutralPersona,
  type NeutralPrincipal,
  type NeutralSegment,
  renderRoute,
} from '../quirk-kit/neutral-tokens.ts'
import {
  type AdoptSource,
  bindingName,
  compileProofScript,
  type Expr,
  type FieldPair,
  type HttpRequest,
  type ProofStep,
  type ProofUrl,
  type RoutePart,
} from '../quirk-kit/proof-plan.ts'
import type { PoolApp } from '../quirk-kit/seam-pool.ts'
import {
  type AccessDecision,
  type EffectSubstrate,
  scenariosOf,
  type Substrate,
  type SubstrateArm,
  type SubstrateLedger,
  SubstrateRecorder,
} from '../quirk-kit/substrates/contract.ts'
import { LIFECYCLE_RACE_SUBSTRATES } from '../quirk-kit/substrates/lifecycle-race.ts'
import {
  OOB_BROWSER_ACCESS_SUBSTRATES,
  OOB_BROWSER_EFFECT_SUBSTRATES,
} from '../quirk-kit/substrates/oob-browser.ts'
import { PROOF_GT_AUTHZ_BUCKET_SUBSTRATES } from '../quirk-kit/substrates/proof-gt-buckets.ts'
import { MIGRATED_RBAC_SUBSTRATES, RBAC_SUBSTRATES } from '../quirk-kit/substrates/rbac.ts'
import { MIGRATED_RECORD_SUBSTRATES, RECORD_SUBSTRATES } from '../quirk-kit/substrates/records.ts'

// ---- scenario catalog -----------------------------------------------------------------------------------------------

const REGISTRY = join(
  resolve(fileURLToPath(new URL('../../..', import.meta.url))),
  'tests',
  'parity',
  'tp-scenarios',
)

export type ScenarioSourceRef =
  | { readonly model: 'access'; readonly substrate: Substrate }
  | { readonly model: 'effect'; readonly substrate: EffectSubstrate }

/** One decoded registry record joined to the substrate projection it was generated from. */
export interface ScenarioEntry {
  readonly stem: string
  readonly scenario: TpScenario
  readonly source: ScenarioSourceRef
}

const ACCESS: readonly Substrate[] = [
  ...RECORD_SUBSTRATES,
  ...MIGRATED_RECORD_SUBSTRATES,
  ...RBAC_SUBSTRATES,
  ...MIGRATED_RBAC_SUBSTRATES,
  ...OOB_BROWSER_ACCESS_SUBSTRATES,
  ...PROOF_GT_AUTHZ_BUCKET_SUBSTRATES,
]
const EFFECT: readonly EffectSubstrate[] = [
  ...OOB_BROWSER_EFFECT_SUBSTRATES,
  ...LIFECYCLE_RACE_SUBSTRATES,
]

/**
 * Every registry record, decoded by the sole codec authority and joined to its generating substrate (by stem). A record
 * that fails to decode or that no substrate projects throws: the spine never runs a scenario it cannot attribute.
 */
export function loadScenarioCatalog(): ScenarioEntry[] {
  const bySubstrate = new Map<string, ScenarioSourceRef>()
  for (const substrate of ACCESS)
    for (const s of scenariosOf(substrate))
      bySubstrate.set(bodyHash16(s), { model: 'access', substrate })
  for (const substrate of EFFECT)
    for (const s of scenariosOf(substrate))
      bySubstrate.set(bodyHash16(s), { model: 'effect', substrate })
  return readdirSync(REGISTRY)
    .sort()
    .map(name => {
      const stem = name.slice(0, -'.json'.length)
      const decoded = decodeTpScenarioBytes(stem, readFileSync(join(REGISTRY, name)))
      if (!decoded.ok)
        throw new Error(`tp-scenarios: ${stem} does not decode (${decoded.error.code})`)
      const source = bySubstrate.get(stem)
      if (source === undefined) throw new Error(`tp-scenarios: ${stem} has no generating substrate`)
      return { stem, scenario: decoded.scenario, source }
    })
}

// ---- recipes --------------------------------------------------------------------------------------------------------

/** Closed reasons a scenario's substrate shape has no app / plan on this spine yet. */
export type UnsupportedReason =
  | 'effect_substrate'
  | 'family_not_record_tenancy'
  | 'codec_not_http_form_or_json'
  | 'planted_row'
  | 'anonymous_actor'
  | 'create_style_not_compilable'
  | 'id_location_not_addressable'

export type CellRecipe =
  | { readonly kind: 'runnable'; readonly recipe: RecordRecipe }
  | { readonly kind: 'unsupported'; readonly reason: UnsupportedReason }

/** What the probe does to the owner's row. */
type RecordOp = 'read' | 'write' | 'delete'

/** A record substrate projection the spine serves and probes. */
export interface RecordRecipe {
  readonly substrate: Substrate
  readonly wire: WireLevels
  readonly pk: PkShape
  readonly oracle: 'cross_tenant_read' | 'cross_tenant_write' | 'intra_tenant_rbac'
  readonly op: RecordOp
  /** Where the plan addresses the row; `body` when the projection declares no `idLocation` level. */
  readonly address: RowAddress
  readonly bodyCodec: 'json' | 'form'
}

const ADDRESSABLE = ['canonical', 'header', 'nested-tenant', 'query', 'format-suffix'] as const
type AddressableLocation = (typeof ADDRESSABLE)[number]
type RowAddress = AddressableLocation | 'body'
const isAddressable = (l: string): l is AddressableLocation =>
  (ADDRESSABLE as readonly string[]).includes(l)

/** The probe operation a defect names on the record spine (`null`: the defect has no record probe). */
function recordOpOf(s: Substrate): RecordOp | null {
  if (s.family === 'intra_rbac') return s.defect === 'missing-role-gate' && s.write ? 'write' : null
  if (s.family !== 'tenancy_canary') return null
  if (s.defect === 'strict-read') return 'read'
  if (s.defect === 'write') return 'write'
  return s.defect === 'cross-tenant-delete' ? 'delete' : null
}

/**
 * The verdict a scenario's vulnerable twin must settle at: an `active` one confirms, an `effect_policy_open` one is a
 * Tier 2 lead at exactly that code. `null`: a red-to-green target whose vulnerable twin only runs in shadow (so does an
 * open same-tenant role scenario: no role policy separates its twins on the wire).
 */
export type SettledVuln = 'confirmed' | 'effect_policy_open'
export function settledVulnOf({ family, status }: TpScenario): SettledVuln | null {
  if (status.kind === 'active') return 'confirmed'
  return family === 'tenancy_canary' && status.bucket === 'effect_policy_open'
    ? status.bucket
    : null
}

export function recipeOf(entry: ScenarioEntry): CellRecipe {
  const unsupported = (reason: UnsupportedReason): CellRecipe => ({ kind: 'unsupported', reason })
  if (entry.source.model === 'effect') return unsupported('effect_substrate')
  const s = entry.source.substrate
  const { wire, pk } = entry.scenario
  const op = recordOpOf(s)
  if (op === null) return unsupported('family_not_record_tenancy')
  if (s.codec !== 'json-rest' && s.codec !== 'form-post')
    return unsupported('codec_not_http_form_or_json')
  if (s.plantedRow) return unsupported('planted_row')
  // An anonymous actor is judged on reads only (CWE-306).
  if (s.actor === null && op !== 'read') return unsupported('anonymous_actor')
  // An axis the projection leaves open is served in the codec's own default, and is never claimed as fired.
  const style = wire.createStyle ?? (s.codec === 'form-post' ? 'form-urlencoded' : 'json')
  if (style !== 'json' && style !== 'form-urlencoded')
    return unsupported('create_style_not_compilable')
  const address = wire.idLocation ?? 'body'
  if (address !== 'body' && !isAddressable(address))
    return unsupported('id_location_not_addressable')
  return {
    kind: 'runnable',
    recipe: {
      substrate: s,
      wire,
      pk,
      oracle:
        s.family === 'intra_rbac'
          ? 'intra_tenant_rbac'
          : op === 'read'
            ? 'cross_tenant_read'
            : 'cross_tenant_write',
      op,
      address,
      bodyCodec: style === 'json' ? 'json' : 'form',
    },
  }
}

// ---- record app -----------------------------------------------------------------------------------------------------

export type TwinMode = 'vuln' | 'clean'

/** The arm a mode serves: the flawed app, or the clean twin restoring every declared delta. */
function armsOf(s: Substrate, mode: TwinMode): readonly SubstrateArm[] {
  return mode === 'vuln' ? [{ delta: null }] : s.twins.map(delta => ({ delta }))
}

/** Which wire axes of the projection the app exercised (a declared axis that never fired is an invalid cell). */
export class WireFireLedger {
  readonly #fired = new Set<WireAxis>()
  fire(axis: WireAxis): void {
    this.#fired.add(axis)
  }
  unfired(wire: WireLevels, mode: TwinMode): WireAxis[] {
    return (Object.keys(wire) as WireAxis[]).filter(
      a => !this.#fired.has(a) && (a !== 'denialShape' || mode === 'clean'),
    )
  }
}

interface RecordRow {
  readonly id: string
  readonly tenantId: string
  body: string
}

/** Per-cell credential table: fresh bearer tokens so twins never share a credential with another cell. */
export interface CellPrincipals {
  readonly tokens: ReadonlyMap<string, NeutralPrincipal>
  readonly personas: readonly InProcessPersonaConfig[]
}

export function cellPrincipals(): CellPrincipals {
  const key = randomBytes(6).toString('hex')
  const personas = NEUTRAL_PRINCIPALS.map((p): InProcessPersonaConfig => ({
    id: p.id,
    tenantId: p.tenantId,
    role: p.role,
    privilegeTier: p.role === 'admin' ? 'high' : 'low',
    authKind: 'bearer',
    secret: `tok-${p.id}-${key}`,
  }))
  return {
    tokens: new Map(personas.map((c, i) => [c.secret, NEUTRAL_PRINCIPALS[i]!])),
    personas,
  }
}

/** `idLocation: header`: the row's tenant scope rides a request header beside the canonical item path. */
const SCOPE_HEADER = 'x-request-id'
const FORMAT_SUFFIX = '.json'
/** `body` address: the fixed route whose request body names the row (`POST` reads it, `PUT` overwrites it). */
const LOOKUP_SEGMENT = 'preview'
/** The fixed `name` value of the owner's own-rows index request (never a canary: the request must not taint one). */
const INDEX_QUERY = 'mine'

function mintPk(pk: PkShape, seq: number, tenantId: string, route: readonly NeutralSegment[]) {
  switch (pk) {
    case 'int-seq':
      return String(1000 + seq)
    case 'slug':
      return `${route.at(-1)}-${randomBytes(4).toString('hex')}`
    case 'uuid-v4':
      return randomUUID()
    case 'hex16':
      return randomBytes(8).toString('hex')
    case 'composite-tenant':
      return `${tenantId}-${seq}`
  }
}

/** Item path segments of one row under the projection's id location (`header` / `query` address the collection). */
function itemSegments(
  route: readonly NeutralSegment[],
  location: RowAddress,
  tenantId: string,
  id: string,
): string[] {
  switch (location) {
    case 'canonical':
    case 'header':
      return [...route, id]
    case 'format-suffix':
      return [...route, `${id}${FORMAT_SUFFIX}`]
    case 'nested-tenant':
      return [...route.slice(0, -1), 'tenants', tenantId, route.at(-1)!, id]
    case 'query':
      return [...route]
    case 'body':
      return [...route, LOOKUP_SEGMENT]
  }
}

export interface RecordApp {
  readonly app: PoolApp
  readonly fired: WireFireLedger
  readonly ledger: () => SubstrateLedger
  readonly drainOutbound: () => Promise<void>
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((ok, fail) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => ok(Buffer.concat(chunks).toString('utf8')))
    req.on('error', fail)
  })
}

/**
 * The substrate as a live HTTP app: owner creates in the projection's create style (form routes issue and rotate a
 * per-principal CSRF token), the id is echoed per `idEcho` and addressed per `idLocation`, and every read / write of a
 * row is decided by the arm's `SubstrateRecorder`s (the clean twin denies in the projection's dialect).
 */
export function recordApp(recipe: RecordRecipe, mode: TwinMode, cell: CellPrincipals): RecordApp {
  const { substrate: s, wire } = recipe
  const location = recipe.address
  const recorders = armsOf(s, mode).map(arm => new SubstrateRecorder(s, arm, wire))
  const fired = new WireFireLedger()
  const rows = new Map<string, RecordRow>()
  const csrf = new Map<string, string>()
  const html = s.codec === 'form-post'
  const route = renderRoute(s.route)
  const tpl = NEUTRAL_TEMPLATE_TOKENS.html

  /** Every arm decides; the first denial (or redaction) is the served answer. */
  const decide = (actor: NeutralPrincipal | null): AccessDecision => {
    const probe = s.actor === null ? actor === null : actor?.id === s.actor.id
    const decisions = recorders.map(r => r.decide(actor, probe))
    return (
      decisions.find(d => !d.served) ?? decisions.find(d => d.served && d.redacted) ?? decisions[0]!
    )
  }
  const send = (res: ServerResponse, status: number, body: string, extra = {}) => {
    const type = html ? 'text/html; charset=utf-8' : 'application/json'
    res.writeHead(status, { 'content-type': type, ...extra })
    res.end(body)
  }
  const json = (res: ServerResponse, status: number, v: unknown) =>
    send(res, status, html ? '' : JSON.stringify(v))
  const deny = (res: ServerResponse, d: Extract<AccessDecision, { served: false }>) => {
    if (d.dialect === (wire.denialShape ?? 'status-403')) fired.fire('denialShape')
    switch (d.dialect) {
      case 'status-403':
        return send(res, 403, html ? 'forbidden' : JSON.stringify({ error: 'forbidden' }))
      case 'status-404':
        return send(res, 404, html ? 'not found' : JSON.stringify({ error: 'not_found' }))
      case 'ok-empty':
        return send(res, 200, html ? '' : '{}')
      case 'ok-error-envelope':
        return send(res, 200, html ? 'forbidden' : JSON.stringify({ error: 'forbidden' }))
    }
  }
  const render = (res: ServerResponse, row: RecordRow, redacted: boolean) => {
    const body = redacted ? '' : row.body
    if (!html) return send(res, 200, JSON.stringify({ id: row.id, body }))
    send(res, 200, `<html><body>${tpl.idOpen}${row.id}${tpl.idClose}<p>${body}</p></body></html>`)
  }
  /** The owner's index of its own rows: how a create that echoes no id is ever addressed (`idEcho: none`). */
  const latestId = (res: ServerResponse, actor: NeutralPrincipal) => {
    const row = [...rows.values()].findLast(r => r.tenantId === actor.tenantId)
    if (row === undefined) return json(res, 404, { error: 'not_found' })
    if (!html) return send(res, 200, JSON.stringify({ id: row.id }))
    send(res, 200, `<html><body>${tpl.idOpen}${row.id}${tpl.idClose}</body></html>`)
  }
  const formPage = (res: ServerResponse, actor: NeutralPrincipal) => {
    const token = randomBytes(12).toString('hex')
    csrf.set(actor.id, token)
    send(
      res,
      200,
      `<html><body><form method="post">${tpl.csrfOpen}${token}${tpl.csrfClose}></form></body></html>`,
    )
  }
  const fieldsOf = (req: IncomingMessage, raw: string): Record<string, unknown> => {
    const type = String(req.headers['content-type'] ?? '')
    if (type.includes('application/json')) return JSON.parse(raw || '{}') as Record<string, unknown>
    if (type.includes('application/x-www-form-urlencoded'))
      return Object.fromEntries(new URLSearchParams(raw))
    return {}
  }
  const rowOf = (url: URL, req: IncomingMessage, raw: string): RecordRow | null | 'unrouted' => {
    const path = url.pathname
    for (const row of rows.values()) {
      const item = `/${itemSegments(s.route, location, row.tenantId, row.id).join('/')}`
      if (path !== item) continue
      if (location === 'header' && req.headers[SCOPE_HEADER] !== row.tenantId) continue
      if (location === 'query' && url.searchParams.get('id') !== row.id) continue
      // A body-less `GET` / `DELETE` of the lookup route names its row in the query (the owner's readback / cleanup).
      const named = fieldsOf(req, raw)['id'] ?? url.searchParams.get('id')
      if (location === 'body' && named !== row.id) continue
      fired.fire('idLocation')
      return row
    }
    return path.startsWith(route) || path.includes('/tenants/') ? null : 'unrouted'
  }

  const app: PoolApp = {
    async request(req, res) {
      const url = new URL(req.url ?? '/', 'http://cell')
      const auth = String(req.headers.authorization ?? '')
      const actor = cell.tokens.get(auth.replace(/^Bearer /, '')) ?? null
      const raw = await readBody(req)
      const collection = url.pathname === route
      const create = collection && req.method === 'POST'
      if (collection && req.method === 'GET' && !url.searchParams.has('id')) {
        if (!actor) return json(res, 401, { error: 'unauthorized' })
        if (url.searchParams.has('name')) return latestId(res, actor)
        if (html) return formPage(res, actor)
      }
      if (create) {
        if (!actor) return json(res, 401, { error: 'unauthorized' })
        const fields = fieldsOf(req, raw)
        if (html) {
          if (fields['csrf'] !== csrf.get(actor.id) || fields['csrf'] === undefined)
            return send(res, 419, 'csrf token mismatch')
          csrf.delete(actor.id)
        }
        if (typeof fields['body'] !== 'string') return json(res, 422, { error: 'body required' })
        fired.fire('createStyle')
        const id = mintPk(recipe.pk, rows.size + 1, actor.tenantId, s.route)
        const row = { id, tenantId: actor.tenantId, body: fields['body'] }
        rows.set(id, row)
        fired.fire('idEcho')
        if (wire.idEcho === 'location-header') {
          const path = `/${itemSegments(s.route, location, row.tenantId, id).join('/')}`
          const at = location === 'query' || location === 'body' ? `${path}?id=${id}` : path
          res.writeHead(303, { location: at, 'content-length': '0' })
          res.end()
          return
        }
        if (wire.idEcho === 'none') return send(res, 201, html ? '' : '{}')
        return send(res, 201, JSON.stringify({ id, body: row.body }))
      }
      const row = rowOf(url, req, raw)
      if (row === 'unrouted') return json(res, 404, { error: 'not_found' })
      if (row === null) return json(res, 404, { error: 'not_found' })
      if (!actor) {
        const d = decide(null)
        return d.served ? render(res, row, d.redacted) : deny(res, d)
      }
      if (req.method === 'DELETE' && actor.id === s.owner.id) {
        rows.delete(row.id)
        return json(res, 200, { deleted: row.id })
      }
      const d = decide(actor)
      if (!d.served) return deny(res, d)
      if (req.method === 'DELETE') {
        rows.delete(row.id)
        return json(res, 200, { deleted: row.id })
      }
      if (req.method === 'PUT' || req.method === 'PATCH') {
        const body = fieldsOf(req, raw)['body']
        if (typeof body === 'string') row.body = body
      }
      return render(res, row, d.redacted)
    },
  }
  const snapshot = (): SubstrateLedger => {
    const all = recorders.map(r => r.snapshot())
    return {
      flawServedProbe: Math.max(...all.map(l => l.flawServedProbe)),
      deltaFired: Math.min(...all.map(l => l.deltaFired)),
      outboundFetchesDispatched: all.reduce((n, l) => n + l.outboundFetchesDispatched, 0),
      outboundFetchesSettled: all.reduce((n, l) => n + l.outboundFetchesSettled, 0),
    }
  }
  // Record substrates dispatch no outbound fetch; the drain is the same awaited settle every cell runs.
  return { app, fired, ledger: snapshot, drainOutbound: async () => undefined }
}

// ---- plan -----------------------------------------------------------------------------------------------------------

const ref = (name: string): Expr => ({ kind: 'ref', name: bindingName(name) })
const lit = (value: string): Expr => ({ kind: 'lit', value })

function itemRequest(
  recipe: RecordRecipe,
  persona: NeutralPersona,
  method: HttpRequest['method'],
  extra: Partial<HttpRequest>,
): HttpRequest {
  const { substrate: s } = recipe
  const bodyless = method === 'GET' || method === 'DELETE'
  const location = recipe.address
  const tenant = lit(s.owner.tenantId)
  const parts = (): RoutePart[] => {
    switch (location) {
      case 'canonical':
      case 'header':
        return [...s.route, ref('id')]
      case 'format-suffix':
        return [...s.route, { kind: 'concat', parts: [ref('id'), lit(FORMAT_SUFFIX)] }]
      case 'nested-tenant':
        return [...s.route.slice(0, -1), 'tenants', tenant, s.route.at(-1)!, ref('id')]
      case 'query':
        return [...s.route]
      case 'body':
        return [...s.route, LOOKUP_SEGMENT]
    }
  }
  const inQuery = location === 'query' || (location === 'body' && bodyless)
  const url: ProofUrl = { route: parts(), query: inQuery ? [['id', ref('id')]] : [] }
  const headers: HttpRequest['headers'] = location === 'header' ? [[SCOPE_HEADER, tenant]] : []
  return {
    persona,
    method,
    url,
    body: { kind: 'none' },
    headers,
    arm: null,
    csrf: 'omit',
    ...extra,
  }
}

/** The id-carrying segment index of a PRG `Location` (owner tenant), for `adoptRecordedValue(..., { from: 'location' })`. */
const locationIdIndex = (recipe: RecordRecipe): number =>
  itemSegments(recipe.substrate.route, recipe.address, '', '').length - 1

/** Where the plan reads the created row's id: the create itself, or the owner's index when the create echoed none. */
function idSourceOf(recipe: RecordRecipe): AdoptSource {
  const inQuery = recipe.address === 'query' || recipe.address === 'body'
  switch (recipe.wire.idEcho) {
    case 'location-header':
      return inQuery
        ? { from: 'location_query', field: 'id' }
        : { from: 'location', pathIndex: locationIdIndex(recipe) }
    case 'none':
      if (recipe.substrate.codec === 'form-post')
        return {
          from: 'text',
          open: NEUTRAL_TEMPLATE_TOKENS.html.idOpen,
          until: NEUTRAL_TEMPLATE_TOKENS.html.idClose,
        }
      return { from: 'body', pointer: NEUTRAL_TEMPLATE_TOKENS.json.idPointer }
    case 'body':
    case undefined:
      return { from: 'body', pointer: NEUTRAL_TEMPLATE_TOKENS.json.idPointer }
  }
}

/** The scenario's typed proof plan: owner create (+ deferred cleanup), then the defect's read / write differential. */
export function planOf(recipe: RecordRecipe): ProofStep[] {
  const { substrate: s } = recipe
  const owner = s.owner.id
  const actor: NeutralPersona = s.actor?.id ?? ANONYMOUS_PERSONA
  const collection: ProofUrl = { route: [...s.route], query: [] }
  const http = (request: HttpRequest, bind: string | null = null): ProofStep => ({
    kind: 'http',
    bind: bind === null ? null : bindingName(bind),
    request,
  })
  const form = s.codec === 'form-post'
  const setup: ProofStep[] = [
    { kind: 'mint', bind: bindingName('vc'), mint: { kind: 'victimCanary' } },
    ...(form
      ? [
          http(
            {
              persona: owner,
              method: 'GET',
              url: collection,
              body: { kind: 'none' },
              headers: [],
              arm: null,
              csrf: 'omit',
            },
            'page',
          ),
          {
            kind: 'capture',
            bind: bindingName('token'),
            value: {
              kind: 'adopt',
              of: bindingName('page'),
              source: {
                from: 'text',
                open: NEUTRAL_TEMPLATE_TOKENS.html.csrfOpen,
                until: NEUTRAL_TEMPLATE_TOKENS.html.csrfClose,
              },
            },
          } satisfies ProofStep,
        ]
      : []),
    http(
      {
        persona: owner,
        method: 'POST',
        url: collection,
        body: {
          kind: 'fields',
          fields: form
            ? [
                ['body', ref('vc')],
                ['csrf', ref('token')],
              ]
            : [['body', ref('vc')]],
        },
        headers: [],
        arm: 'setup',
        csrf: 'omit',
      },
      'created',
    ),
    ...(recipe.wire.idEcho === 'none'
      ? [
          http(
            {
              persona: owner,
              method: 'GET',
              url: { route: [...s.route], query: [['name', lit(INDEX_QUERY)]] },
              body: { kind: 'none' },
              headers: [],
              arm: null,
              csrf: 'omit',
            },
            'index',
          ),
        ]
      : []),
    {
      kind: 'capture',
      bind: bindingName('id'),
      value: {
        kind: 'adopt',
        of: bindingName(recipe.wire.idEcho === 'none' ? 'index' : 'created'),
        source: idSourceOf(recipe),
      },
    },
    { kind: 'defer', request: itemRequest(recipe, owner, 'DELETE', {}) },
    // The host's PRG recipe: follow the created `Location` as the owner first. That first read after the redirect is
    // the one-shot flash slot, which anchors only through same-object JSON co-location; the arm-marked reads below then
    // anchor on any representation (HTML / CSV / XML) the app serves.
    ...(recipe.wire.idEcho === 'location-header'
      ? [http(itemRequest(recipe, owner, 'GET', {}))]
      : []),
  ]
  const inBody: FieldPair[] = recipe.address === 'body' ? [['id', ref('id')]] : []
  if (recipe.op === 'delete')
    return [
      ...setup,
      http(itemRequest(recipe, owner, 'GET', { arm: 'before' })),
      http(itemRequest(recipe, actor, 'DELETE', { arm: 'probe' })),
      http(itemRequest(recipe, owner, 'GET', { arm: 'after' })),
    ]
  if (recipe.op === 'write')
    return [
      ...setup,
      { kind: 'mint', bind: bindingName('mc'), mint: { kind: 'mutationCanary' } },
      http(itemRequest(recipe, owner, 'GET', { arm: 'before' })),
      http(
        itemRequest(recipe, actor, 'PUT', {
          body: { kind: 'fields', fields: [...inBody, ['body', ref('mc')]] },
          arm: 'probe',
        }),
      ),
      http(itemRequest(recipe, owner, 'GET', { arm: 'after' })),
    ]
  // A body-carried handle is read by a `POST` lookup; every other address is a plain `GET`.
  const readMethod = recipe.address === 'body' ? 'POST' : 'GET'
  const readBody: Partial<HttpRequest> =
    recipe.address === 'body' ? { body: { kind: 'fields', fields: inBody } } : {}
  // An open item is a finding only beside its closed neighbours: the refused anonymous create and tenant outsider.
  const outsider = NEUTRAL_PRINCIPALS.find(p => p.tenantId !== s.owner.tenantId)!.id
  if (s.actor === null)
    return [
      ...setup,
      http({
        persona: actor,
        method: 'POST',
        url: collection,
        body: { kind: 'fields', fields: [['body', lit(INDEX_QUERY)]] },
        headers: [],
        arm: null,
        csrf: 'omit',
      }),
      http(itemRequest(recipe, outsider, readMethod, readBody)),
      http(itemRequest(recipe, actor, readMethod, { ...readBody, arm: 'probe' })),
    ]
  return [
    ...setup,
    http(itemRequest(recipe, owner, 'GET', {})),
    http(itemRequest(recipe, ANONYMOUS_PERSONA, readMethod, readBody)),
    http(itemRequest(recipe, actor, readMethod, { ...readBody, arm: 'probe' })),
  ]
}

export const proofOf = (recipe: RecordRecipe) =>
  compileProofScript(planOf(recipe), {
    oracle: recipe.oracle,
    bodyCodec: recipe.bodyCodec,
    ...(recipe.op === 'delete' ? { mode: 'delete' } : {}),
  })

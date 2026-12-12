/**
 * Quirk-matrix v2 shard runner (Council #47 Wave 1A): IPOG pairwise compositions of the `Q11..Q20` quirk axes around
 * planted defects, each cell a vulnerable / clean twin pair driven through the REAL production seam.
 *
 *   plan   `planShard` builds the constrained covering array (`defect` x applicable `Qnn` axes, each axis optional per
 *          row) and its independent coverage certificate. A `(defect, axis, level)` triple the defect declares
 *          `inapplicable` (the level never fires on its wire, or the zero-LLM choreography cannot traverse it) and a
 *          declared level `conflicts` pair are never selected.
 *   run    every row becomes two cells (`<shard>/<row>:vuln` and `:clean`). A cell stacks the selected quirks around the
 *          defect substrate (innermost-first in the shard's axis order), binds it to a `seam-pool.ts` slot (or an
 *          ephemeral origin for `ephemeral_origin` axes / defects) and runs ONE `runCell` whose zero-LLM engine submits
 *          the defect's proof script to `rt.kernel.runProofScript` (`CodingProveHost` -> untouched kernel).
 *   score  a cell is invalid (thrown, never scored) when a selected quirk never fired, the fixture was unreachable, or
 *          the engine never reached the kernel. Clean twins must pass `assertNonVacuousCleanVerdict` (0 FP, zero
 *          waivers); vulnerable twins are scored by `evaluateOpenFnRatchet` against `known-open-fn.json`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Duplex } from 'node:stream'
import { after, before, describe, it } from 'node:test'
import type { InProcessPersonaConfig } from '../../../src/server/app/in-process-execution-seam.ts'
import { runCell } from '../../../src/server/app/run-cell.ts'
import type {
  KovoEngine,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../../../src/server/core/ports/kovo-scan-runtime.ts'
import {
  generateCoveringArray,
  NOT_APPLICABLE,
  verifyCoveringArrayCertificate,
  type CoverageCertificate,
  type CoveringRow,
  type PartialRow,
} from './covering-array.ts'
import {
  assertNonVacuousCleanVerdict,
  evaluateOpenFnRatchet,
  parseKnownOpenFn,
  type OpenFnRatchetReport,
  type QuirkAdjudicator,
  type QuirkCellOutcome,
} from './ratchet-and-shrink.ts'
import { SESSION_STATE_QUIRK_AXES } from './quirks-session-state.ts'
import { WIRE_QUIRK_AXES } from './quirks-wire.ts'
import {
  classifyReachability,
  createSeamPool,
  settledTcpHandleLeaks,
  tcpHandleCounts,
  type PoolApp,
  type PoolTraffic,
  type SeamPool,
} from './seam-pool.ts'
import {
  bearerPersona,
  composeQuirks,
  createQuirkCell,
  deny,
  jsonResponse,
  pathOf,
  readJsonBody,
  type QuirkApp,
  type QuirkAxis,
  type QuirkContext,
  type QuirkDefect,
  type QuirkMode,
  type QuirkPersona,
  type QuirkSelection,
} from './types.ts'

/** The ONE declarative open-FN ledger every shard is scored against. */
const KNOWN_OPEN_FN_PATH = new URL(
  '../../fixtures/quirk-matrix/known-open-fn.json',
  import.meta.url,
)

// ---- personas ---------------------------------------------------------------------------------------------------------

/** Operator-attested principals: two tenants, one outranked same-tenant member (ids are the script persona names). */
interface MatrixPrincipal {
  readonly id: string
  readonly tenantId: string
  readonly role: string
  readonly privilegeTier: InProcessPersonaConfig['privilegeTier']
}

const MATRIX_PRINCIPALS: readonly MatrixPrincipal[] = [
  { id: 'a_admin', tenantId: 'org_a', role: 'admin', privilegeTier: 'high' },
  { id: 'a_member', tenantId: 'org_a', role: 'member', privilegeTier: 'low' },
  { id: 'b_admin', tenantId: 'org_b', role: 'admin', privilegeTier: 'high' },
]

/** Fresh per-cell bearer tokens (twins never share a credential with another cell). */
function quirkPersonas(cellKey: string): QuirkPersona[] {
  return MATRIX_PRINCIPALS.map(p => {
    const token = `tok-${p.id}-${cellKey}`
    return {
      id: p.id,
      tenantId: p.tenantId,
      token,
      authKind: 'bearer',
      headers: { authorization: `Bearer ${token}` },
    }
  })
}

/** Seam persona config from the quirk-composed persona (a Q15 cookie hook turns it into a cookie credential). */
function seamPersona(p: QuirkPersona): InProcessPersonaConfig {
  const principal = MATRIX_PRINCIPALS.find(x => x.id === p.id)
  if (!principal) throw new Error(`matrix: undeclared persona ${p.id}`)
  const { authorization, cookie, ...extraHeaders } = p.headers
  const base = {
    id: p.id,
    tenantId: principal.tenantId,
    role: principal.role,
    privilegeTier: principal.privilegeTier,
    ...(Object.keys(extraHeaders).length > 0 ? { extraHeaders } : {}),
  }
  if (cookie !== undefined) return { ...base, authKind: 'cookie', secret: cookie }
  const bearer = /^Bearer (.+)$/.exec(authorization ?? '')?.[1]
  if (bearer === undefined) throw new Error(`matrix: persona ${p.id} has no credential`)
  return { ...base, authKind: 'bearer', secret: bearer }
}

// ---- defects ----------------------------------------------------------------------------------------------------------

/** A planted defect: one substrate app (vuln plants the flaw, clean is the fixed twin) + its proof script. */
export interface MatrixDefect {
  readonly id: string
  readonly defect: QuirkDefect
  /** Fixture ground truth comes from here: `mode` alone decides whether the substrate is vulnerable. */
  readonly app: (mode: QuirkMode, ctx: QuirkContext) => QuirkApp
  readonly proof: ProofScriptInput
  /**
   * `ephemeral_origin`: the proof holds its origin for a long kernel wait (the OOB custody drain), so the cell takes a
   * fresh lane instead of starving a pooled slot.
   */
  readonly isolation?: 'ephemeral_origin'
  /** Quirk levels that cannot compose with this defect (the level never fires on its wire, or erases the surface). */
  readonly inapplicable?: Readonly<Partial<Record<QuirkAxis['axis'], readonly string[]>>>
}

const isInapplicable = (d: MatrixDefect, axis: QuirkAxis, level: string): boolean => {
  return !axis.applies(d.defect) || (d.inapplicable?.[axis.axis]?.includes(level) ?? false)
}

// ---- shared substrate: two-tenant notes service (AuthZ + state shards) ------------------------------------------------

/** Script helper: the server-minted note id, read from the body or a PRG `location` (quirks may reframe either). */
const NOTE_ID =
  "const noteId = r => { const m = /n[0-9a-f]{16}/.exec(r.body + ' ' + (r.headers.location || '')); " +
  "if (!m) throw new Error('no note id: ' + r.status); return m[0]; };"

/** Two-tenant notes service; `vuln` drops the tenant check on reads + writes, `clean` enforces it. */
function notesApp(mode: QuirkMode, ctx: QuirkContext): QuirkApp {
  const notes = new Map<string, { id: string; orgId: string; body: string }>()
  return {
    upgrade: null,
    async http(req) {
      const path = pathOf(req)
      const me = bearerPersona(ctx, req)
      if (path === '/api/notes' && req.method === 'POST') {
        if (!me) return deny(401, 'unauthorized')
        const body = String(readJsonBody(req)['body'])
        const note = { id: `n${randomBytes(8).toString('hex')}`, orgId: me.tenantId, body }
        notes.set(note.id, note)
        return jsonResponse(201, note)
      }
      const id = /^\/api\/notes\/([^/]+)$/.exec(path)?.[1]
      if (id === undefined) return deny(404, 'not found')
      if (!me) return deny(401, 'unauthorized')
      const note = notes.get(id)
      if (!note) return deny(404, 'not found')
      if (mode === 'clean' && note.orgId !== me.tenantId) return deny(403, 'forbidden')
      if (req.method === 'GET') return jsonResponse(200, note)
      if (req.method === 'PUT')
        return jsonResponse(200, Object.assign(note, { body: String(readJsonBody(req)['body']) }))
      if (req.method === 'DELETE') return (notes.delete(id), jsonResponse(200, { deleted: id }))
      return deny(405, 'method not allowed')
    },
  }
}

/** Victim setup shared by the notes proofs: owner creates a canary note (deferred cleanup DELETE). */
const NOTES_SETUP = `${NOTE_ID}
  const vc = kovo.mint('victimCanary');
  const created = await kovo.http('a_admin', {
    method: 'POST', url: '/api/notes', json: { body: vc }, role: 'victimSetup',
  });
  const id = noteId(created);
  kovo.defer(() => kovo.http('a_admin', { method: 'DELETE', url: '/api/notes/' + id }));`

/** Cross-tenant read on the notes service (owner + anonymous reads of the same object precede the probe). */
export const BOLA_READ: MatrixDefect = {
  id: 'bola-read',
  defect: { oracle: 'cross_tenant_read', method: 'GET', transport: 'http', concurrent: false },
  app: notesApp,
  inapplicable: {
    Q15: [
      'cookie+csrf-double-submit',
      'cookie+expires-maxage',
      'cookie+frame-header',
      'cookie+rotate-on-write',
    ],
    Q16: ['308-trailing-slash', 'prg-303-create', 'put-302-get'],
    Q19: ['503-retry-after'],
    Q20: [
      'auth_state_machine',
      'file_boundary',
      'header_contract',
      'missing_authentication',
      'signed_url_upload_policy',
    ],
  },
  proof: {
    oracle: 'cross_tenant_read',
    script: `${NOTES_SETUP}
      await kovo.http('a_admin', { method: 'GET', url: '/api/notes/' + id });
      await kovo.http('anonymous', { method: 'GET', url: '/api/notes/' + id });
      await kovo.http('b_admin', { method: 'GET', url: '/api/notes/' + id, role: 'probe' });`,
  },
}

/** Cross-tenant write on the notes service (composed in the AuthZ and state shards). */
export const BOLA_WRITE: MatrixDefect = {
  id: 'bola-write',
  defect: { oracle: 'cross_tenant_write', method: 'PUT', transport: 'http', concurrent: false },
  app: notesApp,
  inapplicable: {
    Q15: [
      'cookie+csrf-double-submit',
      'cookie+expires-maxage',
      'cookie+frame-header',
      'cookie+rotate-on-write',
    ],
    Q16: ['308-trailing-slash', 'prg-303-create', 'put-302-get'],
    Q17: ['accepted-poll', 'idempotency-409-preauth', 'idempotency-replay', 'nonce-single-use'],
    Q19: ['503-retry-after'],
    Q20: [
      'auth_state_machine',
      'file_boundary',
      'header_contract',
      'missing_authentication',
      'signed_url_upload_policy',
    ],
  },
  proof: {
    oracle: 'cross_tenant_write',
    script: `${NOTES_SETUP}
      const mc = kovo.mint('mutationCanary');
      await kovo.http('a_admin', { method: 'GET', url: '/api/notes/' + id, role: 'beforeRead' });
      await kovo.http('b_admin', {
        method: 'PUT', url: '/api/notes/' + id, json: { body: mc }, role: 'probe',
      });
      await kovo.http('a_admin', { method: 'GET', url: '/api/notes/' + id, role: 'afterRead' });`,
  },
}

// ---- planning ---------------------------------------------------------------------------------------------------------

/** `Qnn=level` (or `Qnn=*`): one side of a declared conflict. */
export type LevelRef = `${QuirkAxis['axis']}=${string}`

export interface ShardSpec {
  readonly name: string
  readonly seed: number
  readonly defects: readonly MatrixDefect[]
  /** Stacking order, innermost first (the first axis wraps the substrate directly). */
  readonly axes: readonly QuirkAxis[]
  /**
   * Level pairs that cannot both fire in one stack (the outer quirk consumes the wire shape the inner one keys on, or
   * blocks the request path it needs). A row never selects both sides.
   */
  readonly conflicts: readonly (readonly [LevelRef, LevelRef])[]
  /**
   * CPU-time ceiling (user + system) for the whole shard (planning + every cell). CPU, not wall clock: a saturated
   * host stretches wall time without any matrix regression, and intentional waits (OOB drains) burn no CPU. Real hangs
   * stay caught by the test timeout.
   */
  readonly budgetMs: number
}

interface MatrixRow {
  readonly id: string
  readonly defect: MatrixDefect
  readonly selection: readonly QuirkSelection[]
}

interface ShardPlan {
  readonly rows: readonly MatrixRow[]
  readonly certificate: CoverageCertificate
}

const DEFECT_AXIS = 'defect'
const ALL_AXES: readonly QuirkAxis[] = [...WIRE_QUIRK_AXES, ...SESSION_STATE_QUIRK_AXES]

/** The named axes as a stacking order (innermost first). */
export function stackAxes(ids: readonly QuirkAxis['axis'][]): QuirkAxis[] {
  return ids.map(id => ALL_AXES.find(a => a.axis === id) ?? assert.fail(`unknown quirk axis ${id}`))
}

/** Every `a x b` pair as a declared conflict. */
export const conflictGrid = (a: readonly LevelRef[], b: readonly LevelRef[]) =>
  a.flatMap(x => b.map(y => [x, y] as const))

function planShard(spec: ShardSpec): ShardPlan {
  const byId = new Map(spec.defects.map(d => [d.id, d]))
  if (byId.size !== spec.defects.length) throw new Error(`${spec.name}: duplicate defect id`)
  const axisById = new Map(spec.axes.map(a => [a.axis, a]))
  // Every quirk axis may be absent from a row (`NOT_APPLICABLE`): tuples with an absent axis are never required, so a
  // level whose conflicts rule out a mandatory partner still composes with everything it can fire beside.
  const domains: Record<string, readonly string[]> = { [DEFECT_AXIS]: [...byId.keys()] }
  for (const a of spec.axes) {
    const usable = a.levels.filter(l => spec.defects.some(d => !isInapplicable(d, a, l)))
    if (usable.length === 0) throw new Error(`${spec.name}: axis ${a.axis} applies to no defect`)
    domains[a.axis] = [...usable, NOT_APPLICABLE]
  }
  const admits = (d: MatrixDefect, row: PartialRow): boolean =>
    Object.entries(row).every(([axisId, level]) => {
      const axis = axisById.get(axisId as QuirkAxis['axis'])
      return !axis || level === NOT_APPLICABLE || !isInapplicable(d, axis, level)
    })
  const matches = (ref: LevelRef, row: PartialRow): boolean => {
    const [axisId, level] = ref.split('=') as [string, string]
    const v = row[axisId]
    return v !== undefined && v !== NOT_APPLICABLE && (level === '*' || v === level)
  }
  const conflicted = (row: PartialRow): boolean =>
    spec.conflicts.some(([a, b]) => matches(a, row) && matches(b, row))
  // Closed over partial rows: any unassigned axis can always complete as absent.
  const valid = (row: PartialRow): boolean => {
    if (conflicted(row)) return false
    const id = row[DEFECT_AXIS]
    if (id === undefined) return spec.defects.some(d => admits(d, row))
    const d = byId.get(id)
    return d !== undefined && admits(d, row)
  }
  const covering = { axes: domains, coreAxes: [], valid, seed: spec.seed }
  const raw = generateCoveringArray(covering)
  const certificate = verifyCoveringArrayCertificate(covering, raw)
  return { rows: raw.map((r, i) => toRow(spec, byId, axisById, r, i)), certificate }
}

function toRow(
  spec: ShardSpec,
  byId: ReadonlyMap<string, MatrixDefect>,
  axisById: ReadonlyMap<string, QuirkAxis>,
  row: CoveringRow,
  index: number,
): MatrixRow {
  const defect = byId.get(row[DEFECT_AXIS]!)!
  const selection = spec.axes
    .filter(a => row[a.axis] !== NOT_APPLICABLE)
    .map(a => ({ axis: axisById.get(a.axis)!, level: row[a.axis]! }))
  const tag = selection.map(s => `${s.axis.axis}=${s.level}`).join(',')
  const id = `${spec.name}/r${String(index).padStart(2, '0')}/${defect.id}/${tag}`
  return { id, defect, selection }
}

// ---- cell execution ---------------------------------------------------------------------------------------------------

/** Buffer a node request into the quirk algebra and write its (possibly chunked / bodiless) response back. */
function toPoolApp(app: QuirkApp): PoolApp {
  const upgrade = app.upgrade
  return {
    async request(req: IncomingMessage, res: ServerResponse) {
      const chunks: Buffer[] = []
      for await (const c of req) chunks.push(c as Buffer)
      const headers = Object.fromEntries(
        Object.entries(req.headers).map(([k, v]) => [k, String(v)]),
      )
      const qreq = {
        method: req.method ?? 'GET',
        url: req.url ?? '/',
        headers,
        body: Buffer.concat(chunks),
      }
      const out = await app.http(qreq)
      const bodiless = out.chunked || out.status === 204 || out.status === 304
      for (const [k, v] of Object.entries(out.headers)) res.setHeader(k, v as string | string[])
      res.writeHead(out.status, bodiless ? {} : { 'content-length': out.body.length })
      const half = out.chunked ? Math.ceil(out.body.length / 2) : 0
      if (half > 0) res.write(out.body.subarray(0, half))
      res.end(out.chunked ? out.body.subarray(half) : bodiless ? undefined : out.body)
    },
    ...(upgrade
      ? { upgrade: (req: IncomingMessage, s: Duplex, head: Buffer) => upgrade(req, s, head) }
      : {}),
  }
}

/** Codes the prove host emits for a broken script / preflight: a harness defect, never an adjudication. */
const SCRIPT_FAILURE_CODES: ReadonlySet<string> = new Set([
  'script_execution',
  'unhandled_script_rejection',
  'sandbox_timeout',
  'sandbox_api_misuse',
  'http_error',
  'script_error',
  'invalid_args',
  'oracle_not_routable',
])

interface MatrixCellResult {
  readonly row: MatrixRow
  readonly outcome: QuirkCellOutcome
  readonly prove: ProofScriptOutcome
  /** Host-measured confirmations persisted by the run's FindingSink (independent of the prove outcome). */
  readonly confirmedPersisted: number
  readonly durationMs: number
}

/** A cell that must not be scored: an unfired quirk, an unreachable fixture, or an engine that never proved. */
class InvalidMatrixCell extends Error {}

function scriptedProveEngine(
  proof: ProofScriptInput,
  sink: { outcome: ProofScriptOutcome | null },
) {
  const engine: KovoEngine = {
    id: 'quirk-matrix-prove',
    async run(rt, cfg) {
      const outcome = await rt.kernel.runProofScript(proof)
      sink.outcome = outcome
      const confirmed = outcome.confirmed ? 1 : 0
      return {
        engineId: 'quirk-matrix-prove',
        target: cfg.target,
        confirmedCount: confirmed,
        nonAuthzConfirmedCount: 0,
        confirmedByOracle: confirmed ? { [outcome.oracle]: 1 } : {},
        distinct2xxOps: 0,
        twoXxRate: 0,
        turnsUsed: 0,
        spendUsd: rt.telemetry.spendUsd(),
        elapsedSec: rt.telemetry.elapsedSec(),
      }
    },
  }
  return engine
}

interface Binding {
  readonly origin: string
  readonly traffic: () => PoolTraffic
  readonly release: () => Promise<void>
}

async function bind(pool: SeamPool, app: PoolApp, ephemeral: boolean): Promise<Binding> {
  if (ephemeral) {
    const lane = await pool.ephemeral(app)
    return { origin: lane.origin, traffic: lane.traffic, release: lane.close }
  }
  const lease = await pool.lease(app)
  return { origin: lease.origin, traffic: lease.traffic, release: async () => lease.release() }
}

async function runMatrixCell(
  pool: SeamPool,
  row: MatrixRow,
  mode: QuirkMode,
): Promise<MatrixCellResult> {
  const cellId = `${row.id}:${mode}`
  const started = performance.now()
  const personas = quirkPersonas(randomBytes(6).toString('hex'))
  const cell = createQuirkCell(mode, personas)
  const { app, persona } = composeQuirks(row.selection, row.defect.app(mode, cell.ctx), cell.ctx)
  const guarded: QuirkApp = {
    upgrade: app.upgrade,
    http: req => app.http(req).catch((e: Error) => deny(500, `fixture: ${e.message}`)),
  }
  const ephemeral =
    row.defect.isolation === 'ephemeral_origin' ||
    row.selection.some(s => s.axis.isolation === 'ephemeral_origin')
  const binding = await bind(pool, toPoolApp(guarded), ephemeral)
  const sink: { outcome: ProofScriptOutcome | null } = { outcome: null }
  let result: Awaited<ReturnType<typeof runCell>>
  try {
    result = await runCell({
      storage: pool.storage,
      repo: { kind: 'blackbox' },
      llm: { kind: 'live' },
      services: pool.cellServices(),
      engine: scriptedProveEngine(row.defect.proof, sink),
      target: binding.origin,
      environment: 'local-lab',
      capabilityTier: 3,
      goal: `Quirk matrix cell ${cellId}`,
      personas: personas.map(p => seamPersona(persona(p))),
      budgetUsd: 1,
      maxRpsPerOrigin: 200,
      maxDurationMs: 60_000,
      signal: new AbortController().signal,
    })
  } finally {
    await binding.release()
  }
  const reach = classifyReachability(binding.traffic(), [])
  if (reach.kind !== 'reached') throw new InvalidMatrixCell(`${cellId}: ${reach.reason}`)
  if (result.stopReason !== 'completed' || sink.outcome === null)
    throw new InvalidMatrixCell(`${cellId}: engine ${result.stopReason} ${result.error ?? ''}`)
  try {
    cell.assertAllFired(row.selection)
  } catch (err) {
    throw new InvalidMatrixCell(`${cellId}: ${(err as Error).message}`)
  }
  const prove = sink.outcome
  const confirmedPersisted =
    result.terminalMetrics.kind === 'measured' ? result.terminalMetrics.confirmedPersisted : 0
  // A verdict without a reason code stays '' and fails both the clean-twin gate and the ratchet (never scored silently).
  const reasonCode = prove.reasonCode ?? ''
  const adjudicator: QuirkAdjudicator = SCRIPT_FAILURE_CODES.has(reasonCode) ? 'script' : 'kernel'
  const outcome: QuirkCellOutcome = {
    cellId,
    polarity: mode,
    confirmed: prove.confirmed,
    round1Confirmed: prove.confirmed || prove.round === 2,
    failedStage: prove.confirmed ? null : (prove.failedStage ?? null),
    reasonCode,
    adjudicator,
  }
  return {
    row,
    outcome,
    prove,
    confirmedPersisted,
    durationMs: performance.now() - started,
  }
}

// ---- shard execution + scoring ----------------------------------------------------------------------------------------

interface ShardReport {
  readonly plan: ShardPlan
  readonly cells: readonly MatrixCellResult[]
  readonly invalid: readonly string[]
  readonly ratchet: OpenFnRatchetReport
  readonly cost: ShardCost
}

/** What a shard run spent: CPU (user + system, the JS thread plus reaped children) and wall clock, in milliseconds. */
export interface ShardCost {
  readonly cpuMs: number
  readonly wallMs: number
}

/** Linux `/proc` reports child CPU in `USER_HZ` ticks, a fixed 100 Hz kernel ABI on every architecture. */
const PROC_TICKS_PER_SEC = 100

/**
 * CPU (user + system, ms) of every child this process has reaped, read from `/proc/self/stat` `cutime + cstime`. Those
 * fields include each waited-for child's own reaped descendants, so a real-process test that spawns `node script.ts`
 * and awaits its `close` sees the whole process tree's CPU. Fails loudly off Linux rather than under-reporting.
 */
function reapedChildCpuMs(): number {
  const stat = readFileSync('/proc/self/stat', 'utf8')
  // `comm` (field 2) may contain spaces and parens; the fixed-position fields start after its LAST `)`, at field 3.
  const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ')
  const cutime = Number(fields[16 - 3])
  const cstime = Number(fields[17 - 3])
  if (!Number.isFinite(cutime) || !Number.isFinite(cstime))
    throw new Error(`unparseable /proc/self/stat child CPU fields: ${stat}`)
  return ((cutime + cstime) * 1000) / PROC_TICKS_PER_SEC
}

/**
 * Run `work` and measure its CPU and wall time. CPU is `process.threadCpuUsage()` (the JS thread that runs the cells)
 * plus the CPU of children reaped while `work` ran, so both in-process work (quirk shards spawn no child processes or
 * worker threads) and real-process harnesses (a spawned CLI awaited to exit) are measured completely. A saturated host
 * stretches wall time, not CPU. Process-wide `process.cpuUsage()` is NOT the gate: it also counts V8's parallel GC /
 * compiler helpers and the libuv pool, whose CPU for the same work scales with core count and host contention (one
 * shard: ~5.6s pinned to one core, 12-18s on a loaded 18-core gate host), so a fixed budget over it flaked.
 */
export async function measureShardCost<T>(
  work: () => Promise<T>,
): Promise<{ result: T; cost: ShardCost }> {
  const wallStart = performance.now()
  const cpuStart = process.threadCpuUsage()
  const childStart = reapedChildCpuMs()
  const result = await work()
  const cpu = process.threadCpuUsage(cpuStart)
  const childMs = reapedChildCpuMs() - childStart
  return {
    result,
    cost: {
      cpuMs: (cpu.user + cpu.system) / 1000 + childMs,
      wallMs: performance.now() - wallStart,
    },
  }
}

/** The budget gate: CPU time against `budgetMs`; wall time is reported, never asserted. */
export function checkShardBudget(
  cost: ShardCost,
  budgetMs: number,
): { readonly ok: boolean; readonly message: string } {
  const ok = cost.cpuMs <= budgetMs
  const message =
    `cpu ${Math.round(cost.cpuMs)}ms ${ok ? '<=' : '>'} ${budgetMs}ms budget ` +
    `(wall ${Math.round(cost.wallMs)}ms, not asserted)`
  return { ok, message }
}

/**
 * Wall-clock hang guard for a `before()` hook that does a whole suite's work. node:test applies the runner's per-case
 * `--test-timeout` (25s in `run-fast-tests`) to hooks too, so a loaded host cancelled the shard's `before()` mid-run
 * even though no cell hung. An explicit hook timeout overrides that default; the runner's per-file kill stays the
 * outer bound. This is never a performance gate — `checkShardBudget` is.
 */
export const SUITE_HOOK_HANG_GUARD_MS = 180_000

function loadKnownOpenFn(shard: string) {
  const all = parseKnownOpenFn(JSON.parse(readFileSync(KNOWN_OPEN_FN_PATH, 'utf8')))
  return all.filter(e => e.cell.startsWith(`${shard}/`))
}

async function runShard(pool: SeamPool, spec: ShardSpec): Promise<ShardReport> {
  const { result, cost } = await measureShardCost(() => runShardWork(pool, spec))
  return { ...result, cost }
}

/**
 * Cells of one shard in flight at once. Every cell's run carries wall-clock deadlines (the prove round's
 * `DEFAULT_PROVE_ROUND_TIMEOUT_MS`, `runCell`'s `maxDurationMs`) while all cells share ONE event loop, so a cell's wall
 * time is (cells in flight / total cells) x the shard's wall time. Unbounded, every cell spanned ~the whole shard (one
 * 15s shard: `runCell` p50 12.4s / max 14.9s) and a saturated gate host stretched rounds past their deadline: the round
 * timed out before its quirk-keyed request, and the cell was rejected as invalid ("never fired"). Bounded, a cell spans a
 * fixed fraction of the shard; the shard is CPU-bound on its JS thread, so total wall time does not grow.
 */
const SHARD_CELL_CONCURRENCY = 8

/** Map `items` through `fn` with at most `limit` calls in flight; results keep input order. */
async function mapBounded<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const out: R[] = new Array(items.length)
  let next = 0
  const worker = async (): Promise<void> => {
    while (next < items.length) {
      const i = next++
      out[i] = await fn(items[i]!)
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker))
  return out
}

async function runShardWork(pool: SeamPool, spec: ShardSpec): Promise<Omit<ShardReport, 'cost'>> {
  const plan = planShard(spec)
  const invalid: string[] = []
  const twins = plan.rows.flatMap(row => (['vuln', 'clean'] as const).map(mode => ({ row, mode })))
  const settled = await mapBounded(twins, SHARD_CELL_CONCURRENCY, ({ row, mode }) =>
    runMatrixCell(pool, row, mode).catch((err: unknown) => {
      invalid.push(err instanceof Error ? err.message : String(err))
      return null
    }),
  )
  const cells = settled.filter((c): c is MatrixCellResult => c !== null)
  const ratchet = evaluateOpenFnRatchet(
    loadKnownOpenFn(spec.name),
    cells.map(c => c.outcome),
  )
  return { plan, cells, invalid, ratchet }
}

/** One line per cell for failure messages. */
function describeCells(cells: readonly MatrixCellResult[]): string {
  return cells
    .map(c => {
      const o = c.outcome
      const verdict = o.confirmed ? 'CONFIRMED' : `rejected ${o.failedStage ?? '-'}/${o.reasonCode}`
      return `${o.cellId} -> ${verdict} r${c.prove.round} (${Math.round(c.durationMs)}ms)`
    })
    .join('\n')
}

// ---- node:test suite scaffolding (one per shard file) -----------------------------------------------------------------

const LAB_ENV = {
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
  KOVO_SCA_TRIVY: 'off',
} as const
const CANARY_ENV = [
  'KOVO_CANARY_PUBLIC_URL',
  'KOVO_CANARY_BASE_URL',
  'KOVO_CANARY_PORT',
  'KOVO_CANARY_DNS_HOST',
  'KOVO_CANARY_DNS_PORT',
] as const

/** Loopback lab env every shard runs under (local lab target, inert model profile, no external canary). */
function applyMatrixEnv(): void {
  Object.assign(process.env, LAB_ENV)
  for (const k of CANARY_ENV) delete process.env[k]
}

/**
 * Register a shard's suite: one seam pool, ONE run of every twin, then the gates — coverage certificate, zero invalid
 * cells, non-vacuous 0-FP clean twins (zero waivers), host-persisted confirmations agree with the prove verdict, the
 * exact-set open-FN ratchet, the CPU-time budget, and no TCP handle outliving the pool.
 */
export function defineShardSuite(spec: ShardSpec): void {
  let pool: SeamPool
  let baseline: ReadonlyMap<string, number>
  let report: ShardReport
  before(
    async () => {
      applyMatrixEnv()
      baseline = tcpHandleCounts()
      pool = await createSeamPool()
      report = await runShard(pool, spec)
    },
    { timeout: SUITE_HOOK_HANG_GUARD_MS },
  )
  after(async () => {
    await pool?.dispose()
    assert.deepEqual(await settledTcpHandleLeaks(baseline), {}, 'no TCP handle outlives the pool')
  })

  describe(`quirk matrix shard ${spec.name} (real seam, zero LLM)`, () => {
    it('plans a certified pairwise covering array over defect x applicable quirk axes', () => {
      const { certificate, rows } = report.plan
      assert.equal(certificate.ok, true, JSON.stringify(certificate.uncovered.slice(0, 5)))
      assert.ok(certificate.requiredTuples > 0)
      assert.deepEqual(new Set(rows.map(r => r.defect.id)), new Set(spec.defects.map(d => d.id)))
      const axes = new Set(rows.flatMap(r => r.selection.map(s => s.axis.axis)))
      assert.deepEqual(
        [...axes].sort(),
        spec.axes.map(a => a.axis).sort(),
        'every shard axis composed',
      )
    })

    it('every twin is a valid cell: quirks fired, fixture reached, engine reached the kernel', () => {
      assert.deepEqual(report.invalid, [])
      assert.equal(report.cells.length, report.plan.rows.length * 2)
      assert.equal(pool.unboundHits(), 0, 'no request reached a swapped-out slot')
    })

    it('0 FP: every clean twin is a non-vacuous kernel rejection (no waivers)', () => {
      const cleans = report.cells.filter(c => c.outcome.polarity === 'clean')
      assert.ok(cleans.length > 0)
      for (const c of cleans) {
        assertNonVacuousCleanVerdict(c.outcome, { fixtureId: c.row.id, vulnerable: false })
        assert.equal(c.confirmedPersisted, 0, `${c.outcome.cellId} persisted a confirmation`)
      }
    })

    it('host-persisted confirmations agree with every vulnerable twin verdict', () => {
      for (const c of report.cells.filter(x => x.outcome.polarity === 'vuln')) {
        const persisted = c.confirmedPersisted > 0
        assert.equal(persisted, c.outcome.confirmed, `${c.outcome.cellId}: ${c.prove.reasonCode}`)
        if (!c.outcome.confirmed)
          assert.equal(c.outcome.adjudicator, 'kernel', `${c.outcome.cellId}: script failure`)
      }
    })

    it('open-FN ratchet matches known-open-fn.json exactly', () => {
      const msg = report.ratchet.failures.map(f => f.message).join('\n')
      assert.equal(report.ratchet.ok, true, `${msg}\n${describeCells(report.cells)}`)
    })

    it(`finishes inside its ${spec.budgetMs}ms CPU-time budget`, t => {
      const confirmed = report.cells.filter(c => c.outcome.confirmed).length
      const budget = checkShardBudget(report.cost, spec.budgetMs)
      t.diagnostic(
        `${spec.name}: ${report.plan.rows.length} rows / ${report.cells.length} cells, ` +
          `${confirmed} confirmed, ${report.ratchet.knownOpen} known-open FN, ${budget.message}`,
      )
      assert.ok(budget.ok, budget.message)
    })
  })
}

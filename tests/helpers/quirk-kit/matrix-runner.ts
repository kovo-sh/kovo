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
 *   score  a cell is invalid (thrown, never scored) when a selected quirk never fired, the fixture was unreachable or
 *          threw, the run's metrics went unmeasured, the engine never reached the kernel, or a clean twin's probe never
 *          reached the guard its defect declares ({@link CleanGuard}). That last kind fails the shard too, unless the
 *          row's vulnerable twin is itself an unconfirmed open FN: such a row discriminates nothing, so it is reported
 *          (`vacuousRows`) and never counted as a 0-FP pass. Clean twins must pass `assertNonVacuousCleanVerdict` (0 FP,
 *          zero waivers); vulnerable twins are scored by `matchOpenFnExact` against the shard's auto-discovered per-item
 *          `tdd_target` records (`tests/fixtures/quirk-matrix/open-fn/<shard>/`), keyed by exact `(defect, wire)`.
 *   solo   a shard may add fixed cells outside the pairwise plan (frontier levels, clean-only benign stressors): same
 *          seam, same 0-FP gate, same open-FN ratchet.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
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
  loadOpenFnTargets,
  matchOpenFnExact,
  type OpenFnRatchetReport,
  type QuirkAdjudicator,
  type QuirkCellOutcome,
} from './ratchet-and-shrink.ts'
import { IDIOM_QUIRK_AXES } from './quirks-idiom.ts'
import { SESSION_STATE_QUIRK_AXES } from './quirks-session-state.ts'
import { WIRE_QUIRK_AXES } from './quirks-wire.ts'
import { checkShardBudget, measureShardCost, type ShardCost } from '../shard-cpu-budget.ts'
import { SOURCE_REPO_DIR } from '../source-repo.ts'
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
  sliceItems,
  sliceLabel,
  sliceOpenFnTargets,
  WHOLE_SHARD,
  type ShardSlice,
} from './shard-partition.ts'
import {
  bearerCredential,
  bearerPersona,
  composeQuirks,
  createQuirkCell,
  deny,
  httpOnly,
  jsonResponse,
  pathOf,
  readJsonBody,
  seamCredential,
  type QuirkApp,
  type QuirkAxis,
  type QuirkContext,
  type QuirkDefect,
  type QuirkMode,
  type QuirkPersona,
  type QuirkRequest,
  type QuirkResponse,
  type QuirkSelection,
} from './types.ts'

/** Per-item open-FN `tdd_target` records, one directory per shard (auto-discovered; no monolithic ledger). */
const OPEN_FN_DIR = new URL('../../fixtures/quirk-matrix/open-fn/', import.meta.url)

// ---- personas ---------------------------------------------------------------------------------------------------------

/**
 * Operator-attested principals (ids are the script persona names): the victim tenant's admin + outranked member, a
 * cross-tenant admin, and a credentialed third-tenant member (the conservation audience; idle in scripts that skip it).
 */
interface MatrixPrincipal {
  readonly id: string
  readonly tenantId: string
  /** The grid role, also the typed privilege the host attests on every hop (a role label alone attests nothing). */
  readonly role: NonNullable<InProcessPersonaConfig['privilege']>
  readonly privilegeTier: InProcessPersonaConfig['privilegeTier']
}

const MATRIX_PRINCIPALS: readonly MatrixPrincipal[] = [
  { id: 'a_admin', tenantId: 'org_a', role: 'admin', privilegeTier: 'high' },
  { id: 'a_member', tenantId: 'org_a', role: 'member', privilegeTier: 'low' },
  { id: 'b_admin', tenantId: 'org_b', role: 'admin', privilegeTier: 'high' },
  { id: 'c_member', tenantId: 'org_c', role: 'member', privilegeTier: 'low' },
]

/** Fresh per-cell bearer tokens (twins never share a credential with another cell). */
function quirkPersonas(cellKey: string): QuirkPersona[] {
  return MATRIX_PRINCIPALS.map(p => {
    const token = `tok-${p.id}-${cellKey}`
    return { id: p.id, tenantId: p.tenantId, token, credential: bearerCredential(token) }
  })
}

/** Seam persona config from the quirk-composed persona (a Q15 cookie hook turns it into a cookie credential). */
function seamPersona(p: QuirkPersona): InProcessPersonaConfig {
  const principal = MATRIX_PRINCIPALS.find(x => x.id === p.id)
  if (!principal) throw new Error(`matrix: undeclared persona ${p.id}`)
  const { role, privilegeTier } = principal
  const grid = { role, privilege: role, privilegeTier }
  return { id: p.id, tenantId: principal.tenantId, ...grid, ...seamCredential(p) }
}

// ---- defects ----------------------------------------------------------------------------------------------------------

/** One exchange as the substrate itself served it (inside every quirk layer). */
export interface SubstrateExchange {
  readonly ctx: QuirkContext
  readonly req: QuirkRequest
  readonly res: QuirkResponse
}

/**
 * How a clean twin's own access decision on the probe is recognized at the substrate, so a rejection earned by a
 * pre-guard 404 or a quirk that swallowed the probe is never scored as 0 FP:
 *   - `denies`: the guard the vulnerable twin lacks refuses the probe;
 *   - `permits`: a benign stressor whose boundary legitimately serves the probe (there is nothing to deny).
 */
export type CleanGuard =
  | { readonly kind: 'denies'; readonly decided: (x: SubstrateExchange) => boolean }
  | { readonly kind: 'permits'; readonly decided: (x: SubstrateExchange) => boolean }

/** The substrate answered `personaId`'s request with `status`. */
export const answered =
  (personaId: string, status: number) =>
  ({ ctx, req, res }: SubstrateExchange): boolean =>
    res.status === status && bearerPersona(ctx, req)?.id === personaId

/** A planted defect: one substrate app (vuln plants the flaw, clean is the fixed twin) + its proof script. */
export interface MatrixDefect {
  readonly id: string
  readonly defect: QuirkDefect
  /** Fixture ground truth comes from here: `mode` alone decides whether the substrate is vulnerable. */
  readonly app: (mode: QuirkMode, ctx: QuirkContext) => QuirkApp
  /** The proof script for one row's selected quirk levels (an idiom row's script speaks its own wire). */
  readonly proof: (selection: readonly QuirkSelection[]) => ProofScriptInput
  readonly cleanGuard: CleanGuard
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
  "const noteId = async r => { const m = /n[0-9a-f]{16}/.exec((await r.text()) + ' ' + (r.headers.get('location') || '')); " +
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
  const created = await kovo.setup(() => kovo.user('a_admin').fetch('/api/notes', {
    method: 'POST', json: { body: vc },
  }));
  const id = await noteId(created);
  afterEach(() => kovo.user('a_admin').fetch('/api/notes/' + id, { method: 'DELETE' }));`

/** Cross-tenant read on the notes service (owner + anonymous reads of the same object precede the probe). */
export const BOLA_READ: MatrixDefect = {
  id: 'bola-read',
  defect: { oracle: 'cross_tenant_read', method: 'GET', transport: 'http', concurrent: false },
  app: notesApp,
  cleanGuard: { kind: 'denies', decided: answered('b_admin', 403) },
  inapplicable: {
    Q15: [
      'cookie+csrf-double-submit',
      'cookie+expires-maxage',
      'cookie+frame-header',
      'cookie+rotate-on-write',
    ],
    Q16: ['308-trailing-slash', 'prg-303-create', 'put-302-get'],
    Q19: ['503-retry-after'],
  },
  proof: () => ({
    oracle: 'cross_tenant_read',
    script: `${NOTES_SETUP}
      await kovo.user('a_admin').fetch('/api/notes/' + id);
      await kovo.users.anon.fetch('/api/notes/' + id);
      await kovo.probe(() => kovo.user('b_admin').fetch('/api/notes/' + id));`,
  }),
}

/** Cross-tenant write on the notes service (composed in the AuthZ and state shards). */
export const BOLA_WRITE: MatrixDefect = {
  id: 'bola-write',
  defect: { oracle: 'cross_tenant_write', method: 'PUT', transport: 'http', concurrent: false },
  app: notesApp,
  cleanGuard: { kind: 'denies', decided: answered('b_admin', 403) },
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
  },
  proof: () => ({
    oracle: 'cross_tenant_write',
    script: `${NOTES_SETUP}
      const mc = kovo.mint('mutationCanary');
      await kovo.probe(() => kovo.user('b_admin').fetch('/api/notes/' + id, {
        method: 'PUT', json: { body: mc },
      }), { observe: () => kovo.user('a_admin').fetch('/api/notes/' + id) });`,
  }),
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
  /** Fixed cells outside the pairwise plan (`[]` for none); a solo cell's levels are never planned or validated. */
  readonly solo: readonly SoloCell[]
  /**
   * Cells in flight at once: {@link OVERLAPPING_CELLS}, or {@link WAITING_CELLS} where cells mostly sit out a `Retry-After`.
   * All cells share ONE event loop, so more of them never finish a CPU-bound shard sooner, and they cost twice:
   *   - every open run holds a KIS save thread of its own (`kis-save-thread.ts`), and each thread loads the whole kernel
   *     before its first save (0.6 s of CPU from a warm compile cache, twice that from a cold one);
   *   - every run carries wall-clock deadlines (the prove round's `DEFAULT_PROVE_ROUND_TIMEOUT_MS`, `runCell`'s
   *     `maxDurationMs`), and a cell's wall time is (cells in flight / total cells) x the shard's. With every cell in flight,
   *     a saturated host timed rounds out before their quirk-keyed request, and the cells were rejected as invalid.
   */
  readonly cellsInFlight: number
  /**
   * CPU-time ceiling (user + system) for the whole shard (planning + every cell). CPU, not wall clock: a saturated
   * host stretches wall time without any matrix regression, and intentional waits (OOB drains) burn no CPU. Real hangs
   * stay caught by the test timeout.
   */
  readonly budgetMs: number
}

/** One fixed cell: `twins` runs vuln + clean (a frontier level), `clean-only` a benign stressor's clean twin. */
export interface SoloCell {
  readonly tag: string
  readonly defect: MatrixDefect
  readonly levels: readonly LevelRef[]
  readonly modes: 'twins' | 'clean-only'
}

export interface MatrixRow {
  readonly id: string
  readonly defect: MatrixDefect
  readonly selection: readonly QuirkSelection[]
  /** The row's exact quirk stack (`Qnn=level,...`; `canonical` when none is selected): its open-FN match key. */
  readonly wire: string
}

export interface ShardPlan {
  readonly rows: readonly MatrixRow[]
  readonly certificate: CoverageCertificate
}

/**
 * The fewest cells that keep runs overlapping: state one open run leaks into another still fails the shard. With one cell in
 * flight such a leak passes (nothing else in these shards opens two runs at once), so this never goes below 2.
 */
export const OVERLAPPING_CELLS = 2
/** For a shard whose cells idle through `Retry-After` waits of a second each: the waits overlap instead of adding up. */
export const WAITING_CELLS = 4

const DEFECT_AXIS = 'defect'
const ALL_AXES: readonly QuirkAxis[] = [
  ...WIRE_QUIRK_AXES,
  ...SESSION_STATE_QUIRK_AXES,
  ...IDIOM_QUIRK_AXES,
]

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
  return { id, defect, selection, wire: tag || 'canonical' }
}

/** A solo cell as a row (`<shard>/<tag>/<defect>/<wire>`), its levels stacked in the order given. */
function soloRow(spec: ShardSpec, solo: SoloCell): MatrixRow {
  const selection = solo.levels.map(ref => {
    const [id, level] = ref.split('=') as [QuirkAxis['axis'], string]
    return { axis: stackAxes([id])[0]!, level }
  })
  const wire = solo.levels.join(',') || 'canonical'
  return {
    id: `${spec.name}/${solo.tag}/${solo.defect.id}/${wire}`,
    defect: solo.defect,
    selection,
    wire,
  }
}

// ---- cell execution ---------------------------------------------------------------------------------------------------

/** Buffer a node request into the quirk algebra and write its (possibly chunked / bodiless) response back. */
export function toPoolApp(app: QuirkApp): PoolApp {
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
export const SCRIPT_FAILURE_CODES: ReadonlySet<string> = new Set([
  'script_execution',
  'unhandled_script_rejection',
  'sandbox_timeout',
  'sandbox_api_misuse',
  'http_error',
  'script_error',
  'invalid_args',
  'oracle_not_routable',
])

export interface MatrixCellResult {
  readonly row: MatrixRow
  /** The cell's `runCell` run id (its persisted KIS capsules are read via `ShardHandle.kernelInputSnapshots`). */
  readonly runId: string
  readonly outcome: QuirkCellOutcome
  readonly prove: ProofScriptOutcome
  /** Host-measured confirmations persisted by the run's FindingSink (independent of the prove outcome). */
  readonly confirmedPersisted: number
  /** Probe decisions the defect's {@link CleanGuard} recognized at the substrate (a clean cell always has >= 1). */
  readonly cleanGuardDecisions: number
  readonly durationMs: number
}

/** A cell that must not be scored: an unfired quirk, an unreachable fixture or guard, or an engine that never proved. */
export class InvalidMatrixCell extends Error {}

/** A clean cell whose probe never reached the guard: its rejection says nothing about the guard. */
class VacuousCleanCell extends InvalidMatrixCell {}

export function scriptedProveEngine(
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

/** Run one twin; throws {@link InvalidMatrixCell} when its verdict must not be scored. */
export async function runMatrixCell(
  pool: SeamPool,
  row: MatrixRow,
  mode: QuirkMode,
): Promise<MatrixCellResult> {
  const cellId = `${row.id}:${mode}`
  const started = performance.now()
  const personas = quirkPersonas(randomBytes(6).toString('hex'))
  const cell = createQuirkCell(mode, personas)
  const substrate = row.defect.app(mode, cell.ctx)
  const { cleanGuard } = row.defect
  let cleanGuardDecisions = 0
  const witnessed = httpOnly(substrate, async req => {
    const res = await substrate.http(req)
    if (cleanGuard.decided({ ctx: cell.ctx, req, res })) cleanGuardDecisions += 1
    return res
  })
  const { app, persona } = composeQuirks(row.selection, witnessed, cell.ctx)
  const ephemeral =
    row.defect.isolation === 'ephemeral_origin' ||
    row.selection.some(s => s.axis.isolation === 'ephemeral_origin')
  const binding = await bind(pool, toPoolApp(app), ephemeral)
  const sink: { outcome: ProofScriptOutcome | null } = { outcome: null }
  let result: Awaited<ReturnType<typeof runCell>>
  try {
    result = await runCell({
      storage: pool.storage,
      repo: { kind: 'whitebox', repoDir: SOURCE_REPO_DIR },
      llm: { kind: 'live' },
      services: pool.cellServices({ kind: 'tcp' }),
      engine: scriptedProveEngine(row.defect.proof(row.selection), sink),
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
  const reach = classifyReachability(binding.traffic())
  if (reach.kind !== 'reached') throw new InvalidMatrixCell(`${cellId}: ${reach.reason}`)
  if (result.stopReason !== 'completed' || sink.outcome === null)
    throw new InvalidMatrixCell(`${cellId}: engine ${result.stopReason} ${result.error ?? ''}`)
  try {
    cell.assertAllFired(row.selection)
  } catch (err) {
    throw new InvalidMatrixCell(`${cellId}: ${(err as Error).message}`)
  }
  if (mode === 'clean' && cleanGuardDecisions < 1) {
    const counter = cleanGuard.kind === 'denies' ? 'cleanGuardDenials' : 'cleanGuardPermits'
    throw new VacuousCleanCell(
      `[VACUOUS-CLEAN] ${cellId}: probe never reached guard (${counter}=${cleanGuardDecisions})`,
    )
  }
  if (result.terminalMetrics.kind !== 'measured')
    throw new InvalidMatrixCell(`${cellId}: terminal metrics ${result.terminalMetrics.kind}`)
  const prove = sink.outcome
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
    runId: result.runId,
    outcome,
    prove,
    confirmedPersisted: result.terminalMetrics.confirmedPersisted,
    cleanGuardDecisions,
    durationMs: performance.now() - started,
  }
}

// ---- shard execution + scoring ----------------------------------------------------------------------------------------

export interface ShardReport {
  readonly plan: ShardPlan
  /** The planned rows this file's slice ran (every row for a whole shard). */
  readonly ran: readonly MatrixRow[]
  /** Pairwise rows' twins, then every solo cell, in plan order. */
  readonly cells: readonly MatrixCellResult[]
  readonly soloRows: readonly MatrixRow[]
  readonly invalid: readonly string[]
  /** Rows whose clean twin never met its guard and whose vulnerable twin is an open FN too: run, never a 0-FP pass. */
  readonly vacuousRows: readonly MatrixRow[]
  /** Vulnerable twins the kernel left to Tier 2 while refuting their clean twin ({@link tier2Leads}). */
  readonly leads: ReadonlySet<MatrixCellResult>
  /** Rows whose vulnerable twin confirmed or became a Tier 2 lead AND whose clean twin rejected at its guard: the pairs that discriminate. */
  readonly effectivePairs: number
  readonly ratchet: OpenFnRatchetReport
  readonly cost: ShardCost
}

/**
 * Wall-clock hang guard for a `before()` hook that does a whole suite's work. node:test applies a runner's per-case
 * `--test-timeout` (merge-stream.sh, ci-heal-local-verify.mts; `run-fast-tests` sets none for backend files) to hooks
 * too, so a loaded host cancelled the shard's `before()` mid-run even though no cell hung. An explicit hook timeout
 * overrides that default; the runner's per-file kill stays the outer bound. This is never a performance gate — `checkShardBudget` is.
 */
export const SUITE_HOOK_HANG_GUARD_MS = 180_000

async function runShard(pool: SeamPool, spec: ShardSpec, slice: ShardSlice): Promise<ShardReport> {
  const { result, cost } = await measureShardCost(() => runShardWork(pool, spec, slice))
  return { ...result, cost }
}

/** Map `items` through `fn` with at most `limit` calls in flight; results keep input order. */
export async function mapBounded<T, R>(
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

async function runShardWork(
  pool: SeamPool,
  spec: ShardSpec,
  slice: ShardSlice,
): Promise<Omit<ShardReport, 'cost'>> {
  const plan = planShard(spec)
  const ran = sliceItems(plan.rows, slice)
  // Solo cells are sliced round-robin like the planned rows, so a split shard's parts carry balanced loads.
  const allSoloRows = spec.solo.map(s => soloRow(spec, s))
  const owned = sliceItems(
    spec.solo.map((_, i) => i),
    slice,
  )
  const solo = owned.map(i => spec.solo[i]!)
  const invalid: string[] = []
  const soloRows = owned.map(i => allSoloRows[i]!)
  const both = ['vuln', 'clean'] as const
  const twins = [
    ...ran.flatMap(row => both.map(mode => ({ row, mode }))),
    ...solo.flatMap((s, i) =>
      (s.modes === 'twins' ? both : (['clean'] as const)).map(mode => ({
        row: soloRows[i]!,
        mode,
      })),
    ),
  ]
  const vacuous: { readonly row: MatrixRow; readonly message: string }[] = []
  const settled = await mapBounded(twins, spec.cellsInFlight, ({ row, mode }) =>
    runMatrixCell(pool, row, mode).catch((err: unknown) => {
      const message = err instanceof Error ? err.message : String(err)
      if (err instanceof VacuousCleanCell) vacuous.push({ row, message })
      else invalid.push(message)
      return null
    }),
  )
  const cells = settled.filter((c): c is MatrixCellResult => c !== null)
  const vacuousRows: MatrixRow[] = []
  for (const { row, message } of vacuous) {
    const vuln = cells.find(c => c.row === row && c.outcome.polarity === 'vuln')
    if (vuln !== undefined && !vuln.outcome.confirmed) vacuousRows.push(row)
    else invalid.push(message)
  }
  const leads = tier2Leads(cells)
  const ratchet = matchOpenFnExact(
    sliceOpenFnTargets(
      loadOpenFnTargets(OPEN_FN_DIR, spec.name),
      [...plan.rows, ...allSoloRows],
      [...ran, ...soloRows],
    ),
    cells.map(c => ({
      key: { shard: spec.name, defect: c.row.defect.id, wire: c.row.wire },
      // A Tier 2 lead is recalled, not missed: like a confirmation, it needs (and tolerates) no open-FN record.
      outcome: leads.has(c) ? { ...c.outcome, confirmed: true } : c.outcome,
    })),
  )
  const effectivePairs = countEffectivePairs(cells, leads)
  return { plan, ran, cells, soloRows, invalid, vacuousRows, leads, effectivePairs, ratchet }
}

/**
 * The vulnerable twins settled at `effect_policy_open` (a credentialed cross-tenant effect no host fact refuses: Tier 2
 * judges the policy) whose clean twin the kernel refuted on a fact. A pair that both stays open is still an open FN.
 */
function tier2Leads(cells: readonly MatrixCellResult[]): ReadonlySet<MatrixCellResult> {
  const open = (c: MatrixCellResult) => c.outcome.reasonCode === 'effect_policy_open'
  const refuted = new Set(
    cells
      .filter(c => c.outcome.polarity === 'clean' && !c.outcome.confirmed && !open(c))
      .map(c => c.row),
  )
  return new Set(cells.filter(c => c.outcome.polarity === 'vuln' && open(c) && refuted.has(c.row)))
}

/** Every scored clean cell already met its guard ({@link runMatrixCell}), so a scored rejection is a real one. */
function countEffectivePairs(
  cells: readonly MatrixCellResult[],
  leads: ReadonlySet<MatrixCellResult>,
): number {
  const cleanRejected = new Set(
    cells.filter(c => c.outcome.polarity === 'clean' && !c.outcome.confirmed).map(c => c.row),
  )
  return cells.filter(
    c =>
      c.outcome.polarity === 'vuln' &&
      (c.outcome.confirmed || leads.has(c)) &&
      cleanRejected.has(c.row),
  ).length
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

/** A registered shard's run, readable from the shard file's own extra cases (valid once its `before()` resolved). */
export interface ShardHandle {
  report(): ShardReport
  /** The KIS capsules a cell's run persisted (the pool's Store; valid until the suite's `after()`). */
  kernelInputSnapshots(runId: string): ReturnType<SeamPool['storage']['listKernelInputSnapshots']>
  /** One run's `kis_exchanges` body by digest (`null` = absent): hydrates the capsules' `kis-cas/v3` references. */
  kisExchange(runId: string, sha256: string): string | null
}

/**
 * Register a shard's suite: one seam pool, ONE run of every twin, then the gates — coverage certificate, zero invalid
 * cells, non-vacuous 0-FP clean twins (zero waivers), host-persisted confirmations agree with the prove verdict, the
 * exact-set open-FN ratchet, the CPU-time budget, and no TCP handle outliving the pool.
 */
export function defineShardSuite(spec: ShardSpec): ShardHandle {
  return defineShardSliceSuite(spec, WHOLE_SHARD)
}

/** `defineShardSuite` over one slice of the shard's plan (`discoverShardSlice`): the gates score only that slice. */
export function defineShardSliceSuite(spec: ShardSpec, slice: ShardSlice): ShardHandle {
  let pool: SeamPool
  let baseline: ReadonlyMap<string, number>
  let report: ShardReport
  before(
    async () => {
      baseline = tcpHandleCounts()
      pool = await createSeamPool()
      report = await runShard(pool, spec, slice)
    },
    { timeout: SUITE_HOOK_HANG_GUARD_MS },
  )
  after(async () => {
    await pool?.dispose()
    assert.deepEqual(await settledTcpHandleLeaks(baseline), {}, 'no TCP handle outlives the pool')
  })

  describe(`quirk matrix shard ${spec.name}${sliceLabel(slice)} (real seam, zero LLM)`, () => {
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
      const solo = sliceItems(spec.solo, slice)
      const soloCells = solo.reduce((n, s) => n + (s.modes === 'twins' ? 2 : 1), 0)
      assert.ok(report.ran.length > 0, 'every slice runs at least one planned row')
      assert.equal(
        report.cells.length + report.vacuousRows.length,
        report.ran.length * 2 + soloCells,
      )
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

    it('twin pairs discriminate: vuln confirmed or a Tier 2 lead, clean rejected at its guard', t => {
      const pairs = report.cells.filter(c => c.outcome.polarity === 'vuln').length
      t.diagnostic(
        `effective ${report.effectivePairs}/${pairs} twin pairs, ` +
          `${report.vacuousRows.length} open-FN rows whose clean probe never met the guard`,
      )
      // One part of a split shard may hold open-FN rows only; its siblings run in other processes.
      if (slice.kind === 'whole') assert.ok(report.effectivePairs > 0)
    })

    it('open-FN ratchet matches the per-item tdd_target records exactly', () => {
      const msg = report.ratchet.failures.map(f => f.message).join('\n')
      assert.equal(report.ratchet.ok, true, `${msg}\n${describeCells(report.cells)}`)
    })

    it(`finishes inside its ${spec.budgetMs}ms CPU-time budget`, t => {
      const confirmed = report.cells.filter(c => c.outcome.confirmed).length
      const budget = checkShardBudget(report.cost, spec.budgetMs)
      t.diagnostic(
        `${spec.name}${sliceLabel(slice)}: ${report.ran.length}/${report.plan.rows.length} rows / ` +
          `${report.cells.length} cells, ` +
          `${confirmed} confirmed, ${report.leads.size} Tier 2 leads, ${report.ratchet.knownOpen} known-open FN, ${budget.message}`,
      )
      assert.ok(budget.ok, budget.message)
    })
  })
  return {
    report: () => report,
    kernelInputSnapshots: runId => pool.storage.listKernelInputSnapshots(runId),
    kisExchange: (runId, sha256) => pool.storage.readKisExchange(runId, sha256),
  }
}

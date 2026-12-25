/**
 * `kovo-db-plant`: the access-matrix DB-plant checkpoint over running sandbox labs (MATRIX-CHECKPOINT: a).
 *
 * Per bug in `--spec <file.json>`: the lab `DbPlant` port (`createDbPlant`, every engine argv admitted by the
 * SANDBOX-RULE grammar and run through `runEngineArgv` under the `lab` role; no shell, no host DB port) introspects the
 * lab DB's declared schema and plants a fresh `kovo_tc_` canary by UPDATE into the named existing cell. The owner's
 * own loopback wire readback, then the other tenant's probe request, are recorded and the planted canary is bound
 * through `bindDbPlantedCanaryToOwnerReadback` (the one planted-seed binder prove-host settlement uses). Output is one
 * table row per bug: `planted`, `owner_readback_bound`, `failure_reason`. The probe response is never judged here.
 *
 * Spec (operator-owned lab fixture; header values are lab persona credentials and are never printed):
 *   { "bugs": [ { "id", "db": { "engine": "postgres" | "mysql" | "mariadb", "container", "user", "database",
 *     "passwordEnv"? } | { "engine": "sqlite", "container", "file" }, "cell": { "table", "pk", "column" },
 *     "scope": { "kind": "intra_tenant" } | { "kind": "cross_tenant", "tenantRoot": { "table", "pk" } },
 *     "owner": { "tenant", "persona", "url", "headers" }, "probe": { "tenant", "persona", "url", "headers" } } ] }
 *
 * Exit (`--spec`) 0 every bug planted and bound, 1 any bug failed, 2 usage / spec error.
 *
 * `--auto` (MATRIX-WIRE a, lab startup): the ONE entrypoint external lab harnesses call right after boot / seed and
 * before `kovo scan --personas <out.json>`. By default it is READ-ONLY: it never writes the lab DB, and only the
 * `--adopt-markers` seed adoption below attests rows the app already holds (`outcome: "adopt_only"`). `--plant` opts in to
 * SQL planting: it loads the `0600` persona bundle, finds the lab's SQL DB container(s) in
 * the compose project (`--compose-project`, else the project of the container publishing the personas' loopback
 * origin), inserts one fresh FK-owned marker row per persona and table (`runLabDbPlantStartup`; never an app row) and
 * writes the bundle with the planted `kovo_tc_` markers merged into each owner's `canaryMarkers` (`--write-personas`,
 * default in place; `0600`, re-validated by the persona-bundle loader). The publishing container is found
 * engine-neutrally (`ps -q` + `inspect .NetworkSettings.Ports`, identical on Docker and rootless Podman). Without
 * `--runtime` the engine is auto-detected (`resolveLabRuntime`: `KOVO_ORG_DOCKER_BIN` / `KOVO_DOCKER_BIN`, else the
 * `DOCKER_HOST` / default / rootless Podman endpoint serving running containers, classified by its own documents). No lab
 * provenance / no DB writes the bundle unchanged and exits 0 with the typed skip reason; a failed or malformed engine
 * CLI call (`engine_unavailable`, never folded into `outside_lab_provenance`) writes it unchanged and exits 1; only
 * usage / bundle errors exit 2. `--expect-plant` (requires `--plant`; the lab configured DB planting): any skip, or zero planted rows,
 * fails closed instead: prints the `infra_db_plant_skipped:<reason>` token (`LabDbPlantSkippedError`, counted by the
 * babysitter's `dbPlantSkipped` class, which refuses GREEN) on stderr and exits 1. `--whoami-path` + `--whoami-pointer`
 * (`scripts/lib/db-plant-whoami.mts`) declare the app's authenticated current-user readback: each static persona's
 * value at the pointer replaces its synthetic handle as its planting identity (typed per-persona failure reasons).
 * The planted report carries the `lab_db_plant.rows_owner_wire_visible` / `lab_db_plant.wave2_rows_planted` /
 * `lab_db_plant.sequences_bumped` counters: before planting, every integer key counter of each lab DB (Postgres
 * sequences, MySQL / MariaDB `AUTO_INCREMENT`, SQLite `sqlite_sequence`) is raised upward to a random 7-digit floor
 * so keys the app mints for fresh records never repeat short warmup tokens (`telemetry.sequencesBumped`, per-database
 * `sequenceFloor` with typed per-counter skips). `--adopt-markers <file.json>` (`scripts/lib/db-plant-adopt.mts`) also
 * attests PRE-EXISTING seed rows holding operator-named markers (`runLabSeedAdoption`: the live lab DB must prove the
 * row, its marker column and its owner persona) into the owners' `plantedRows`; when no marker is adopted, any refused
 * or unchecked marker exits 1, and a PARTIAL adoption (some markers adopted and written, others refused / unchecked)
 * exits 3 (`ADOPTION_PARTIAL_EXIT_CODE`), never 0 (full success) or 2 (usage / crash). `--adopt-bundle-markers` also
 * requests the bundle's own unadopted `canaryMarkers` (exit 0 keeping every proven row; 1 on `engine_unavailable`).
 * After rows are planted, every
 * persona whose `--whoami-path` readback was `2xx` re-presents its credential (`scripts/lib/db-plant-rollback.mts`):
 * a session the plant broke deletes every planted row again, keeps the bundle unchanged and exits 1.
 */
import { createHash } from 'node:crypto'
import { chmodSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { z } from 'zod'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import {
  type LabRuntimeRequest,
  type LabRuntimeResolution,
  resolveLabRuntime,
} from '../src/server/runtime/lab/lab-container-runtime.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbPlant,
  type DbPlantRequest,
} from '../src/server/runtime/lab/db-plant.ts'
import {
  composeProjectLabels,
  type LabContainerRuntime,
  type LabDbPlantExpectation,
  type LabDbPlantReport,
  LabDbPlantSkippedError,
  type LabDbPlantStartupOutcome,
  type LabDbScope,
  runLabDbPlantStartup,
  settleLabDbPlant,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { runLabSeedAdoption } from '../src/server/runtime/lab/lab-db-seed-adoption-run.ts'
import {
  loadPersonaBundleFile,
  type PersonaBundleEntry,
} from '../src/server/runtime/lab/persona-bundle.ts'
import { redact } from '../src/server/redact.ts'
import { bindDbPlantedCanaryToOwnerReadback } from '../src/server/verify/coding-prove/prove-db-plant-binding.ts'
import { tryParseJson } from '../src/server/verify/coding-prove/prove-handle-subst.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { norm } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import {
  adoptionExitOf,
  adoptionReport,
  adoptRequestsOf,
  mergeRowMaps,
  adoptRequestSourceOf,
  type AdoptRequestSource,
} from './lib/db-plant-adopt.mts'
import { ownerReadbackPortOf } from './lib/db-plant-owner-readback.mts'
import { postPlantLiveness, rollbackDiagnostic, rollbackPlant } from './lib/db-plant-rollback.mts'
import {
  plantPersonaOf,
  readPersonaWhoami,
  type WhoamiOutcome,
  type WhoamiReadback,
  whoamiReadbackOf,
} from './lib/db-plant-whoami.mts'

const USAGE =
  'Usage: node scripts/kovo-db-plant.mts --spec <bugs.json> [--json]\n' +
  '       node scripts/kovo-db-plant.mts --auto --personas <in.json> [--write-personas <out.json>] ' +
  '[--compose-project <project>] [--runtime podman|docker] [--plant [--expect-plant]] [--json]\n' +
  '         [--adopt-markers <markers.json>] [--adopt-bundle-markers]\n' +
  '         [--whoami-path <current-user path> --whoami-pointer <JSON pointer of its identity>]'
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(['127.0.0.1', 'localhost', '[::1]'])

const RowRef = z.object({ table: z.string().min(1), pk: z.string().min(1) }).strict()
const Actor = z
  .object({
    tenant: z.string().min(1),
    persona: z.string().min(1),
    url: z.string().url(),
    headers: z.record(z.string(), z.string()),
  })
  .strict()
const Db = z.discriminatedUnion('engine', [
  z
    .object({
      engine: z.enum(['postgres', 'mysql', 'mariadb']),
      container: z.string().min(1),
      user: z.string().min(1),
      database: z.string().min(1),
      passwordEnv: z.string().min(1).optional(),
    })
    .strict(),
  z
    .object({ engine: z.literal('sqlite'), container: z.string().min(1), file: z.string().min(1) })
    .strict(),
])
const Bug = z
  .object({
    id: z.string().min(1),
    db: Db,
    cell: RowRef.extend({ column: z.string().min(1) }).strict(),
    scope: z.discriminatedUnion('kind', [
      z.object({ kind: z.literal('intra_tenant') }).strict(),
      z.object({ kind: z.literal('cross_tenant'), tenantRoot: RowRef }).strict(),
    ]),
    owner: Actor,
    probe: Actor,
  })
  .strict()
const Spec = z.object({ bugs: z.array(Bug).min(1) }).strict()
type BugSpec = z.infer<typeof Bug>
type ActorSpec = z.infer<typeof Actor>

interface MatrixCheckpointRow {
  readonly bug: string
  readonly planted: boolean
  readonly ownerReadbackBound: boolean
  readonly failureReason: string | null
}

function connectionOf(db: BugSpec['db'], env: NodeJS.ProcessEnv): DbConnection {
  if (db.engine === 'sqlite') return db
  const { passwordEnv, ...rest } = db
  if (passwordEnv === undefined) return { ...rest, auth: { kind: 'container_local' } }
  const password = env[passwordEnv]
  if (password === undefined || password === '')
    throw new Error(`db.passwordEnv ${passwordEnv} is unset`)
  return { ...rest, auth: { kind: 'password_env', password } }
}

function assertLoopback(actor: ActorSpec, what: string): void {
  const url = new URL(actor.url)
  if (!/^https?:$/.test(url.protocol) || !LOOPBACK_HOSTS.has(url.hostname))
    throw new Error(`${what}.url must be a loopback lab origin (got ${url.origin})`)
}

/** One credential identity per actor header set (sorted lower-cased name/value pairs). */
function credentialFingerprint(headers: Readonly<Record<string, string>>): string | null {
  const pairs = Object.entries(headers).map(([k, v]) => `${k.toLowerCase()}:${v}`)
  if (pairs.length === 0) return null
  return createHash('sha256').update(pairs.sort().join('\n')).digest('hex')
}

/** Issue `actor`'s GET over the loopback wire and record it as a prove exchange. */
async function recordGet(
  actor: ActorSpec,
  seq: number,
  roleTag: 'victimSetup' | 'probe',
  signal: AbortSignal,
): Promise<RecordedProveExchange> {
  const url = new URL(actor.url)
  const res = await fetch(url, { headers: actor.headers, redirect: 'manual', signal })
  const responseBody = await res.text()
  return {
    exchangeId: `db-plant-${roleTag}-${seq}`,
    seq,
    origin: url.origin,
    method: 'GET',
    path: url.pathname,
    pathAndQuery: `${url.pathname}${url.search}`,
    query: Object.fromEntries(url.searchParams),
    rawRequestUrl: url.href,
    rawRequestHeaders: actor.headers,
    rawRequestBody: undefined,
    requestHeaders: actor.headers,
    requestBody: undefined,
    requestJson: undefined,
    status: res.status,
    responseHeaders: Object.fromEntries(res.headers),
    responseBody,
    responseJson: tryParseJson(responseBody),
    actorPersona: actor.persona,
    actorTenant: actor.tenant,
    actorRole: null,
    credentialFingerprint: credentialFingerprint(actor.headers),
    roleTag,
    usedHandles: [],
  }
}

async function checkpointBug(
  bug: BugSpec,
  plant: DbPlant,
  signal: AbortSignal,
): Promise<MatrixCheckpointRow> {
  const row = (planted: boolean, bound: boolean, failureReason: string | null) => ({
    bug: bug.id,
    planted,
    ownerReadbackBound: bound,
    failureReason,
  })
  const req: DbPlantRequest = { cell: bug.cell, scope: bug.scope }
  const outcome = await plant.plant(req, signal)
  if (outcome.kind === 'refused') return row(false, false, `plant_refused:${outcome.reason}`)
  const readback = await recordGet(bug.owner, 1, 'victimSetup', signal)
  const probe = await recordGet(bug.probe, 2, 'probe', signal)
  const binding = bindDbPlantedCanaryToOwnerReadback(
    {
      plaintext: outcome.canary.plaintext,
      ownerTenant: norm(bug.owner.tenant),
      ownerPersonaIds: new Set([norm(bug.owner.persona)]),
      origin: {
        kind: 'db_plant_custody',
        row: { table: outcome.canary.cell.table, pk: outcome.canary.cell.pk },
      },
    },
    probe,
    [readback, probe],
  )
  return binding.kind === 'bound'
    ? row(true, true, null)
    : row(true, false, `${binding.code}:${binding.gap}`)
}

/** Plant + bind every spec bug (one `DbPlant` per distinct lab DB, so its planted-cell ledger spans the run). */
async function runMatrixCheckpoint(
  bugs: readonly BugSpec[],
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
): Promise<MatrixCheckpointRow[]> {
  const plants = new Map<string, DbPlant>()
  const rows: MatrixCheckpointRow[] = []
  for (const bug of bugs) {
    const key = JSON.stringify(bug.db)
    const plant =
      plants.get(key) ??
      createDbPlant(connectionOf(bug.db, env), {
        run: (argv, runSignal) => runEngineArgv(argv, runSignal, 'lab', env),
        readSession: { kind: 'startup_one_shot' },
      })
    plants.set(key, plant)
    try {
      rows.push(await checkpointBug(bug, plant, signal))
    } catch (error) {
      if (signal.aborted) throw error
      const reason = redact(
        error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      )
      rows.push({
        bug: bug.id,
        planted: false,
        ownerReadbackBound: false,
        failureReason: `error:${reason}`,
      })
    }
  }
  return rows
}

function formatTable(rows: readonly MatrixCheckpointRow[]): string {
  const lines = [
    'MATRIX-CHECKPOINT: a',
    '| bug | planted | owner_readback_bound | failure_reason |',
    '| --- | --- | --- | --- |',
  ]
  for (const r of rows)
    lines.push(`| ${r.bug} | ${r.planted} | ${r.ownerReadbackBound} | ${r.failureReason ?? '-'} |`)
  return lines.join('\n')
}

// ------------------------------------------------------------------------------------------------ --auto

interface AutoOptions {
  readonly personas: string
  readonly out: string
  readonly composeProject: string | null
  readonly runtime: LabRuntimeRequest
  readonly plant: PlantRequest
  readonly whoami: WhoamiReadback | null
  /** `--adopt-markers` requests and `--adopt-bundle-markers` (neither: no adoption requested). */
  readonly adopt: AdoptRequestSource
  readonly json: boolean
}

/** `--auto` default: read-only (no SQL write); `--plant` opts in to SQL planting under its `--expect-plant` expectation. */
type PlantRequest =
  | { readonly kind: 'read_only' }
  | { readonly kind: 'plant'; readonly expectation: LabDbPlantExpectation }

/** The plant step of one `--auto` run: never requested (read-only default), or the startup plant's outcome. */
type AutoPlantStep = { readonly kind: 'not_requested' } | LabDbPlantStartupOutcome

const engineExec = (env: NodeJS.ProcessEnv) => ({
  run: (argv: readonly string[], signal: AbortSignal) => runEngineArgv(argv, signal, 'lab', env),
  readSession: { kind: 'startup_one_shot' as const },
})

/** `autoScope` result: a lab scope, or a failed / malformed engine CLI call (never folded into `outside_lab`). */
type AutoScope =
  | { readonly kind: 'scope'; readonly scope: LabDbScope }
  | { readonly kind: 'engine_error'; readonly detail: string }

/** Lab scope of the bundle: loopback origins only, the named project or the one publishing the first origin. */
async function autoScope(
  entries: readonly PersonaBundleEntry[],
  opts: AutoOptions,
  runtime: LabContainerRuntime,
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
): Promise<AutoScope> {
  const outside = (reason: string): AutoScope => ({
    kind: 'scope',
    scope: { kind: 'outside_lab', reason },
  })
  const origins = [...new Set(entries.flatMap(e => e.originAllowlist))].map(o => new URL(o))
  const remote = origins.find(u => !LOOPBACK_HOSTS.has(u.hostname))
  if (remote !== undefined)
    return outside(`persona origin ${remote.origin} is not a loopback lab origin`)
  if (opts.composeProject !== null)
    return {
      kind: 'scope',
      scope: { kind: 'compose_project', project: opts.composeProject, runtime },
    }
  const first = origins[0]
  if (first === undefined) return outside('the bundle names no persona origin')
  const port = first.port || (first.protocol === 'https:' ? '443' : '80')
  let published: PublishedContainer[]
  try {
    published = await containersPublishing(port, engineExec(env), runtime, signal)
  } catch (error) {
    signal.throwIfAborted()
    return { kind: 'engine_error', detail: (error as Error).message }
  }
  const projects = [...new Set(published.flatMap(c => c.projects))]
  if (projects.length === 1)
    return {
      kind: 'scope',
      scope: { kind: 'compose_project', project: projects[0]!, runtime },
    }
  return outside(
    published.length === 0
      ? `no running container publishes host port ${port} of ${first.origin}`
      : `the ${published.length} container(s) publishing ${first.origin} name ${projects.length} compose projects`,
  )
}

/** Distinct non-empty compose project labels of one running container publishing the lab port. */
interface PublishedContainer {
  readonly projects: readonly string[]
}

/**
 * Running containers publishing host `port`, engine-neutral: `ps -q --no-trunc` then ONE `inspect` rendering each
 * container's `.NetworkSettings.Ports` (`{"<ctr>/<proto>": [{HostIp, HostPort}] | null}` on Docker AND Podman) plus
 * its compose labels. Docker-only `ps --filter publish=` is never used (Podman rejects it). Throws on a failed engine
 * call or any malformed line.
 */
async function containersPublishing(
  port: string,
  exec: ReturnType<typeof engineExec>,
  runtime: LabContainerRuntime,
  signal: AbortSignal,
): Promise<PublishedContainer[]> {
  const ids = (await exec.run(['ps', '-q', '--no-trunc'], signal)).split('\n').filter(Boolean)
  if (ids.length === 0) return []
  const labels = composeProjectLabels(runtime)
  const format =
    '[{{json .Id}},{{json .NetworkSettings.Ports}}' +
    labels.map(l => `,{{json (index .Config.Labels ${JSON.stringify(l)})}}`).join('') +
    ']'
  const lines = (await exec.run(['inspect', '--format', format, ...ids], signal))
    .split('\n')
    .filter(l => l.trim() !== '')
  if (lines.length !== ids.length)
    throw new Error(
      `container engine: inspect rendered ${lines.length} of ${ids.length} containers`,
    )
  return lines
    .map(inspectLine)
    .filter(c => c.hostPorts.has(port))
    .map(({ projects }) => ({ projects }))
}

/** One `inspect` line `[id, ports, ...labels]` (a missing label renders null / ""). */
function inspectLine(line: string): PublishedContainer & { readonly hostPorts: Set<string> } {
  const raw = JSON.parse(line) as unknown
  if (!Array.isArray(raw) || typeof raw[0] !== 'string')
    throw new Error('container engine: inspect line is not a [id, ports, ...labels] JSON array')
  const [, ports, ...labels] = raw as [string, unknown, ...unknown[]]
  return {
    hostPorts: hostPortsOf(ports),
    projects: [
      ...new Set(labels.filter((v): v is string => typeof v === 'string' && v.trim() !== '')),
    ],
  }
}

/** Host ports of one `.NetworkSettings.Ports` map (null: nothing published). */
function hostPortsOf(ports: unknown): Set<string> {
  const out = new Set<string>()
  if (ports === null) return out
  if (typeof ports !== 'object' || Array.isArray(ports))
    throw new Error('container engine: NetworkSettings.Ports is not a port map')
  for (const bindings of Object.values(ports as Record<string, unknown>)) {
    if (bindings === null) continue
    if (!Array.isArray(bindings))
      throw new Error('container engine: NetworkSettings.Ports binding list is not an array')
    for (const b of bindings as unknown[]) {
      const hostPort = (b as { HostPort?: unknown } | null)?.HostPort
      if (typeof hostPort !== 'string')
        throw new Error('container engine: NetworkSettings.Ports binding has no HostPort string')
      out.add(hostPort)
    }
  }
  return out
}

/**
 * The raw bundle with planted markers appended (deduplicated) to each owner's `canaryMarkers`, and each planted row's
 * host-attested `{ plaintext, table, pk }` handle to its `plantedRows` (one handle per marker; a re-plant replaces it).
 */
function mergeBundleMarkers(
  raw: unknown,
  rowsByPersona: ReadonlyMap<string, readonly PersonaPlantedRow[]>,
): unknown {
  const merge = (row: unknown): unknown => {
    if (typeof row !== 'object' || row === null || Array.isArray(row)) return row
    const entry = row as Record<string, unknown>
    const planted =
      typeof entry['handle'] === 'string' ? rowsByPersona.get(entry['handle']) : undefined
    if (planted === undefined) return row
    const prior = Array.isArray(entry['canaryMarkers']) ? (entry['canaryMarkers'] as unknown[]) : []
    const markers = planted.map(r => r.plaintext)
    const priorRows = Array.isArray(entry['plantedRows']) ? (entry['plantedRows'] as unknown[]) : []
    const kept = priorRows.filter(
      r => !markers.includes(String((r as { plaintext?: unknown } | null)?.plaintext)),
    )
    return {
      ...entry,
      canaryMarkers: [...new Set([...prior, ...markers])],
      plantedRows: [...kept, ...planted],
    }
  }
  if (Array.isArray(raw)) return raw.map(merge)
  const envelope = raw as { personas: unknown[] }
  return { ...envelope, personas: envelope.personas.map(merge) }
}

function writeBundle(path: string, value: unknown): void {
  const staged = `${path}.kovo-db-plant-${process.pid}`
  try {
    writeFileSync(staged, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600, flag: 'wx' })
    chmodSync(staged, 0o600)
    renameSync(staged, path)
  } finally {
    rmSync(staged, { force: true })
  }
}

/**
 * Refused plant rows per typed `DbPlantRefusal` (keys sorted), so a run that planted nothing names WHY every row was
 * refused instead of a bare `rowsRefused` count.
 */
function refusalsByReason(databases: readonly LabDbPlantReport[]): Record<string, number> {
  const counts = new Map<string, number>()
  for (const r of databases.flatMap(d => d.rows))
    if (r.status === 'refused') counts.set(r.reason, (counts.get(r.reason) ?? 0) + 1)
  return Object.fromEntries([...counts].sort(([a], [b]) => a.localeCompare(b)))
}

/**
 * The run's `lab_db_plant.*` counters: `rows_owner_wire_visible` counts the distinct planted rows held by a persona whose
 * planting identity its own authenticated wire readback attested (`--whoami-path`), `wave2_rows_planted` the rows
 * planted below an earlier wave's planted row, `rows_with_custody` the planted rows handed on as full `PlantedRowCustody`
 * (`== rowsPlanted`), `sequences_bumped` the integer key counters raised to their floor.
 */
function plantCounters(
  outcome: Extract<LabDbPlantStartupOutcome, { kind: 'planted' }>,
  whoami: readonly WhoamiOutcome[],
): Record<string, number> {
  const attested = new Set(whoami.flatMap(w => (w.kind === 'attested' ? [w.handle] : [])))
  const visible = new Set<string>()
  for (const [handle, rows] of outcome.plantedRowsByPersona)
    if (attested.has(handle)) for (const r of rows) visible.add(JSON.stringify([r.table, r.pk]))
  return {
    'lab_db_plant.rows_owner_wire_visible': visible.size,
    'lab_db_plant.rows_with_custody': outcome.telemetry.rowsWithCustody,
    'lab_db_plant.wave2_rows_planted': outcome.telemetry.wave2RowsPlanted,
    'lab_db_plant.sequences_bumped': outcome.telemetry.sequencesBumped,
  }
}

/** The report's engine line: which runtime planted and how it was chosen (never the CLI env itself). */
const runtimeReport = (r: LabRuntimeResolution) =>
  r.kind === 'resolved'
    ? { runtime: r.runtime, source: r.source }
    : { runtime: null, source: 'unavailable' }

function autoReport(
  outcome: AutoPlantStep,
  out: string,
  whoami: readonly WhoamiOutcome[],
  runtime: LabRuntimeResolution,
): Record<string, unknown> {
  if (outcome.kind === 'not_requested')
    return {
      mode: 'auto',
      engine: runtimeReport(runtime),
      outcome: 'adopt_only',
      whoami: whoami.map(secretFreeWhoami),
      personasFile: out,
    }
  if (outcome.kind === 'skipped')
    return {
      mode: 'auto',
      engine: runtimeReport(runtime),
      outcome: 'skipped',
      reason: outcome.reason,
      detail: redact(outcome.detail),
      whoami: whoami.map(secretFreeWhoami),
      personasFile: out,
    }
  return {
    mode: 'auto',
    engine: runtimeReport(runtime),
    outcome: 'planted',
    telemetry: outcome.telemetry,
    refusalsByReason: refusalsByReason(outcome.databases),
    counters: plantCounters(outcome, whoami),
    databases: outcome.databases.map(d => ({ ...d, container: d.container.slice(0, 12) })),
    whoami: whoami.map(secretFreeWhoami),
    personasFile: out,
  }
}

/** Report shape of one readback: the attested identity value itself is never echoed. */
const secretFreeWhoami = (w: WhoamiOutcome) =>
  w.kind === 'attested' ? { handle: w.handle, kind: w.kind } : w

/** One readback per persona (in bundle order); none when the operator declared no `--whoami-path`. */
async function readWhoami(
  entries: readonly PersonaBundleEntry[],
  readback: WhoamiReadback | null,
  signal: AbortSignal,
): Promise<WhoamiOutcome[]> {
  if (readback === null) return []
  const outcomes: WhoamiOutcome[] = []
  for (const e of entries) outcomes.push(await readPersonaWhoami(e, readback, signal))
  return outcomes
}

async function runAuto(opts: AutoOptions, signal: AbortSignal): Promise<number> {
  const entries = loadPersonaBundleFile(opts.personas)
  const raw = JSON.parse(readFileSync(opts.personas, 'utf8')) as unknown
  const resolved = await resolveLabRuntime(
    opts.runtime,
    process.env,
    (argv, env, s) => runEngineArgv(argv, s, 'lab', env),
    signal,
  )
  const env = resolved.kind === 'resolved' ? resolved.env : process.env
  const scoped: AutoScope =
    resolved.kind === 'resolved'
      ? await autoScope(entries, opts, resolved.runtime, env, signal)
      : { kind: 'engine_error', detail: resolved.detail }
  const whoami =
    scoped.kind === 'scope' && scoped.scope.kind === 'compose_project'
      ? await readWhoami(entries, opts.whoami, signal)
      : []
  const whoamiOf = new Map(whoami.map(w => [w.handle, w]))
  const outcome: AutoPlantStep =
    opts.plant.kind === 'read_only'
      ? { kind: 'not_requested' }
      : scoped.kind === 'engine_error'
        ? { kind: 'skipped', reason: 'engine_unavailable', detail: scoped.detail }
        : await runLabDbPlantStartup({
            exec: engineExec(env),
            scope: scoped.scope,
            personas: entries.map(e => plantPersonaOf(e, whoamiOf.get(e.handle) ?? null)),
            signal,
          })
  const rowsPlanted = outcome.kind === 'planted' ? outcome.telemetry.rowsPlanted : 0
  const liveness = await postPlantLiveness(entries, opts.whoami, whoami, rowsPlanted, signal)
  const lost = liveness.some(l => l.kind === 'lost')
  if (lost && outcome.kind === 'planted' && scoped.kind === 'scope') {
    // D4: the plant broke a persona's session: undo every planted row, keep the bundle unchanged, fail closed.
    const rollback = await rollbackPlant(engineExec(env), scoped.scope, outcome, signal)
    writeBundle(opts.out, raw)
    const failed = { ...autoReport(outcome, opts.out, whoami, resolved), liveness, rollback }
    if (opts.json) console.log(JSON.stringify(failed))
    process.stderr.write(rollbackDiagnostic(liveness, rollback))
    return 1
  }
  const planted = outcome.kind === 'planted' ? outcome.plantedRowsByPersona : new Map()
  const adopt = adoptRequestsOf(opts.adopt, entries)
  const adoption =
    adopt.requests.length === 0
      ? null
      : await runLabSeedAdoption({
          exec: engineExec(env),
          scope:
            scoped.kind === 'scope' ? scoped.scope : { kind: 'outside_lab', reason: scoped.detail },
          personas: entries.map(e => plantPersonaOf(e, whoamiOf.get(e.handle) ?? null)),
          requests: adopt.requests,
          ownerReadback: ownerReadbackPortOf(entries, adopt.requests),
          signal,
        })
  const adopted = adoption?.kind === 'adopted' ? adoption.adoptedRowsByPersona : new Map()
  const rows = mergeRowMaps(planted, adopted)
  writeBundle(opts.out, rows.size > 0 ? mergeBundleMarkers(raw, rows) : raw)
  loadPersonaBundleFile(opts.out)
  const report = {
    ...autoReport(outcome, opts.out, whoami, resolved),
    ...(liveness.length === 0 ? {} : { liveness }),
    ...(adoption === null ? {} : { adoption: adoptionReport(adoption, adopt.explicitCount) }),
  }
  if (opts.json) console.log(JSON.stringify(report))
  else if (outcome.kind === 'not_requested')
    console.log(
      'MATRIX-WIRE: a  db plant not requested (read-only; --plant opts in to SQL planting)',
    )
  else if (outcome.kind === 'skipped')
    console.log(`MATRIX-WIRE: a  db plant skipped (${outcome.reason}): ${redact(outcome.detail)}`)
  else {
    const t = outcome.telemetry
    const reasons = Object.entries(refusalsByReason(outcome.databases))
    console.log(
      `MATRIX-WIRE: a  planted ${t.rowsPlanted}, refused ${t.rowsRefused} (${t.engines.join(', ')})` +
        (reasons.length === 0
          ? ''
          : `  refusals: ${reasons.map(([r, n]) => `${r}=${n}`).join(', ')}`),
    )
    for (const [name, n] of Object.entries(plantCounters(outcome, whoami)))
      console.log(`  counter ${name}=${n}`)
    for (const d of outcome.databases)
      for (const r of d.rows)
        console.log(
          `  ${r.ownerPersona} ${r.table}.${r.col} ${r.status === 'planted' ? `[${r.pkCol}=${r.pkValue}] planted` : `refused:${r.reason}`}`,
        )
  }
  if (!opts.json)
    for (const w of whoami)
      console.log(`  whoami ${w.handle}: ${w.kind === 'failed' ? `failed:${w.reason}` : w.kind}`)
  if (!opts.json && adoption !== null)
    console.log(
      `MATRIX-WIRE: a  seed adoption ${JSON.stringify(adoptionReport(adoption, adopt.explicitCount))}`,
    )
  const adoptExit = adoption === null ? null : adoptionExitOf(adoption, adopt.explicitCount)
  if (adoptExit?.kind === 'exit') {
    process.stderr.write(adoptExit.diagnostic)
    return adoptExit.code
  }
  // An expected plant that skipped / planted 0 rows fails closed with the `infra_db_plant_skipped` token, exit 1.
  const settled =
    opts.plant.kind === 'plant' && outcome.kind !== 'not_requested'
      ? settleLabDbPlant(opts.plant.expectation, outcome)
      : { kind: 'ok' as const }
  if (settled.kind !== 'ok') {
    const err = new LabDbPlantSkippedError({ ...settled, detail: redact(settled.detail) })
    process.stderr.write(`kovo-db-plant: ${err.message}\n`)
    return 1
  }
  // Fail closed on a failed / malformed engine CLI call: the bundle is unchanged, the typed skip is reported, exit 1.
  const engineFailed =
    scoped.kind === 'engine_error' ||
    (outcome.kind === 'skipped' && outcome.reason === 'engine_unavailable')
  return engineFailed ? 1 : 0
}

/** `--runtime`; absent: auto-detected (`resolveLabRuntime`: engine CLI env, else the endpoint serving containers). */
function runtimeOf(value: string | undefined): LabRuntimeRequest {
  if (value === undefined) return { kind: 'auto' }
  if (value === 'docker' || value === 'podman') return { kind: 'declared', runtime: value }
  throw new Error(`--runtime must be podman or docker (got ${value})`)
}

/** `--plant` / `--expect-plant`: an expectation without the opt-in is a usage error (never an implied plant). */
function plantRequestOf(plant: boolean, expectPlant: boolean): PlantRequest {
  if (!plant) {
    if (expectPlant) throw new Error('--expect-plant requires --plant')
    return { kind: 'read_only' }
  }
  return {
    kind: 'plant',
    expectation: expectPlant ? { kind: 'expected' } : { kind: 'not_expected' },
  }
}

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: {
      spec: { type: 'string' },
      auto: { type: 'boolean', default: false },
      personas: { type: 'string' },
      'write-personas': { type: 'string' },
      'compose-project': { type: 'string' },
      runtime: { type: 'string' },
      plant: { type: 'boolean', default: false },
      'expect-plant': { type: 'boolean', default: false },
      'whoami-path': { type: 'string' },
      'whoami-pointer': { type: 'string' },
      'adopt-markers': { type: 'string' },
      'adopt-bundle-markers': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  })
  if (values.help) {
    console.log(USAGE)
    return 0
  }
  if (values.auto) {
    if (values.personas === undefined) throw new Error('--auto requires --personas <in.json>')
    if (values.spec !== undefined) throw new Error('--auto and --spec are exclusive')
    const opts: AutoOptions = {
      personas: values.personas,
      out: values['write-personas'] ?? values.personas,
      composeProject: values['compose-project'] ?? null,
      runtime: runtimeOf(values.runtime),
      plant: plantRequestOf(values.plant, values['expect-plant']),
      whoami: whoamiReadbackOf(values['whoami-path'], values['whoami-pointer']),
      adopt: adoptRequestSourceOf(values['adopt-markers'], values['adopt-bundle-markers']),
      json: values.json,
    }
    return withOperatorAbort(signal => runAuto(opts, signal))
  }
  if (values['adopt-markers'] !== undefined || values['adopt-bundle-markers'])
    throw new Error('--adopt-markers / --adopt-bundle-markers require --auto')
  if (values.plant || values['expect-plant'])
    throw new Error('--plant / --expect-plant require --auto')
  if (values.spec === undefined) throw new Error('--spec is required')
  const parsed = Spec.safeParse(JSON.parse(readFileSync(values.spec, 'utf8')) as unknown)
  if (!parsed.success) throw new Error(`invalid spec: ${parsed.error.message}`)
  for (const bug of parsed.data.bugs) {
    assertLoopback(bug.owner, `${bug.id}.owner`)
    assertLoopback(bug.probe, `${bug.id}.probe`)
    connectionOf(bug.db, process.env)
  }
  const bugs = parsed.data.bugs
  return withOperatorAbort(async signal => {
    const rows = await runMatrixCheckpoint(bugs, process.env, signal)
    console.log(values.json ? JSON.stringify({ checkpoint: 'a', rows }) : formatTable(rows))
    return rows.every(r => r.ownerReadbackBound) ? 0 : 1
  })
}

async function withOperatorAbort(body: (signal: AbortSignal) => Promise<number>): Promise<number> {
  const operator = new AbortController()
  const abort = (): void => operator.abort(new Error('kovo-db-plant interrupted by the operator'))
  process.once('SIGINT', abort)
  process.once('SIGTERM', abort)
  try {
    return await body(operator.signal)
  } finally {
    process.off('SIGINT', abort)
    process.off('SIGTERM', abort)
  }
}

try {
  process.exitCode = await main()
} catch (error) {
  process.stderr.write(
    `kovo-db-plant: ${redact(error instanceof Error ? error.message : String(error))}\n${USAGE}\n`,
  )
  process.exitCode = 2
}

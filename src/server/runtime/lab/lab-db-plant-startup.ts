/**
 * MATRIX-WIRE (a) part 1: lab-startup DB plant. Right after a lab is booted and seeded, plant one fresh `kovo_tc_`
 * marker per (persona, owned table) into a row the plant itself inserts, so every authenticated persona reaches the run
 * with `canaryMarkers` (Turn-0 planted-anchor note + `CodingProvePersonaInfo.seedMarkers`).
 *
 * Universal, schema-only attribution (no ORM adapters, no column-name wordlists, never an `UPDATE` of app state):
 *   1. Lab DB containers come from the compose project's container metadata, plus the DB containers its env names by a
 *      DNS alias on a shared network (`lab-db-anchor.ts`; engine image env contract, each key also via its
 *      `<KEY>_FILE` secret confined to a read-only `/run/*` mount; SQLite from a `sqlite:` / `file:` URL or a
 *      bare absolute path the env marks as SQLite, plus the SQLite files in the container's writable mounts / working
 *      directory, which also resolve env paths with unexpanded placeholders: `lab-db-discovery.ts`); a candidate counts
 *      only once the engine catalog introspects. A Postgres server whose `POSTGRES_DB` plants no row is planted in its
 *      other catalog databases. Identity lookups and owned inserts are batched (`lab-db-plant-identity.ts`).
 *   2. A persona's identity row is the ONE row of an FK-referenced table whose text cell (or primary key) exactly equals
 *      one of the persona's own attested values (login email, verified principal id); an ambiguous value is
 *      discarded, disagreeing values refuse the persona; the operator-chosen handle never names a row. A row personas
 *      of one declared tenant share is planted once for all of them; a row shared across tenants (or tenant-less
 *      personas) refuses every holder.
 *   3. Every table with a declared FK to the identity row's table gets ONE fresh row through `DbPlant.insertOwned`
 *      (`cross_tenant` scope rooted at the identity row): its FKs reference the identity row, the marker sits in its
 *      plantable text cell, and a table whose other required columns the catalog cannot satisfy is refused. No
 *      pre-existing row (a live session, a recipe canary, seeded app state) is ever written (QA c3ffae4ca n2).
 *   4. Every proven exclusive tenant-root row (`lab-db-plant-tenant-root.ts`) likewise owns ONE fresh row in each table
 *      with a declared FK to its table and none to a holder's identity table (`cross_tenant` scope rooted at that root
 *      row); its marker goes to every admitted persona of that root.
 *   5. Every row steps 3-4 planted seeds the next wave: each table with a declared FK to it gets ONE fresh row owned by
 *      it, under the same anchor scope, once per anchor (`lab-db-plant-targets.ts`; `wave2RowsPlanted`).
 *   6. Before step 3's first insert, every integer key counter of the DB is raised upward to a random 7-digit floor
 *      (`db-plant-sequence-floor.ts`), so fresh keys never repeat 1-2 digit tokens of the warmup bytes.
 *
 * Every engine argv is admitted by the SANDBOX-RULE grammar (role `lab`) before the executor sees it. Fail-open: no
 * lab provenance, no engine, or no plantable DB yields a typed `skipped` outcome (`labDbSkipReason`: the refused secret
 * file, ambiguous alias, unreachable or table-less DB, or a lab naming no engine; its detail never carries a password)
 * and never throws into lab startup.
 * A lab that EXPECTS planting (`LabDbPlantExpectation`) fails closed on that skip, or on zero planted rows, through
 * `settleLabDbPlant` / `LabDbPlantSkippedError` (`INFRA-GUARD`: never a silent 0-row GREEN run). The one producer is
 * the out-of-process `kovo-db-plant --auto --expect-plant`, whose stderr token the babysitter counts (never a swarm-run
 * settlement: no in-process run path plants against an expectation).
 */
import { posix } from 'node:path'
import {
  createDbPlant,
  type DbConnection,
  type DbEngine,
  type DbPlant,
  type DbPlantExecutor,
  type DbPlantRefusal,
  type DbSchemaGraph,
} from './db-plant.ts'
import { randomSequenceFloorBase, type SequenceFloorReport } from './db-plant-sequence-floor.ts'
import {
  discoverSqliteFiles,
  resolveSqlitePaths,
  sqliteCandidateFiles,
  SQLITE_FILE_EXTENSIONS,
} from './lab-db-discovery.ts'
import { sealPlantedRow, type PersonaPlantedRow } from '../../../domain/persona.ts'
import {
  catalogDatabaseConnections,
  connKey,
  dbUnreachable,
  declaredServerEngine,
  type ContainerMeta,
  expandServerSiblingDatabases,
  inspectContainerMeta,
  type LabDbGap,
  type LabDbGapReason,
  labDbSkipReason,
  redactSecrets,
  serverConnection,
  shortId,
} from './lab-db-anchor.ts'
import { dsnAliasAnchors } from './lab-db-anchor-peers.ts'
import type { CredentialPrincipal } from './lab-db-plant-credential-principal.ts'
import {
  type IdentityOutcome,
  type IdentitySharedCause,
  identityRefusalOf,
  resolveIdentities,
} from './lab-db-plant-identity.ts'
import { anchorTargets, plantOwnedWaves } from './lab-db-plant-targets.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** Container engine whose compose labels name the lab project (both reached through the docker-compatible CLI). */
export type LabContainerRuntime = 'docker' | 'podman'

/** Where the lab DB containers live: one compose project, or no lab provenance at all (fail-open skip). */
export type LabDbScope =
  | {
      readonly kind: 'compose_project'
      readonly project: string
      readonly runtime: LabContainerRuntime
    }
  | { readonly kind: 'outside_lab'; readonly reason: string }

/**
 * One authenticated persona; `identities` are its own attested values (never its operator-chosen handle, never guessed
 * from column names): a string is an exact value, a `CredentialPrincipal` a wire-accepted credential-derived key matched on catalog keys only.
 */
export interface LabPlantPersona {
  readonly handle: string
  readonly tenant: string | null
  readonly identities: readonly (string | CredentialPrincipal)[]
}

interface PlantedRowBase {
  readonly table: string
  readonly pkCol: string
  readonly col: string
  readonly ownerPersona: string
  readonly ownerTenant: string | null
}

/** One plant attempt: the inserted row's primary key when planted, else the refusal (nothing was written). */
export type PlantedRowSummary =
  | (PlantedRowBase & { readonly status: 'planted'; readonly pkValue: string })
  | (PlantedRowBase & { readonly status: 'refused'; readonly reason: DbPlantRefusal })

export type LabPlantIdentityRefusalReason =
  | 'identity_unresolved'
  | 'identity_ambiguous'
  | 'identity_shared'
  /** The catalog declares no FK at all: no identity row is attributable (no soft-FK guessing on undeclared keys). */
  | 'no_declared_fk_graph'

/** A persona's identity refusal; an `identity_shared` one names its typed cause (`IdentitySharedCause`). */
export type LabPlantIdentityRefusal =
  | {
      readonly persona: string
      readonly reason: Exclude<LabPlantIdentityRefusalReason, 'identity_shared'>
    }
  | {
      readonly persona: string
      readonly reason: 'identity_shared'
      readonly shared: IdentitySharedCause
    }

export interface LabDbPlantReport {
  readonly container: string
  readonly engine: DbEngine
  /** The server database name, or the SQLite file path inside the container. */
  readonly database: string
  readonly rows: readonly PlantedRowSummary[]
  /** Planted rows owned by a row an earlier wave planted (FK descendants beyond one hop of the anchor). */
  readonly wave2RowsPlanted: number
  /** Planted rows handed to their owners as full `PlantedRowCustody` (`{ table, pkCol, markerCol, pk, fkParents }`). */
  readonly rowsWithCustody: number
  readonly identityRefusals: readonly LabPlantIdentityRefusal[]
  /** The DB's integer key counters raised to their high-entropy floor before planting (upward only). */
  readonly sequenceFloor: SequenceFloorReport
}

/**
 * Why no lab DB planted: no lab provenance, no engine, no container at all in the compose project, or the typed gap
 * that left every container unplanted (`labDbSkipReason`).
 */
export type LabDbPlantSkipReason =
  | 'outside_lab_provenance'
  | 'engine_unavailable'
  | 'no_db_container'
  | LabDbGapReason

export interface LabDbPlantTelemetry {
  readonly rowsPlanted: number
  readonly rowsRefused: number
  /** `lab_db_plant.wave2_rows_planted`: planted rows of the second and later FK-descendant waves. */
  readonly wave2RowsPlanted: number
  /** `lab_db_plant.rows_with_custody`: planted rows carrying full `PlantedRowCustody` (`== rowsPlanted`). */
  readonly rowsWithCustody: number
  /** Integer key counters (sequences / `AUTO_INCREMENT` / `sqlite_sequence`) raised to their high-entropy floor. */
  readonly sequencesBumped: number
  readonly engines: readonly DbEngine[]
}

export type LabDbPlantStartupOutcome =
  | {
      readonly kind: 'planted'
      readonly databases: readonly LabDbPlantReport[]
      /** Host custody only (persona files / seed custody); never printed. Each owner's planted row handles. */
      readonly plantedRowsByPersona: ReadonlyMap<string, readonly PersonaPlantedRow[]>
      readonly telemetry: LabDbPlantTelemetry
    }
  | { readonly kind: 'skipped'; readonly reason: LabDbPlantSkipReason; readonly detail: string }

/**
 * Whether the lab harness configured DB planting: `expected` (the operator asked for planted rows), or `not_expected`
 * (non-lab / loopback scans that never configure lab planting; a skip stays an informational fail-open outcome).
 */
export type LabDbPlantExpectation =
  | { readonly kind: 'expected' }
  | { readonly kind: 'not_expected' }

/** The settlement / stdout token of an expected plant that skipped (`infra-error-counters` `dbPlantSkipped`). */
export const DB_PLANT_SKIPPED_TOKEN = 'infra_db_plant_skipped'

/** Why an expected plant failed closed: the typed skip, or a plant that ran but wrote zero rows. */
export type LabDbPlantFailClosedReason = LabDbPlantSkipReason | 'zero_rows_planted'

export type LabDbPlantSettlement =
  | { readonly kind: 'ok' }
  | {
      readonly kind: typeof DB_PLANT_SKIPPED_TOKEN
      readonly reason: LabDbPlantFailClosedReason
      readonly detail: string
    }

/** Settle a startup plant against the lab's expectation: an expected plant must write >= 1 row. */
export function settleLabDbPlant(
  expectation: LabDbPlantExpectation,
  outcome: LabDbPlantStartupOutcome,
): LabDbPlantSettlement {
  switch (expectation.kind) {
    case 'not_expected':
      return { kind: 'ok' }
    case 'expected':
      if (outcome.kind === 'skipped')
        return { kind: DB_PLANT_SKIPPED_TOKEN, reason: outcome.reason, detail: outcome.detail }
      if (outcome.telemetry.rowsPlanted > 0) return { kind: 'ok' }
      return {
        kind: DB_PLANT_SKIPPED_TOKEN,
        reason: 'zero_rows_planted',
        detail: `0 rows planted, ${outcome.telemetry.rowsRefused} refused`,
      }
    default:
      return assertNever(expectation)
  }
}

/** An expected lab DB plant that skipped; its message heads with the `infra_db_plant_skipped:<reason>` token. */
export class LabDbPlantSkippedError extends Error {
  readonly reason: LabDbPlantFailClosedReason
  constructor(settled: Extract<LabDbPlantSettlement, { kind: typeof DB_PLANT_SKIPPED_TOKEN }>) {
    super(
      `${DB_PLANT_SKIPPED_TOKEN}:${settled.reason}: expected lab DB plant skipped: ${settled.detail}`,
    )
    this.name = 'LabDbPlantSkippedError'
    this.reason = settled.reason
  }
}

/** The startup plant a booted lab stack offers: a running compose lab plants, anything else says why not. */
export type LabDbPlantStartupPort =
  | {
      readonly kind: 'available'
      plant(
        personas: readonly LabPlantPersona[],
        signal: AbortSignal,
      ): Promise<LabDbPlantStartupOutcome>
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

export interface LabDbPlantStartupInput {
  /** Admitted lab-role engine runner (live: `runEngineArgv(argv, signal, 'lab', env)`). */
  readonly exec: DbPlantExecutor
  readonly scope: LabDbScope
  readonly personas: readonly LabPlantPersona[]
  readonly signal: AbortSignal
}

/**
 * The compose project labels a runtime's containers may carry: `podman-compose` stamps `io.podman.compose.project`,
 * while `podman compose` delegating to docker-compose stamps `com.docker.compose.project`, so podman reads both.
 */
export function composeProjectLabels(runtime: LabContainerRuntime): readonly string[] {
  switch (runtime) {
    case 'docker':
      return ['com.docker.compose.project']
    case 'podman':
      return ['io.podman.compose.project', 'com.docker.compose.project']
    default:
      return assertNever(runtime)
  }
}

/**
 * CLI env for `runtime`: rootless podman is reached through its docker-compatible user socket unless the operator
 * already named a `DOCKER_HOST` (the lab runner admits only local Unix sockets either way).
 */
export function labRuntimeEnv(
  runtime: LabContainerRuntime,
  env: NodeJS.ProcessEnv,
): NodeJS.ProcessEnv {
  if (runtime === 'docker' || (env.DOCKER_HOST ?? '') !== '') return env
  const runDir = env.XDG_RUNTIME_DIR ?? `/run/user/${process.getuid?.() ?? 0}`
  return { ...env, DOCKER_HOST: `unix://${runDir}/podman/podman.sock` }
}

// ------------------------------------------------------------------------------------------------ detection

const run = (exec: DbPlantExecutor, argv: string[], signal: AbortSignal): Promise<string> => {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

/**
 * The compose project's containers plus the DB containers its env names by a shared-network DSN alias. `listed` counts
 * the project's containers, one whose document is unreadable included (a `db_unreachable` gap, never an absent one).
 */
async function composeContainers(
  exec: DbPlantExecutor,
  project: string,
  runtime: LabContainerRuntime,
  signal: AbortSignal,
  excludeContainerIds: ReadonlySet<string>,
): Promise<{
  readonly listed: number
  readonly metas: ContainerMeta[]
  readonly anchored: ContainerMeta[]
  readonly gaps: LabDbGap[]
}> {
  const ids = new Set<string>()
  for (const label of composeProjectLabels(runtime)) {
    const filter = `label=${label}=${project}`
    for (const id of (
      await run(exec, ['ps', '-q', '--no-trunc', '--filter', filter], signal)
    ).split('\n'))
      if (id.trim().length > 0) ids.add(id.trim())
  }
  // Every container is inspected concurrently; `metas` keeps the listing order.
  const reads = await Promise.all([...ids].map(id => inspectContainerMeta(exec, id, signal)))
  const metas = reads.flatMap(read => (read.kind === 'inspected' ? [read.meta] : []))
  const unread = reads.flatMap(r => (r.kind === 'unreadable' ? [dbUnreachable(r.detail)] : []))
  const { anchored, gaps } = await dsnAliasAnchors(exec, metas, signal, excludeContainerIds)
  return { listed: ids.size, metas, anchored, gaps: [...unread, ...gaps] }
}

/** An env value naming a SQLite file by URL scheme (`sqlite:` / `sqlite3:` / `file:`), resolved against the workdir. */
function sqliteUrlFile(value: string, workdir: string): string | null {
  // @syntactic-regex: rfc RFC 8089 / RFC 3986 scheme + hier-part of a SQLite file URL — not a semantic classifier.
  const match = /^(?:sqlite3?|file):(?:\/\/)?([^?#]+)/.exec(value.trim())
  const path = match?.[1]
  return path === undefined || path.length === 0 ? null : posix.resolve(workdir, path)
}

/** The SQLite engine token: the scheme of a SQLite DSN, and the bare driver value apps name it by. */
const isSqliteToken = (value: string): boolean => {
  const token = value.trim().toLowerCase()
  return token === 'sqlite' || token === 'sqlite3'
}

/** A bare absolute filesystem path (not a URL, not a `:`-joined path list). */
const bareAbsolutePath = (value: string): string | null =>
  value.startsWith('/') && value.length > 1 && !value.includes(':') && value.trim() === value
    ? posix.normalize(value)
    : null

/**
 * SQLite files a container's env names: every SQLite / `file:` URL, plus bare absolute paths when the env declares the
 * SQLite engine (a value that is the bare engine token) or the path carries a SQLite file extension. Over-approximation
 * is safe: introspection opens each `-readonly` and only a real SQLite catalog counts.
 */
function sqliteFiles(meta: ContainerMeta): string[] {
  const values = [...meta.env.values()]
  const declared = values.some(isSqliteToken)
  const files = new Set<string>()
  for (const value of values) {
    const url = sqliteUrlFile(value, meta.workdir)
    const bare = url === null ? bareAbsolutePath(value) : null
    const ext = bare === null ? '' : posix.extname(bare).slice(1)
    if (url !== null) files.add(url)
    else if (bare !== null && (declared || SQLITE_FILE_EXTENSIONS.includes(ext.toLowerCase())))
      files.add(bare)
  }
  return [...files].sort()
}

/**
 * Every DB connection a lab container's metadata names, plus the SQLite files found in its writable mounts / working
 * directory (env placeholder paths resolve against those); a MySQL / MariaDB server whose env names no database yields
 * every database its catalog lists (none listed: a gap). Each is verified later by catalog introspection.
 */
export async function candidateConnections(
  meta: ContainerMeta,
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<{ conns: DbConnection[]; gaps: LabDbGap[]; unsearchable: string[] }> {
  const engine = declaredServerEngine(meta.env)
  const conns: DbConnection[] = []
  const gaps: LabDbGap[] = []
  const at = shortId(meta.id)
  if (engine !== null) {
    try {
      const server = await serverConnection(meta, engine, exec, signal)
      if (server.kind === 'connection') conns.push(server.conn)
      else if (server.kind === 'refused')
        gaps.push({
          permanence: 'standing',
          reason: 'secret_file_refused',
          detail: `${engine}@${at}: ${server.detail}`,
        })
      else if (server.kind === 'catalog_login') {
        const listed = await catalogDatabaseConnections(server.conn, exec, signal)
        if (listed.kind === 'listed') conns.push(...listed.conns)
        else gaps.push({ ...listed.gap, detail: `${engine}@${at}: ${listed.gap.detail}` })
      }
    } catch (err) {
      signal.throwIfAborted()
      // An admitted secret file whose read failed (a container still starting), never a host refusal.
      gaps.push(dbUnreachable(`${engine}@${at}: secret file unreadable: ${errText(err)}`))
    }
  }
  const found = await discoverSqliteFiles(meta, exec, signal)
  if (found.kind === 'failed') gaps.push(dbUnreachable(`sqlite discovery@${at}: ${found.detail}`))
  const unsearchable = (found.kind === 'files' ? found.unsearchable : []).map(
    dir => `sqlite discovery@${at}: unsearchable ${dir}`,
  )
  const sqlite = resolveSqlitePaths(sqliteFiles(meta), found.kind === 'files' ? found.files : [])
  for (const path of sqlite.unresolved)
    gaps.push(dbUnreachable(`sqlite@${at}: unresolved placeholder path ${path}`))
  for (const file of await sqliteCandidateFiles(meta.id, sqlite.files, exec, signal))
    conns.push({ engine: 'sqlite', container: meta.id, file })
  return { conns, gaps, unsearchable }
}

// ------------------------------------------------------------------------------------------------ planting

async function plantDatabase(
  conn: DbConnection,
  plant: DbPlant,
  graph: DbSchemaGraph,
  personas: readonly LabPlantPersona[],
  plantedRowsByPersona: Map<string, PersonaPlantedRow[]>,
  floorBase: number,
  signal: AbortSignal,
): Promise<LabDbPlantReport> {
  // Before any insert: fresh keys (the plant's own and every record the app creates later) start at the floor.
  const sequenceFloor = await plant.raiseSequenceFloors(floorBase, signal)
  const identityRefusals: LabPlantIdentityRefusal[] = []
  const identities = new Map<LabPlantPersona, Extract<IdentityOutcome, { kind: 'row' }>>()
  const resolved = await resolveIdentities(plant, graph, personas, signal)
  for (const [at, persona] of personas.entries()) {
    const outcome = resolved[at]!
    if (outcome.kind === 'refused')
      identityRefusals.push(identityRefusalOf(persona.handle, outcome))
    else identities.set(persona, outcome)
  }
  // Wave 1 under every anchor, then each planted row's FK children: one batched `insertOwned` per wave.
  const wave1 = anchorTargets(graph, identities, identityRefusals)
  const attempts = await plantOwnedWaves(plant, graph, wave1, signal)
  const rows: PlantedRowSummary[] = []
  let wave2RowsPlanted = 0
  let rowsWithCustody = 0
  for (const { target, outcome } of attempts) {
    const { base, group, fkParents } = target
    if (outcome.kind === 'refused') {
      rows.push({ ...base, status: 'refused', reason: outcome.reason })
      continue
    }
    const { table, pk, column: markerCol } = outcome.canary.cell
    rows.push({ ...base, status: 'planted', pkValue: pk })
    if (target.wave > 1) wave2RowsPlanted += 1
    // Sealed lossless custody: the plant's own pk column, marker column and owner FK edges ride with the one
    // immutable row handle every co-owner of the group shares (owned: the plant inserted it under the owner's parents).
    const custody = {
      table,
      pkCol: base.pkCol,
      markerCol,
      pk,
      fkParents: [...fkParents],
      ownerFkWalk: 'owned' as const,
    }
    const handle = sealPlantedRow(outcome.canary.plaintext, custody)
    rowsWithCustody += 1
    for (const p of group)
      plantedRowsByPersona.set(p.handle, [...(plantedRowsByPersona.get(p.handle) ?? []), handle])
  }
  const database = conn.engine === 'sqlite' ? conn.file : conn.database
  const { container, engine } = conn
  return {
    container,
    engine,
    database,
    rows,
    wave2RowsPlanted,
    rowsWithCustody,
    identityRefusals,
    sequenceFloor,
  }
}

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** The candidate DB connections of a compose lab (each still verified by catalog introspection), or the typed skip. */
export type LabDbConnections =
  | {
      readonly kind: 'connections'
      readonly project: string
      /** Compose project containers plus the DB containers a shared-network DSN alias anchored. */
      readonly containers: number
      readonly conns: readonly DbConnection[]
      /**
       * Mutable: callers append their own per-connection refusals. Every discovery gap but `no_engine_env` (a
       * container naming no DB vetoes nothing) is rendered here as its detail.
       */
      readonly unreachable: string[]
      /** The typed discovery gaps (`labDbSkipReason`); details are value-free. */
      readonly gaps: readonly LabDbGap[]
      /**
       * Directories OS-attested unsearchable by their container's own user (`discoverSqliteFiles`): typed provenance,
       * never `unreachable` (no process of that user can open a database below one, so it vetoes nothing).
       */
      readonly unsearchable: readonly string[]
    }
  | { readonly kind: 'skipped'; readonly reason: LabDbPlantSkipReason; readonly detail: string }

/**
 * Detect every candidate lab DB connection of `scope` (the ONE discovery path of plant and seed adoption).
 * `excludeContainerIds`: host-attested bridge sidecars a DSN alias never anchors (`dsnAliasAnchors`).
 */
export async function labDbConnections(
  exec: DbPlantExecutor,
  scope: LabDbScope,
  signal: AbortSignal,
  excludeContainerIds: ReadonlySet<string> = new Set(),
): Promise<LabDbConnections> {
  if (scope.kind === 'outside_lab')
    return { kind: 'skipped', reason: 'outside_lab_provenance', detail: scope.reason }
  let found: Awaited<ReturnType<typeof composeContainers>>
  try {
    found = await composeContainers(exec, scope.project, scope.runtime, signal, excludeContainerIds)
  } catch (err) {
    signal.throwIfAborted()
    return { kind: 'skipped', reason: 'engine_unavailable', detail: errText(err) }
  }
  const gaps: LabDbGap[] = [...found.gaps]
  const unsearchable: string[] = []
  const conns: DbConnection[] = []
  const metas = [...found.metas, ...found.anchored]
  // Every container's candidates are discovered concurrently, then merged in container order (deterministic).
  const discovered = await Promise.all(metas.map(meta => candidateConnections(meta, exec, signal)))
  for (const [i, meta] of metas.entries()) {
    const candidates = discovered[i]!
    conns.push(...candidates.conns)
    gaps.push(...candidates.gaps)
    unsearchable.push(...candidates.unsearchable)
    if (
      found.anchored.includes(meta) &&
      candidates.conns.length === 0 &&
      candidates.gaps.length === 0
    )
      gaps.push({
        permanence: 'standing',
        reason: 'no_engine_env',
        detail: `dsn alias@${shortId(meta.id)}: names no DB engine`,
      })
  }
  return {
    kind: 'connections',
    project: scope.project,
    containers: found.listed + found.anchored.length,
    conns,
    unreachable: gaps
      .filter(g => g.reason !== 'no_engine_env')
      .map(g => redactSecrets(g.detail, conns)),
    gaps,
    unsearchable,
  }
}

/**
 * Detect the lab's SQL DB(s) and plant every persona's owned rows. Never throws for a missing engine, container or
 * plantable table, nor for an engine error mid-plant (that database's `db_unreachable` gap, so a lab whose every
 * database failed is a typed `skipped`); an operator abort still propagates.
 */
export async function runLabDbPlantStartup(
  input: LabDbPlantStartupInput,
  excludeContainerIds: ReadonlySet<string> = new Set(),
): Promise<LabDbPlantStartupOutcome> {
  const { exec, personas, signal } = input
  const found = await labDbConnections(exec, input.scope, signal, excludeContainerIds)
  if (found.kind === 'skipped') return found
  const { conns, unreachable, unsearchable, containers } = found
  const gaps: LabDbGap[] = [...found.gaps]
  const databases: LabDbPlantReport[] = []
  const plantedRowsByPersona = new Map<string, PersonaPlantedRow[]>()
  const floorBase = randomSequenceFloorBase()
  const recordGap = (gap: LabDbGap): void => {
    gaps.push(gap)
    unreachable.push(gap.detail)
  }
  const plantOne = async (
    conn: DbConnection,
  ): Promise<LabDbPlantReport | 'no_tables' | 'unreachable'> => {
    const plant = createDbPlant(conn, exec)
    const at = `${conn.engine}@${shortId(conn.container)}`
    let graph: DbSchemaGraph
    try {
      graph = await plant.introspect(signal)
    } catch (err) {
      signal.throwIfAborted()
      recordGap(dbUnreachable(`${at}: ${errText(err)}`))
      return 'unreachable'
    }
    if (graph.tables.size === 0) {
      const database = conn.engine === 'sqlite' ? conn.file : conn.database
      const detail = `${at}: ${database} has no table`
      gaps.push({ permanence: 'standing', reason: 'no_tables', detail })
      return 'no_tables'
    }
    // Canary-less custody W2: an engine error mid-plant is this database's typed `db_unreachable` gap (no row handle is
    // ever handed out for it), never a lab-startup throw; an operator abort still propagates.
    const owned = new Map<string, PersonaPlantedRow[]>()
    let report: LabDbPlantReport
    try {
      report = await plantDatabase(conn, plant, graph, personas, owned, floorBase, signal)
    } catch (err) {
      signal.throwIfAborted()
      recordGap(dbUnreachable(`${at}: plant failed: ${errText(err)}`))
      return 'unreachable'
    }
    for (const [handle, rows] of owned)
      plantedRowsByPersona.set(handle, [...(plantedRowsByPersona.get(handle) ?? []), ...rows])
    databases.push(report)
    return report
  }
  const candidates = new Set(conns.map(connKey))
  for (const conn of conns) {
    const primary = await plantOne(conn)
    if (primary === 'unreachable') continue
    if (typeof primary !== 'string' && primary.rows.some(r => r.status === 'planted')) continue
    // The image's default database (`POSTGRES_DB`, `MYSQL_DATABASE` / `MARIADB_DATABASE`) holds no plantable row: the
    // app schema may live in another database of the same server (the one sibling expander; sqlite has none).
    const siblings = await expandServerSiblingDatabases([conn], exec, signal)
    for (const gap of siblings.gaps) recordGap(gap)
    // A sibling that is itself a candidate has its own turn in this loop.
    for (const sibling of siblings.conns)
      if (!candidates.has(connKey(sibling))) await plantOne(sibling)
  }
  if (databases.length === 0) {
    const scanned = `${containers} container(s) in compose project ${found.project}`
    const shown = [
      ...unreachable,
      ...gaps
        .filter(g => g.reason === 'no_tables' || g.reason === 'no_engine_env')
        .map(g => g.detail),
      ...unsearchable,
    ]
    const detail = redactSecrets(
      shown.length > 0 ? `${scanned}; ${shown.join('; ')}` : scanned,
      conns,
    )
    return { kind: 'skipped', reason: labDbSkipReason(containers, gaps), detail }
  }
  const all = databases.flatMap(d => d.rows)
  return {
    kind: 'planted',
    databases,
    plantedRowsByPersona,
    telemetry: {
      rowsPlanted: all.filter(r => r.status === 'planted').length,
      rowsRefused: all.filter(r => r.status === 'refused').length,
      wave2RowsPlanted: databases.reduce((n, d) => n + d.wave2RowsPlanted, 0),
      rowsWithCustody: databases.reduce((n, d) => n + d.rowsWithCustody, 0),
      sequencesBumped: databases.reduce((n, d) => n + d.sequenceFloor.sequencesBumped, 0),
      engines: [...new Set(databases.map(d => d.engine))],
    },
  }
}

/** The startup plant port of a running compose lab (`project === null`: no compose service to plant). */
export function composeLabDbPlantPort(
  exec: DbPlantExecutor,
  project: string | null,
  runtime: LabContainerRuntime,
  bridgePeers: ReadonlySet<string>,
): LabDbPlantStartupPort {
  if (project === null)
    return { kind: 'unavailable', reason: 'the lab origin is not published by a compose service' }
  return {
    kind: 'available',
    plant: (personas, signal) =>
      runLabDbPlantStartup(
        { exec, scope: { kind: 'compose_project', project, runtime }, personas, signal },
        bridgePeers,
      ),
  }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled lab DB plant variant ${JSON.stringify(value)}`)
}

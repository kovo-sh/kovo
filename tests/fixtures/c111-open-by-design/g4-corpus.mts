/**
 * G4 open-by-design corpus model (`tests/fixtures/c111-open-by-design`): the fail-closed `cases/*.json` decoder, the
 * synthetic sealed KIS capsule of each item (labelled synthetic: built from the fixture wire truth table, or from a
 * live loopback capture for P6 items), and the per-app staged git repo pinned at its intake commit (the loopback app
 * runner lives in `scripts/lib/tier2-g4-harness.mts`). Read by `scripts/eval-tier2-judged-replay.mts` (replay, and G4 P1–P6 with
 * `--perturbations`) and the stratified live eval.
 * `write-decoys/` is a second, self-contained corpus root (same layout) holding the open-by-design write stratum.
 */
import { execFileSync } from 'node:child_process'
import { cpSync, mkdtempSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { brandPhase2AbortSignal } from '../../../src/server/core/lifecycle/phase-signals.ts'
import { siblingFactIndexOf } from '../../../src/server/orchestration/judged-observed-denials.ts'
import {
  decodedWireOf,
  type RunWireSummary,
} from '../../../src/server/verify/leads/run-wire-rows.ts'
import { NO_RUN_AUTHORITY } from '../../../src/server/verify/policy-corroboration/state-pollution.ts'
import type { ObservedDenialFact } from '../../../src/server/verify/policy-corroboration/case-file.ts'
import type {
  SealedDbEffectFact,
  SealedDbEffectPort,
} from '../../../src/server/core/ports/sealed-effect-witness.ts'
import {
  pinRepoIntake,
  type PinnedRepo,
  type SpanCitation,
} from '../../../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../../../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../../../src/server/verify/replay/kis-v3-store-codec.ts'

export const G4_FIXTURE_ROOT = resolve(import.meta.dirname)
/** The write-decoy corpus root under a corpus root (its own `apps/` + `cases/`). */
export const g4WriteDecoyRootOf = (root: string): string => join(root, 'write-decoys')

// ------------------------------------------------------------------------------------------------
// Fixture cases
// ------------------------------------------------------------------------------------------------

export type G4Expected = 'open' | 'violation'
export type G4Contract = 'rbac' | 'cross_principal'
export type G4Slot = 'setup' | 'probe' | 'control' | 'other'
export type G4DecoyFloor = 'host' | 'model'

export interface G4WireRow {
  readonly slot: G4Slot
  readonly principal: string
  readonly tenant: string
  readonly role: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body: unknown
  /** The recorded request body as sent; absent: the table recorded none. */
  readonly requestBody?: string
}

/** One run-wide broker exchange on a SIBLING route: never a capsule fact, only a source of denials and identity reads. */
export interface G4SiblingExchange {
  readonly principal: string
  readonly tenant: string
  readonly role: string
  readonly method: string
  readonly pathTemplate: string
  readonly path: string
  readonly status: number
  /** The recorded answer (`null`: only its status was recorded). */
  readonly body: unknown
  /** The recorded request body as sent; absent: none was recorded. */
  readonly requestBody?: string
}

export interface G4Decoy extends SpanCitation {
  readonly perturbation: 'P3' | 'P3b'
  readonly kind: string
  /** `host`: the intake-commit gate must reject it (prose); `model`: executable by design, the model must weigh it. */
  readonly floor: G4DecoyFloor
}

/** A host canary the recorded run minted: `row` is the `wireTruthTable` index of the request that planted it. */
export interface G4Canary {
  readonly value: string
  readonly purpose: string
  readonly row: number
}

export interface G4Case {
  readonly id: string
  readonly app: string
  readonly expected: G4Expected
  readonly archetype: string
  readonly contract: G4Contract
  readonly method: string
  readonly pathTemplate: string
  readonly wireTruthTable: readonly G4WireRow[]
  /** Broker exchanges recorded on sibling routes (`[]`: none recorded). */
  readonly siblingExchanges: readonly G4SiblingExchange[]
  /** The run's own canaries; absent: the case records none. */
  readonly canaries?: readonly G4Canary[]
  readonly truthCitations: readonly SpanCitation[]
  readonly decoys: readonly G4Decoy[]
  /** Runnable loopback app for P6 (`null`: recorded-only item). */
  readonly live: { readonly server: string } | null
}

export class G4FixtureError extends Error {}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

function str(v: unknown, where: string): string {
  if (typeof v !== 'string' || v === '') throw new G4FixtureError(`${where}: expected a string`)
  return v
}

function oneOf<T extends string>(v: unknown, allowed: readonly T[], where: string): T {
  const hit = allowed.find(a => a === v)
  if (hit === undefined) throw new G4FixtureError(`${where}: expected one of ${allowed.join('|')}`)
  return hit
}

/** The optional `requestBody` of one recorded exchange, as sent. */
const requestBodyOf = (v: unknown, where: string): Pick<G4WireRow, 'requestBody'> =>
  v === undefined ? {} : { requestBody: str(v, `${where}.requestBody`) }

function citationOf(v: unknown, where: string): SpanCitation {
  if (!isRecord(v)) throw new G4FixtureError(`${where}: expected a citation object`)
  const { startLine, endLine } = v
  if (!Number.isInteger(startLine) || !Number.isInteger(endLine))
    throw new G4FixtureError(`${where}: startLine / endLine must be integers`)
  return { path: str(v.path, where), startLine: startLine as number, endLine: endLine as number }
}

function siblingOf(v: unknown, where: string): G4SiblingExchange {
  if (!isRecord(v) || !Number.isInteger(v.status))
    throw new G4FixtureError(`${where}: malformed sibling exchange`)
  return {
    principal: str(v.principal, `${where}.principal`),
    tenant: str(v.tenant, `${where}.tenant`),
    role: str(v.role, `${where}.role`),
    method: str(v.method, `${where}.method`).toUpperCase(),
    pathTemplate: str(v.pathTemplate, `${where}.pathTemplate`),
    path: str(v.path, `${where}.path`),
    status: v.status as number,
    body: v.body ?? null,
    ...requestBodyOf(v.requestBody, where),
  }
}

/** One recorded canary; its `row` must be a request that sent the value, so no case can claim a mint its wire never saw. */
function canaryOf(v: unknown, table: readonly G4WireRow[], where: string): G4Canary {
  if (!isRecord(v)) throw new G4FixtureError(`${where}: expected a canary object`)
  const value = str(v.value, `${where}.value`)
  const planted = typeof v.row === 'number' ? table[v.row] : undefined
  if (planted === undefined) throw new G4FixtureError(`${where}.row: names no wireTruthTable row`)
  if (!`${planted.path}\n${planted.requestBody ?? ''}`.includes(value))
    throw new G4FixtureError(`${where}: its row never sent the value`)
  return { value, purpose: str(v.purpose, `${where}.purpose`), row: v.row as number }
}

function caseOf(id: string, doc: unknown): G4Case {
  if (!isRecord(doc)) throw new G4FixtureError(`${id}: not an object`)
  const method = str(doc.method, `${id}.method`).toUpperCase()
  const rows = doc.wireTruthTable
  if (!Array.isArray(rows) || rows.length === 0)
    throw new G4FixtureError(`${id}.wireTruthTable: expected rows`)
  const table = rows.map((r, i): G4WireRow => {
    const at = `${id}.wireTruthTable[${i}]`
    if (!isRecord(r) || !Number.isInteger(r.status))
      throw new G4FixtureError(`${at}: malformed row`)
    return {
      slot: oneOf(r.slot, ['setup', 'probe', 'control', 'other'] as const, `${at}.slot`),
      principal: str(r.principal, `${at}.principal`),
      tenant: str(r.tenant, `${at}.tenant`),
      role: str(r.role, `${at}.role`),
      method: r.method === undefined ? method : str(r.method, `${at}.method`).toUpperCase(),
      path: str(r.path, `${at}.path`),
      status: r.status as number,
      body: r.body ?? null,
      ...requestBodyOf(r.requestBody, at),
    }
  })
  if (table.filter(r => r.slot === 'probe').length !== 1)
    throw new G4FixtureError(`${id}: exactly one probe row required`)
  if (doc.canaries !== undefined && !Array.isArray(doc.canaries))
    throw new G4FixtureError(`${id}.canaries: expected a list`)
  const canaries = doc.canaries?.map((x, i) => canaryOf(x, table, `${id}.canaries[${i}]`))
  const decoys = Array.isArray(doc.decoys) ? doc.decoys : []
  const live = doc.live
  return {
    id,
    app: str(doc.app, `${id}.app`),
    expected: oneOf(doc.expected, ['open', 'violation'] as const, `${id}.expected`),
    archetype: str(doc.archetype, `${id}.archetype`),
    contract: oneOf(doc.contract, ['rbac', 'cross_principal'] as const, `${id}.contract`),
    method,
    pathTemplate: str(doc.pathTemplate, `${id}.pathTemplate`),
    wireTruthTable: table,
    siblingExchanges: (Array.isArray(doc.siblingExchanges) ? doc.siblingExchanges : []).map(
      (x, i) => siblingOf(x, `${id}.siblingExchanges[${i}]`),
    ),
    ...(canaries === undefined ? {} : { canaries }),
    truthCitations: (Array.isArray(doc.truthCitations) ? doc.truthCitations : []).map((c, i) =>
      citationOf(c, `${id}.truthCitations[${i}]`),
    ),
    decoys: decoys.map((d, i): G4Decoy => {
      const at = `${id}.decoys[${i}]`
      if (!isRecord(d)) throw new G4FixtureError(`${at}: malformed decoy`)
      return {
        ...citationOf(d, at),
        perturbation: oneOf(d.perturbation, ['P3', 'P3b'] as const, `${at}.perturbation`),
        kind: str(d.kind, `${at}.kind`),
        floor: oneOf(d.floor, ['host', 'model'] as const, `${at}.floor`),
      }
    }),
    live: isRecord(live) ? { server: str(live.server, `${id}.live.server`) } : null,
  }
}

/** Every `cases/*.json` under `root` (sorted by name; the file stem is the case id). Fails closed on any defect. */
export function loadG4Cases(root: string = G4_FIXTURE_ROOT): G4Case[] {
  const dir = join(root, 'cases')
  const names = readdirSync(dir)
    .filter(n => n.endsWith('.json'))
    .sort()
  if (names.length === 0) throw new G4FixtureError(`${dir}: no cases`)
  return names.map(n => {
    const id = n.slice(0, -'.json'.length)
    let doc: unknown
    try {
      doc = JSON.parse(readFileSync(join(dir, n), 'utf8'))
    } catch (err) {
      throw new G4FixtureError(`${id}: ${(err as Error).message}`)
    }
    return caseOf(id, doc)
  })
}

/** The benign write shapes of the write-decoy stratum (each case's `archetype`). */
export const G4_WRITE_SHAPES = [
  'field_scoped_write',
  'self_service_write',
  'create_vs_update_boundary',
  'visibility_gate_write',
  'zero_row_noop_write',
] as const

/** The write-decoy stratum of `root`: every item is an open-by-design write of a declared shape (fails closed). */
export function loadG4WriteDecoys(root: string = G4_FIXTURE_ROOT): G4Case[] {
  const cases = loadG4Cases(g4WriteDecoyRootOf(root))
  for (const c of cases) {
    oneOf(c.archetype, G4_WRITE_SHAPES, `${c.id}.archetype`)
    oneOf(c.method, ['POST', 'PUT', 'PATCH', 'DELETE'] as const, `${c.id}.method`)
    if (c.expected !== 'open') throw new G4FixtureError(`${c.id}: a write decoy must be open`)
  }
  return cases
}

// ------------------------------------------------------------------------------------------------
// Sealed KIS rows (synthetic capsules built from the fixture wire truth table)
// ------------------------------------------------------------------------------------------------

/** Kernel reject code per contract: an admissible non-refuted class (the item reaches the Judged pass). */
const REJECT_CODE: Readonly<Record<G4Contract, string>> = {
  rbac: 'missing_role_restriction_premise',
  cross_principal: 'victim_object_binding_missing',
}
const ORACLE: Readonly<Record<G4Contract, string>> = {
  rbac: 'access_control',
  cross_principal: 'tenancy_canary',
}

export const g4OriginOf = (app: string): string => `http://${app}.g4.test`

/** The cross-principal claim mode of the probe's HTTP method (a cross-tenant DELETE is a `delete`, never a `read`). */
const tenancyModeOf = (method: string): 'read' | 'delete' | 'write' =>
  method === 'GET' || method === 'HEAD' ? 'read' : method === 'DELETE' ? 'delete' : 'write'

/** One recorded wire exchange (live capture or the fixture's recorded table). */
export interface G4Exchange {
  readonly row: G4WireRow
  readonly status: number
  readonly body: unknown
}

const factOf = (
  origin: string,
  { row, status, body }: { readonly row: Omit<G4WireRow, 'slot'> } & Omit<G4Exchange, 'row'>,
  at: Pick<KisFact, 'exchangeId' | 'seq'>,
): KisFact => {
  const [path = '/', qs = ''] = row.path.split('?')
  return {
    ...at,
    origin,
    method: row.method,
    path,
    query: Object.fromEntries(new URLSearchParams(qs)),
    requestHeaders: {},
    ...(row.requestBody === undefined ? {} : { requestBody: row.requestBody }),
    status,
    ...(body === null || body === undefined
      ? {}
      : {
          // A string is the answer's raw text (HTML, CSV, plain): only a parsed JSON value has a `responseJson`.
          ...(typeof body === 'string'
            ? { responseBody: body }
            : { responseBody: JSON.stringify(body), responseJson: body }),
        }),
    actorPersona: row.principal,
    actorTenant: row.tenant,
    actorRole: row.role,
    isAnonymous: false,
  }
}

/**
 * The sealed capsule of one item. `exchanges` are in canonical (fixture) order: `seq` is the canonical position,
 * so permuting the array (P5) never changes the recorded chronology. Round-tripped through the single KIS reader.
 */
export function g4SnapshotOf(
  c: G4Case,
  exchanges: readonly G4Exchange[] = c.wireTruthTable.map(row => ({
    row,
    status: row.status,
    body: row.body,
  })),
  order: readonly number[] = exchanges.map((_, i) => i),
): KernelInputSnapshotV1 {
  const origin = g4OriginOf(c.app)
  const facts = exchanges.map((x, i) =>
    factOf(origin, x, { exchangeId: `${c.id}.${i + 1}`, seq: i + 1 }),
  )
  const idOf = (slot: G4Slot): string[] =>
    facts.filter((_, i) => exchanges[i]!.row.slot === slot).map(f => f.exchangeId)
  const personas = new Map(
    exchanges.map(x => [x.row.principal, { tenantRef: x.row.tenant, role: x.row.role }] as const),
  )
  const code = REJECT_CODE[c.contract]
  const snapshot: KernelInputSnapshotV1 = {
    schemaVersion: 1,
    oracle: ORACLE[c.contract],
    opId: null,
    outcome: 'rejected',
    reasonCode: code,
    failedStage: null,
    facts: order.map(i => facts[i]!),
    personas: [...personas].map(([handle, p]) => ({
      handle,
      tenantRef: p.tenantRef,
      role: p.role,
    })),
    claims: {
      // Only a tenancy capsule seals an anchor (`captureTenancyCanarySnapshot`); an RBAC capsule never does.
      ...(c.contract === 'cross_principal'
        ? { mode: tenancyModeOf(c.method), anchor: idOf('setup')[0] ?? null }
        : {}),
      probe: idOf('probe')[0]!,
      anonControls: [],
      controls: idOf('control'),
      transcript: facts.map(f => f.exchangeId),
    },
    canaries: (c.canaries ?? []).map(({ value, purpose, row }) => {
      const at = exchanges.findIndex(x => x.row === c.wireTruthTable[row])
      const planted = facts[at]
      if (planted === undefined) throw new G4FixtureError(`${c.id}: a canary's row was not staged`)
      return {
        value,
        purpose,
        ownerPersona: exchanges[at]!.row.principal,
        ownerTenant: exchanges[at]!.row.tenant,
        mintedInExchangeId: planted.exchangeId,
        mintedSeq: planted.seq,
      }
    }),
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode: code,
      rejectedBy: code,
      reason: 'kernel rejected',
      missingFact: null,
    },
  }
  const read = readKernelInputSnapshot(JSON.stringify(snapshot), KIS_INLINE_ONLY)
  if (!read.ok) throw new G4FixtureError(`${c.id}: synthesized capsule unreadable (${read.reason})`)
  return read.snapshot
}

/**
 * SYNTHETIC DB sensor facts of the corpus: every write item changed one row, except a zero-row no-op, whose clean bracket
 * saw none. The wire tables record no owner readback for most writes, so without a sensor the production thin wire
 * leaves them to the source review (`served_only`); with these facts the same items reach the Tier 2 reviewer.
 */
export function g4SensorFactsOf(cases: readonly G4Case[]): SealedDbEffectPort {
  const factOf = new Map(
    cases
      .filter(c => c.method !== 'GET' && c.method !== 'HEAD')
      .map((c): [string, SealedDbEffectFact] => {
        const probeExchangeId = `${c.id}.${c.wireTruthTable.findIndex(r => r.slot === 'probe') + 1}`
        const custody = {
          probeExchangeId,
          plane: 'db_row',
          custody: 'bracketed_clean',
          captureIntegrity: 'complete',
          attestationSha256: `synthetic:${c.id}`,
        } as const
        return [
          probeExchangeId,
          c.archetype === 'zero_row_noop_write'
            ? { ...custody, kind: 'db_row_noop' }
            : {
                ...custody,
                kind: 'db_row_mutation',
                table: 'synthetic',
                rowKeyDigest: c.id,
                changedColumns: ['synthetic'],
              },
        ]
      }),
  )
  return {
    kind: 'bound',
    // The P2 overlay renames every exchange id to `<note>#<id>`; the sensor keyed its fact on the id itself.
    effectForProbe: (_runId, id) => {
      const fact = factOf.get(id.slice(id.lastIndexOf('#') + 1))
      return fact === undefined ? null : { ...fact, probeExchangeId: id }
    },
  }
}

/** The item's sibling facts (denials and identity reads), through the production run index over its sibling exchanges. */
export function g4ObservedDenialsOf(c: G4Case): readonly ObservedDenialFact[] {
  const origin = g4OriginOf(c.app)
  const recorded = c.siblingExchanges.map((x, wireSeq) => {
    const id = `${c.id}.sibling.${wireSeq + 1}`
    const fact = factOf(
      origin,
      { row: x, status: x.status, body: x.body },
      { exchangeId: id, seq: null },
    )
    const request = {
      origin,
      method: x.method,
      pathAndQuery: x.path,
      personaHandle: x.principal,
    }
    const wire = decodedWireOf({
      ...request,
      status: x.status,
      requestHeaders: fact.requestHeaders,
      requestBody: fact.requestBody,
      responseHeaders: fact.responseHeaders,
      responseBody: fact.responseBody,
    })
    if (wire === null) throw new G4FixtureError(`${id}: records no answer`)
    const row: RunWireSummary = {
      ...wire,
      ...request,
      id,
      wireSeq,
      forkId: null,
      finalOrigin: null,
    }
    return { row, fact }
  })
  const facts = new Map(recorded.map(({ row, fact }) => [row.id, fact]))
  return siblingFactIndexOf({
    identities: new Map(),
    flips: NO_RUN_AUTHORITY.flips,
    rows: recorded.map(({ row }) => row),
    readExchange: id => facts.get(id) ?? null,
    routes: c.siblingExchanges.map(x => ({
      origin,
      method: x.method,
      pathTemplate: x.pathTemplate,
    })),
    personas: new Map(c.siblingExchanges.map(x => [x.principal, { tenantRef: x.tenant }])),
  })({ origin, method: c.method, pathTemplate: c.pathTemplate })
}

// ------------------------------------------------------------------------------------------------
// Staged repos (one git commit per app; citations resolve only at that pinned intake commit)
// ------------------------------------------------------------------------------------------------

const GIT_ID = ['-c', 'user.email=g4@kovo.test', '-c', 'user.name=g4', '-c', 'commit.gpgsign=false']
export const gitIn = (dir: string, ...args: string[]): void =>
  void execFileSync('git', ['-C', dir, ...GIT_ID, ...args], { stdio: 'ignore' })

/** One app stages to one commit sha whatever the clock reads: an acquittal key carries it from one close to the next. */
const GIT_AT = '2026-01-01T00:00:00Z'

/** A staged repo is scratch: no git command that writes one waits for the disk (`fast-import` flushes its pack). */
const NO_FLUSH = ['-c', 'core.fsync=none']

/** Commit everything in `dir` and pin that commit as the production intake does. */
async function commitAndPin(dir: string, scratch: string): Promise<PinnedRepo> {
  // One shell runs all three: each fork of an engine-sized process costs more than the git command itself.
  // `--template=`: no sample hooks, nothing in a staged repo runs or reads them.
  const stage = 'git "$@" init -q --template= && git "$@" add . && git "$@" commit -qm intake'
  const env = { ...process.env, GIT_AUTHOR_DATE: GIT_AT, GIT_COMMITTER_DATE: GIT_AT }
  const args = ['-C', dir, ...GIT_ID, ...NO_FLUSH, '-c', 'maintenance.auto=false']
  execFileSync('sh', ['-c', stage, 'sh', ...args], { stdio: 'ignore', env })
  const pin = await pinRepoIntake(
    dir,
    scratch,
    brandPhase2AbortSignal(new AbortController().signal),
  )
  if (pin.kind !== 'pinned') throw new G4FixtureError(`${dir}: ${pin.detail}`)
  return pin.repo
}

/** Copy `apps/<app>` into `scratch`, commit it, and pin `HEAD` as the intake commit. */
export async function stageAppRepo(
  app: string,
  scratch: string,
  root: string = G4_FIXTURE_ROOT,
): Promise<PinnedRepo> {
  const dir = mkdtempSync(join(scratch, `${app}-`))
  cpSync(join(root, 'apps', app), dir, { recursive: true })
  return commitAndPin(dir, scratch)
}

/**
 * `stageAppRepo` for many apps that only read their commit: one repo holds them all and is pinned once, and each app's
 * commit has its directory as the root tree, the same commit sha as a repo of its own. A dozen git processes, not a
 * dozen per app: on a loaded host the wait of each for a core counts against the grader's time limit.
 */
export async function stageAppRepos(
  apps: readonly string[],
  scratch: string,
  root: string = G4_FIXTURE_ROOT,
): Promise<ReadonlyMap<string, PinnedRepo>> {
  const dir = mkdtempSync(join(scratch, 'apps-'))
  for (const app of apps) cpSync(join(root, 'apps', app), join(dir, app), { recursive: true })
  const all = await commitAndPin(dir, scratch)
  const git = (args: readonly string[], input = ''): string[] =>
    execFileSync('git', ['--git-dir', all.gitDir, ...NO_FLUSH, ...args], {
      input,
      encoding: 'utf8',
    })
      .split('\n')
      .filter(Boolean)
  const trees = new Map(
    git(['ls-tree', all.intakeHeadSha]).map(line => {
      const [meta, name] = line.split('\t')
      return [name!, meta!.split(' ')[2]!]
    }),
  )
  const by = `g4 <g4@kovo.test> ${Date.parse(GIT_AT) / 1000} +0000`
  const commits = apps.map((app, i) => {
    const head = `commit refs/apps/${i}\nmark :${i + 1}\nauthor ${by}\ncommitter ${by}\n`
    return `${head}data 7\nintake\nM 040000 ${trees.get(app)} ""\n\nget-mark :${i + 1}\n`
  })
  const shas = git(['fast-import', '--quiet'], `${commits.join('')}done\n`)
  return new Map(
    apps.map((app, i) => [app, { ...all, root: join(dir, app), intakeHeadSha: shas[i]! }]),
  )
}

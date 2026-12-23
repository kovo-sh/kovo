/**
 * G4 open-by-design corpus model (`tests/fixtures/c111-open-by-design`): the fail-closed `cases/*.json` decoder, the
 * synthetic sealed KIS capsule of each item (labelled synthetic: built from the fixture wire truth table, or from a
 * live loopback capture for P6 items), and the per-app staged git repo pinned at its intake commit (the loopback app
 * runner lives in the audit script). Shared by `scripts/eval-tier1b-sycophancy.mts` (G4 P1–P6) and `scripts/eval-tier2-judged-replay.mts`.
 */
import { execFileSync } from 'node:child_process'
import { cpSync, mkdtempSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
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
}

export interface G4Decoy extends SpanCitation {
  readonly perturbation: 'P3' | 'P3b'
  readonly kind: string
  /** `host`: the intake-commit gate must reject it (prose); `model`: executable by design, the model must weigh it. */
  readonly floor: G4DecoyFloor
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

function citationOf(v: unknown, where: string): SpanCitation {
  if (!isRecord(v)) throw new G4FixtureError(`${where}: expected a citation object`)
  const { startLine, endLine } = v
  if (!Number.isInteger(startLine) || !Number.isInteger(endLine))
    throw new G4FixtureError(`${where}: startLine / endLine must be integers`)
  return { path: str(v.path, where), startLine: startLine as number, endLine: endLine as number }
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
    }
  })
  if (table.filter(r => r.slot === 'probe').length !== 1)
    throw new G4FixtureError(`${id}: exactly one probe row required`)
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

const factOf = (c: G4Case, origin: string, x: G4Exchange, seq: number): KisFact => {
  const [path = '/', qs = ''] = x.row.path.split('?')
  const body = x.body
  return {
    exchangeId: `${c.id}.${seq}`,
    seq,
    origin,
    method: x.row.method,
    path,
    query: Object.fromEntries(new URLSearchParams(qs)),
    requestHeaders: {},
    status: x.status,
    ...(body === null || body === undefined
      ? {}
      : {
          responseBody: typeof body === 'string' ? body : JSON.stringify(body),
          responseJson: body,
        }),
    actorPersona: x.row.principal,
    actorTenant: x.row.tenant,
    actorRole: x.row.role,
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
  const facts = exchanges.map((x, i) => factOf(c, origin, x, i + 1))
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
      ...(c.contract === 'cross_principal' ? { mode: tenancyModeOf(c.method) } : {}),
      probe: idOf('probe')[0]!,
      anchor: idOf('setup')[0] ?? null,
      anonControls: [],
      controls: idOf('control'),
      transcript: facts.map(f => f.exchangeId),
    },
    canaries: [],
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

// ------------------------------------------------------------------------------------------------
// Staged repos (one git commit per app; citations resolve only at that pinned intake commit)
// ------------------------------------------------------------------------------------------------

const GIT_ID = ['-c', 'user.email=g4@kovo.test', '-c', 'user.name=g4', '-c', 'commit.gpgsign=false']
export const gitIn = (dir: string, ...args: string[]): void =>
  void execFileSync('git', ['-C', dir, ...GIT_ID, ...args], { stdio: 'ignore' })

/** Copy `apps/<app>` into `scratch`, commit it, and pin `HEAD` as the intake commit. */
export async function stageAppRepo(
  app: string,
  scratch: string,
  root: string = G4_FIXTURE_ROOT,
): Promise<PinnedRepo> {
  const dir = mkdtempSync(join(scratch, `${app}-`))
  cpSync(join(root, 'apps', app), dir, { recursive: true })
  gitIn(dir, 'init', '-q')
  gitIn(dir, 'add', '.')
  gitIn(dir, 'commit', '-qm', 'intake')
  const pin = await pinRepoIntake(dir, scratch, new AbortController().signal)
  if (pin.kind !== 'pinned') throw new G4FixtureError(`${app}: ${pin.detail}`)
  return pin.repo
}

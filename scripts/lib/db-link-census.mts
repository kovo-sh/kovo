/**
 * `check-kis-flips.mts --db-link-census`: over recorded DB brackets, how many the kernel's `actorLinked` guard links and
 * how many each schema-typing rule would unlink. Offline and read-only; it gives no verdict.
 *
 * The census restates `evaluateActorLink` (`db-row-actor-link.ts`) with switchable typing rules. With every rule off it
 * must agree with the kernel's own on each bracket recorded without a signed link catalog, else the run fails: a
 * drifted restatement counts nothing. The kernel types a bracket that signs one itself, so there `linked` is what the
 * untyped walk would say and `kernelLinked` what the kernel does.
 *  - `scalar`: a boolean, temporal or fractional-numeric cell names no row and no party;
 *  - `selfPk`: a row's own single-column engine-filled key never makes it point at a reached row (`inbound`), or names
 *    nothing at all (`everywhere`: `inbound` alone leaves the same pair of equal keys matching as a reached row's cell, an
 *    actor key and a whole-cell join);
 *  - `fk`: a declared FK cell speaks only for keys of the table it references (a key that is itself an FK shares its
 *    parent's key domain); enum, scale-0 numeric and undeclared cells stay open.
 * A capture records neither the key column nor its fill. The key column is inferred: the ONE column that spells the row
 * key on every captured row of its table. An integer one with no declared FK counts as engine-filled, so `selfPk` is an
 * upper bound. The host signs `fkEdges` for the captured tables and their FK ancestors only: any other link table (and
 * every table of a capture without `fkEdges`) is unattested, so `selfPk` and `fk` leave its cells open.
 */
import { createHash } from 'node:crypto'
import { globSync, lstatSync, readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { compositePkComponents } from '../../src/server/core/ids/custody-ids.ts'
import type {
  DbRowObservation,
  DbRowValueClass,
  HostDbRowSnapshotFact,
} from '../../src/server/host-db-snapshot-log.ts'
import {
  mergeRunLedger,
  sealLedger,
} from '../../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  evaluateActorLink,
  mayNameKey,
  refersToKey,
} from '../../src/server/kernel/causal/db-row-actor-link.ts'
import {
  foldedId,
  holds,
  identifies,
  norm,
  partyIdentitiesOf,
  type Owner,
  type Party,
} from '../../src/server/kernel/causal/db-row-diff-parties.ts'
import type { DbRowBracket } from '../../src/server/kernel/causal/db-row-diff-types.ts'
import {
  locateByCanary,
  rowKey,
  verifyDbRowOwnership,
  victimOwner,
  type DbRowOwnershipInput,
  type IndexedRow,
  type IndexedSnapshot,
  type LinkParties,
} from '../../src/server/kernel/causal/db-row-ownership.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import { extractMailboxes } from '../../src/server/kernel/support/wire-identity-floor.ts'
import {
  isKisCausalCapsule,
  type KisCausalProofInput,
} from '../../src/server/verify/replay/kis-causal-capsule.ts'
import {
  hydrateCausalProofInput,
  readKernelInputSnapshot,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  KIS_INLINE_ONLY,
  sqliteKisExchangeResolvers,
} from '../../src/server/verify/replay/kis-v3-store-codec.ts'
import { hasTable, runSqliteFiles } from './kis-canary-runs-dir.mts'

interface LinkRules {
  readonly scalar: boolean
  readonly selfPk: 'off' | 'inbound' | 'everywhere'
  readonly fk: boolean
}
const NO_RULES: LinkRules = { scalar: false, selfPk: 'off', fk: false }
const ALL_RULES: LinkRules = { scalar: true, selfPk: 'inbound', fk: true }
const CENSUS_RULES = {
  scalar_exclusion: { ...NO_RULES, scalar: true },
  self_pk_inbound: { ...NO_RULES, selfPk: 'inbound' },
  fk_key_domain: { ...NO_RULES, fk: true },
  all_three: ALL_RULES,
  self_pk_everywhere: { ...NO_RULES, selfPk: 'everywhere' },
  all_three_self_pk_everywhere: { ...ALL_RULES, selfPk: 'everywhere' },
} as const satisfies Record<string, LinkRules>
type CensusRule = keyof typeof CENSUS_RULES
const CENSUS_RULE_NAMES = Object.keys(CENSUS_RULES) as CensusRule[]

interface TypedCell {
  readonly table: string
  readonly column: string
  readonly valueClass: DbRowValueClass
  readonly value: string
}
type RowId = Pick<DbRowObservation, 'table' | 'pk'>

const cellsOf = ({ row }: IndexedRow): TypedCell[] =>
  row.cells.flatMap(({ column, valueClass, value }) =>
    value.kind === 'text' ? [{ table: row.table, column, valueClass, value: value.spelling }] : [],
  )
const isInteger = (c: TypedCell): boolean =>
  c.valueClass === 'signed_int' || c.valueClass === 'unsigned_int'
/** The catalog classes a decimal or float column as `other`: its literal carries the fraction (`12.50`). */
const isScalarNoise = (c: TypedCell): boolean =>
  c.valueClass === 'boolean' ||
  c.valueClass === 'temporal' ||
  (c.valueClass === 'other' && c.value.includes('.') && Number.isFinite(Number(c.value)))

interface CapturedSchema {
  /** Tables of the first read whose declared FKs the capture does not sign. */
  readonly unattested: ReadonlySet<string>
  readonly isKeyCell: (c: TypedCell) => boolean
  readonly fkRefOf: (c: TypedCell) => string | undefined
  readonly keyDomainOf: (table: string) => string
}

/** The schema facts the bracket's reads attest or imply (see the section doc). */
function capturedSchemaOf(reads: readonly IndexedSnapshot[]): CapturedSchema {
  const keyColumns = new Map<string, ReadonlySet<string>>()
  for (const r of reads.flatMap(s => [...s.rows.values(), ...s.links.values()])) {
    const { table, pk, presence } = r.row
    if (presence !== 'present') continue
    const single = compositePkComponents(pk) === null
    const spelled = cellsOf(r).flatMap(c => (single && c.value === pk ? [c.column] : []))
    const prior = keyColumns.get(table)
    keyColumns.set(table, new Set(spelled.filter(c => prior?.has(c) ?? true)))
  }
  const isKeyColumn = (table: string, column: string): boolean => {
    const columns = keyColumns.get(table)
    return columns?.size === 1 && columns.has(column)
  }
  const first = reads[0]?.fact
  const capture = first?.capture
  const edges = capture?.kind === 'complete' ? capture.fkEdges : undefined
  const refs = new Map(edges?.map(e => [rowKey(e.table, e.column), e.refTable] as const))
  const parents = new Map<string, string>()
  const keyDomainOf = (table: string): string => {
    let root = table
    for (let up = parents.get(root); up !== undefined; up = parents.get(root)) root = up
    return root
  }
  for (const e of edges ?? []) {
    const [child, parent] = [keyDomainOf(e.table), keyDomainOf(e.refTable)]
    if (isKeyColumn(e.table, e.column) && child !== parent) parents.set(child, parent)
  }
  const covered = new Set(
    edges === undefined ? [] : [...first!.tables, ...edges.flatMap(e => [e.table, e.refTable])],
  )
  return {
    unattested: new Set([...keyColumns.keys()].filter(t => !covered.has(t)).sort()),
    isKeyCell: c => isKeyColumn(c.table, c.column),
    fkRefOf: c => refs.get(rowKey(c.table, c.column)),
    keyDomainOf,
  }
}

/** One cell (or, for a row the actor holds, one row) that keeps a bracket linked. */
interface OpenCollision {
  readonly via:
    | 'inbound'
    | 'outbound'
    | 'sibling'
    | 'actor_held_row'
    | 'actor_key'
    | 'actor_join'
    | 'actor_identity'
    | 'actor_mail_domain'
  readonly at: string
  readonly names: string
}
interface LinkCase {
  readonly s0: IndexedSnapshot
  readonly pre: readonly IndexedRow[]
  readonly target: RowId
  readonly who: LinkParties
  readonly schema: CapturedSchema
}

/**
 * A captured text, uuid or opaque cell may be a credential (a password hash, a session key), so it prints as a digest that
 * still tells equal values apart; numbers, flags, enums and instants print verbatim.
 */
const digestOf = (v: string): string =>
  `sha256:${createHash('sha256').update(v, 'utf8').digest('hex').slice(0, 12)}`
const nameRow = (r: RowId): string =>
  `${r.table}[${Number.isSafeInteger(Number(r.pk)) ? r.pk : digestOf(r.pk)}]`
function nameCell(c: TypedCell): string {
  const open =
    isInteger(c) || c.valueClass === 'enum' || c.valueClass === 'boolean' || isScalarNoise(c)
  return `${c.table}.${c.column} = ${open ? c.value : digestOf(c.value)}`
}
const mailDomainsOf = (values: Iterable<string>): Set<string> =>
  new Set([...values].flatMap(extractMailboxes).map(m => norm(m.slice(m.lastIndexOf('@') + 1))))

/** `actorLinked` under `rules`: every collision on a path from the judged row to the actor (empty: not linked). */
function linkCollisions(k: LinkCase, rules: LinkRules): OpenCollision[] {
  const { s0, pre, target, who, schema } = k
  const enginePk = (c: TypedCell): boolean =>
    !schema.unattested.has(c.table) &&
    isInteger(c) &&
    schema.isKeyCell(c) &&
    schema.fkRefOf(c) === undefined
  const read = (r: IndexedRow): TypedCell[] =>
    cellsOf(r).filter(
      c => !(rules.scalar && isScalarNoise(c)) && !(rules.selfPk === 'everywhere' && enginePk(c)),
    )
  const speaksFor = (c: TypedCell, table: string): boolean => {
    const ref = rules.fk ? schema.fkRefOf(c) : undefined
    return ref === undefined || schema.keyDomainOf(ref) === schema.keyDomainOf(table)
  }
  const carries = (c: TypedCell, key: RowId): boolean =>
    speaksFor(c, key.table) && mayNameKey(c.value, key.pk)
  /** `c` names the row `key`; a bracket row only by a cell that refers to it, as the kernel reads one. */
  const meets = (c: TypedCell, key: RowId): boolean =>
    s0.rows.has(rowKey(key.table, key.pk))
      ? speaksFor(c, key.table) && refersToKey(c.value, key.pk)
      : carries(c, key)
  const pointers = (r: IndexedRow): TypedCell[] =>
    read(r).filter(c => rules.selfPk === 'off' || !enginePk(c))

  // The frontier walk; each reached row keeps the edges that first reached it.
  const targetKey = rowKey(target.table, target.pk)
  const reached: IndexedRow[] = []
  const edges = new Map<string, { readonly from: string; readonly hit: OpenCollision }[]>()
  const keyOf = (r: IndexedRow): string => rowKey(r.row.table, r.row.pk)
  const inboundEdges = (r: IndexedRow, via: 'inbound' | 'sibling') =>
    [target, ...reached.map(x => x.row)].flatMap(key =>
      pointers(r)
        .filter(c => carries(c, key))
        .map(c => ({
          from: rowKey(key.table, key.pk),
          hit: { via, at: nameCell(c), names: nameRow(key) },
        })),
    )
  const pending = new Set(s0.links.values())
  // A bracket row is walked only as a container a reached row names; one that names a reached row is a sibling (below).
  const unnamed = new Set([...s0.rows.values()].filter(r => !pre.includes(r)))
  for (let grew = true; grew;) {
    grew = false
    for (const r of [...pending, ...unnamed]) {
      const outbound = [...pre, ...reached].flatMap(x =>
        read(x)
          .filter(c => meets(c, r.row))
          .map(c => ({
            from: pre.includes(x) ? targetKey : keyOf(x),
            hit: { via: 'outbound', at: nameCell(c), names: nameRow(r.row) } as const,
          })),
      )
      const found = [...(unnamed.has(r) ? [] : inboundEdges(r, 'inbound')), ...outbound]
      if (found.length === 0) continue
      edges.set(keyOf(r), found)
      reached.push(r)
      pending.delete(r)
      unnamed.delete(r)
      grew = true
    }
  }

  // The actor's side: its frontier rows, their join values, its bracket keys, identities and mailbox domains.
  const links = [...s0.links.values()]
  const heldText = (o: Owner): string[] =>
    links.filter(r => holds(r.row, o)).flatMap(r => read(r).map(c => c.value))
  const { actorIds, ownerIds } = who
  const ownerMail = [...(ownerIds.mailboxes ?? []), ...ownerIds.ownMailboxes]
  const ownerDomains = mailDomainsOf([...ownerMail, ...heldText(who.owner)])
  const actorDomains = mailDomainsOf([...actorIds.ownMailboxes, ...heldText(who.actor)])
  const domainHit = (v: string): boolean => {
    const n = norm(v)
    const bare = n.startsWith('@') ? n.slice(1) : n
    return [bare, ...mailDomainsOf([v])].some(d => actorDomains.has(d) && !ownerDomains.has(d))
  }
  const actorRows = links.filter(r => holds(r.row, who.actor))
  const joins = (r: IndexedRow): TypedCell[] =>
    read(r).filter(
      c => c.valueClass !== 'boolean' && c.valueClass !== 'temporal' && foldedId(c.value) !== '',
    )
  const actorJoins = actorRows.flatMap(joins)
  const keyTableOf = (c: TypedCell): string | undefined =>
    schema.fkRefOf(c) ?? (schema.isKeyCell(c) ? c.table : undefined)
  const joinable = (a: TypedCell, b: TypedCell): boolean => {
    const [ta, tb] = [keyTableOf(a), keyTableOf(b)]
    return (ta === undefined || speaksFor(b, ta)) && (tb === undefined || speaksFor(a, tb))
  }
  const actorKeys = [...s0.rows.values(), ...links].flatMap(r =>
    holds(r.row, who.actor) ? [r.row] : [],
  )
  const actorHits = (r: IndexedRow): OpenCollision[] => {
    // The actor's own row is a link as a whole: no typing rule on its cells changes that.
    if (holds(r.row, who.actor))
      return [{ via: 'actor_held_row', at: nameRow(r.row), names: 'actor' }]
    const hits: OpenCollision[] = []
    for (const c of read(r)) {
      const at = nameCell(c)
      if (identifies(actorIds, c.value)) hits.push({ via: 'actor_identity', at, names: 'actor' })
      if (domainHit(c.value)) hits.push({ via: 'actor_mail_domain', at, names: 'actor' })
      for (const key of actorKeys)
        if (meets(c, key)) hits.push({ via: 'actor_key', at, names: nameRow(key) })
    }
    for (const c of joins(r))
      for (const j of actorJoins)
        if (foldedId(j.value) === foldedId(c.value) && joinable(c, j))
          hits.push({ via: 'actor_join', at: nameCell(c), names: nameCell(j) })
    return hits
  }

  const out: OpenCollision[] = []
  const trail: string[] = []
  for (const r of pre) out.push(...actorHits(r))
  for (const r of reached) {
    const hits = actorHits(r)
    out.push(...hits)
    if (hits.length > 0) trail.push(keyOf(r))
  }
  for (const r of unnamed) {
    const [shared, hits] = [inboundEdges(r, 'sibling'), actorHits(r)]
    if (shared.length === 0 || hits.length === 0) continue
    out.push(...shared.map(e => e.hit), ...hits)
    trail.push(...shared.map(e => e.from))
  }
  const seen = new Set<string>()
  for (let key = trail.pop(); key !== undefined; key = trail.pop()) {
    if (seen.has(key)) continue
    seen.add(key)
    for (const e of edges.get(key) ?? []) {
      out.push(e.hit)
      trail.push(e.from)
    }
  }
  return [...new Map(out.map(c => [JSON.stringify(c), c])).entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([, c]) => c)
}

type DbLinkRequest = Extract<KisCausalProofInput, { readonly dbRowDiff: DbRowBracket }>
const isDbLinkRequest = (r: KisCausalProofInput): r is DbLinkRequest =>
  'dbRowDiff' in r && r.dbRowDiff !== undefined

/** The bracket at the point the kernel asks `actorLinked`, or the guard that refuses it first. */
function linkCaseOf(req: DbLinkRequest): LinkCase | string {
  const b = req.dbRowDiff
  if (req.runWide === undefined) return 'run_wide_unattested'
  const run = mergeRunLedger(req.runWide.priorRunExchanges, req.ledger)
  const sealed = run === null ? null : sealLedger(run)
  if (sealed === null) return 'ledger_unsealed'
  const probe = sealed.arms.get(b.probeExchangeId)
  if (probe === undefined) return 'arm_uncited'
  const { canonicalActor, tenant } = probe.fact
  if (canonicalActor === null || tenant === null) return 'db_row_diff_probe_actor_unattested'
  const slots: DbRowOwnershipInput['slots'] =
    b.kind === 'db_row_read'
      ? [
          { fact: b.sPre, phase: 'sPre' },
          { fact: b.sPost, phase: 'sPost' },
        ]
      : [
          { fact: b.s0PreControl, phase: 's0' },
          { fact: b.s1PreProbe, phase: 's1' },
          { fact: b.s2PostProbe, phase: 's2' },
          { fact: b.s3Persist, phase: 's3' },
        ]
  const v = verifyDbRowOwnership({ slots, signingKey: null })
  if (v.kind === 'rejected') return v.reasonCode
  const [s0, s1] = v.reads
  if (s0 === undefined || s1 === undefined) return 'db_row_diff_target_unobserved'
  const located = [s0, s1].map(s =>
    b.kind === 'db_row_read'
      ? locateByCanary(s, b.canary)
      : (s.rows.get(rowKey(b.targetTable, b.targetPk)) ?? null),
  )
  const [r0, r1] = located
  if (r0 == null || r1 == null || r0.row.table !== r1.row.table || r0.row.pk !== r1.row.pk)
    return b.kind === 'db_row_read'
      ? 'db_row_diff_canary_unlocated'
      : 'db_row_diff_target_unobserved'
  if (r0.row.presence !== 'present' || r1.row.presence !== 'present')
    return 'db_row_diff_target_not_preexisting'
  if (req.victimTenancy !== 'cross_tenant') return 'db_row_diff_row_owned_by_actor'
  const actor: Owner = { principal: norm(canonicalActor), tenant: norm(tenant) }
  const owner = victimOwner([r0.row, r1.row], actor)
  if (typeof owner === 'string') return owner
  const parties: readonly [Party, Party] = [
    { role: 'owner', ...owner },
    { role: 'actor', ...actor },
  ]
  const first: HostDbRowSnapshotFact = s0.fact
  const source = { p: sealed.p, run: [...sealed.arms.values()], first }
  const [ownerIds, actorIds] = parties.map(x =>
    partyIdentitiesOf(source, x, parties, new Set([b.probeExchangeId])),
  )
  return {
    s0,
    // The read stage hands `actorLinked` the first reading alone, the write stage both.
    pre: b.kind === 'db_row_read' ? [r0] : [r0, r1],
    target: r0.row,
    who: { actor, owner, actorIds: actorIds!, ownerIds: ownerIds! },
    schema: capturedSchemaOf(v.reads),
  }
}

const censusKernel = createKernel()

function censusBracket(source: string, req: DbLinkRequest) {
  const verdict = censusKernel.evaluateCausalProof(req)
  const kernelReject = verdict.ok
    ? null
    : 'reason' in verdict.unsat
      ? verdict.unsat.reason
      : verdict.rejectCode
  const shared = { source, kind: req.dbRowDiff.kind, kernelReject }
  const k = linkCaseOf(req)
  if (typeof k === 'string') return { ...shared, state: 'refused_before_link', by: k } as const
  const linked = linkCollisions(k, NO_RULES).length > 0
  // Readings of any other row are no reading of the judged one: linked (fail closed).
  const kernelLinked =
    k.pre.length === 0 ||
    k.pre.some(r => r.row.pk !== k.target.pk) ||
    evaluateActorLink(k.s0, k.pre, k.who).kind === 'linked'
  if (k.s0.fact.linkCatalog === undefined && linked !== kernelLinked)
    throw new Error(`the census disagrees with the kernel's evaluateActorLink on ${source}`)
  return {
    ...shared,
    state: linked ? 'linked' : 'not_linked',
    kernelLinked,
    target: nameRow(k.target),
    unattestedTables: [...k.schema.unattested],
    flipsUnder: linked
      ? CENSUS_RULE_NAMES.filter(n => linkCollisions(k, CENSUS_RULES[n]).length === 0)
      : [],
    remaining: linked ? linkCollisions(k, ALL_RULES) : [],
  } as const
}

/** Every `*.json` and `kovo.sqlite` file `path` names: a file, a directory (walked) or a glob. */
function capsuleFiles(path: string): string[] {
  const direct = lstatSync(path, { throwIfNoEntry: false })
  const roots = direct === undefined ? globSync(path) : [path]
  if (roots.length === 0) throw new Error(`No capsule matches: ${path}`)
  return roots.flatMap(root => {
    if (!lstatSync(root).isDirectory()) return [resolve(root)]
    const json = readdirSync(root, { recursive: true, withFileTypes: true })
      .filter(e => e.isFile() && e.name.endsWith('.json'))
      .map(e => resolve(join(e.parentPath, e.name)))
    return [...json, ...[...runSqliteFiles(root)].map(p => resolve(p))]
  })
}

/** The DB-bracket requests recorded in one file (`null`: a DB capsule that no longer reads). */
function* recordedDbRequests(path: string): Generator<readonly [string, DbLinkRequest | null]> {
  const label = relative(process.cwd(), path)
  const ofSnapshot = (read: ReturnType<typeof readKernelInputSnapshot>) => {
    if (!read.ok) return null
    const { snapshot: s } = read
    if (s.custody !== undefined || s.causal === undefined) return undefined
    const req = hydrateCausalProofInput(s)
    return isDbLinkRequest(req) ? req : undefined
  }
  if (!path.endsWith('.json')) {
    using db = new DatabaseSync(path, { readOnly: true })
    if (!hasTable(db, 'kernel_input_snapshots')) return
    const exchangesOf = sqliteKisExchangeResolvers(db)
    const rows = db.prepare(
      'SELECT run_id, attempt_index, snapshot_json FROM kernel_input_snapshots ' +
        `WHERE instr(snapshot_json, '"db_row_') > 0 ORDER BY run_id, attempt_index, id`,
    )
    for (const row of rows.iterate()) {
      const runId = String(row.run_id)
      const req = ofSnapshot(readKernelInputSnapshot(String(row.snapshot_json), exchangesOf(runId)))
      if (req !== undefined) yield [`${label}#${runId}/${String(row.attempt_index)}`, req]
    }
    return
  }
  const text = readFileSync(path, 'utf8')
  // The bracket kinds are quoted JSON strings: a file naming neither holds no bracket, so it is never parsed.
  if (!text.includes('"db_row_diff"') && !text.includes('"db_row_read"')) return
  const doc = JSON.parse(text) as {
    readonly schemaVersion?: unknown
    readonly causalSealerPins?: readonly { readonly id: string; readonly request: unknown }[]
  }
  if (doc.schemaVersion !== undefined) {
    const req = ofSnapshot(readKernelInputSnapshot(text, KIS_INLINE_ONLY))
    if (req !== undefined) yield [label, req]
  }
  for (const pin of doc.causalSealerPins ?? []) {
    if (!isKisCausalCapsule(pin.request)) yield [`${label}#${pin.id}`, null]
    else if (isDbLinkRequest(pin.request)) yield [`${label}#${pin.id}`, pin.request]
  }
}

const PARITY_CORPUS = join(import.meta.dirname, '..', '..', 'tests', 'parity', 'corpus')

export function dbLinkCensus(paths: readonly string[]) {
  const files = [...new Set([PARITY_CORPUS, ...paths].flatMap(capsuleFiles))].sort()
  const brackets: ReturnType<typeof censusBracket>[] = []
  const unreadable: string[] = []
  for (const file of files)
    for (const [source, req] of recordedDbRequests(file))
      if (req === null) unreadable.push(source)
      else brackets.push(censusBracket(source, req))
  const count = (f: (b: (typeof brackets)[number]) => boolean): number => brackets.filter(f).length
  const refusedBeforeLink: Record<string, number> = {}
  for (const b of brackets)
    if (b.state === 'refused_before_link')
      refusedBeforeLink[b.by] = (refusedBeforeLink[b.by] ?? 0) + 1
  const linked = count(b => b.state === 'linked')
  return {
    census: 'db_link',
    files: files.length,
    totals: {
      brackets: brackets.length,
      dbRowDiff: count(b => b.kind === 'db_row_diff'),
      dbRowRead: count(b => b.kind === 'db_row_read'),
      unreadable: unreadable.length,
      kernelOwnerUnattested: count(b => b.kernelReject === 'db_row_diff_row_owner_unattested'),
      kernelActorLinked: count(b => b.kernelReject === 'db_row_diff_actor_linked'),
      refusedBeforeLink,
      notLinked: count(b => b.state === 'not_linked'),
      linked,
      /** Linked brackets with a table whose FKs are unsigned: their `selfPk` and `fk` flips are a lower bound. */
      linkedSchemaIncomplete: count(b => b.state === 'linked' && b.unattestedTables.length > 0),
    },
    rules: CENSUS_RULE_NAMES.map(rule => {
      const flips = count(b => b.state === 'linked' && b.flipsUnder.includes(rule))
      return { rule, flips, stillLinked: linked - flips }
    }),
    unreadable,
    brackets,
  } as const
}

export function renderCensus(c: ReturnType<typeof dbLinkCensus>): string {
  const t = c.totals
  const lines = [
    `DB brackets: ${t.brackets} (${t.dbRowDiff} db_row_diff, ${t.dbRowRead} db_row_read) in ${c.files} files; ` +
      `${t.unreadable} unreadable`,
    `Kernel rejects db_row_diff_row_owner_unattested: ${t.kernelOwnerUnattested}`,
    `Kernel rejects db_row_diff_actor_linked: ${t.kernelActorLinked}`,
    `actorLinked: ${t.linked} linked (${t.linkedSchemaIncomplete} with tables whose FKs are unsigned), ${t.notLinked} not linked`,
    ...Object.entries(t.refusedBeforeLink)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([by, n]) => `Refused before the link guard: ${n} ${by}`),
    '',
    `${'RULE'.padEnd(34)}FLIPS  STILL_LINKED`,
    ...c.rules.map(r => `${r.rule.padEnd(34)}${String(r.flips).padEnd(7)}${r.stillLinked}`),
    '',
    'A flip clears actorLinked only; later guards still apply. The key column and its engine fill are inferred.',
  ]
  for (const b of c.brackets) {
    if (b.state !== 'linked') continue
    lines.push(
      '',
      `LINKED ${b.source} ${b.target}: flips under ${b.flipsUnder.join(', ') || 'none'}`,
    )
    if (b.unattestedTables.length > 0)
      lines.push(`  FKs unsigned: ${b.unattestedTables.join(', ')}`)
    for (const r of b.remaining) lines.push(`  ${r.via} ${r.at} -> ${r.names}`)
  }
  for (const source of c.unreadable) lines.push(`UNREADABLE ${source}`)
  return lines.join('\n')
}

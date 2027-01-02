/**
 * The repo's declared GraphQL root fields on the run's surface. A schema document names no URL, so its operations wait
 * here, attributed to the declaring file and its schema (`groupSdlDocuments`), until an answered GraphQL request shows the path that serves them; only then do
 * they enter the surface ledger, under the exact `POST <path>#gql:<kind>:<field>` key the wire spells.
 *
 * A schema is bound to a path by evidence alone: the path answered a root field only that schema declares, or it is the
 * only one declaring every declared field the path answered. Two schemas sharing a field stay unbound until another field
 * tells them apart. Advisory facts: nothing is ranked or gated, and nothing here confirms a finding.
 *
 * "Answered" means executed: a server that does not declare a field refuses the request, often with a `200` too, so the
 * response has to carry the field, or an error raised while running it (`GraphqlResponseEnvelopeFact`).
 *
 * A schema the target itself answers with (introspection) is served by the path that answered it (`introspectedPathOf`);
 * the repo's own copy of it is then bound there too (`observeIntrospection`).
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { OperationIdentity } from '../../core/coverage/operation-identity.ts'
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import { isServedAnswer, type SurfaceExchange } from '../../core/coverage/surface-ledger-types.ts'
import { parseRepoRelativePath, type RepoRelativePath } from '../../core/path/repo-relative-path.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { SHARED_FILE_MODE, writeFileAtomic } from '../../core/scratch/shared-plane-files.ts'
import type { CanonicalRouteTemplate } from '../../core/url/route-template.ts'
import {
  declaredTemplateOf,
  graphqlOpTypeOf,
  type DeclaredSpecOperation,
  type GraphqlOpType,
} from '../../discovery/declared-spec-operation.ts'
import { readSdlDocuments } from '../../discovery/providers/phase0/static-routes.ts'
import {
  parseGraphqlIntrospectionOperations,
  type GraphqlRootField,
} from '../../discovery/route-ir/graphql-introspection.ts'
import {
  groupSdlDocuments,
  type SchemaGroupId,
} from '../../discovery/route-ir/graphql-sdl-groups.ts'
import type { SurfaceTopology } from '../../discovery/surface-topology.ts'
import { readGraphqlOpId, type GraphqlCallReading } from '../../protocol/graphql-op-id.ts'
import { splitOperationSuffix, withOperationSuffix } from '../../protocol/operation-key.ts'
import { paramNamesOf, type ParamDeclarationSource } from '../../protocol/param-name.ts'
import { assertNever } from './seam-contracts.ts'
import { GRAPHQL_OPERATIONS_DOC } from './shared-plane-readme.ts'
import { scrubWireRoute, type GraphqlResponseEnvelopeFact } from './swarm-hop-tap.ts'
import { isMissingFile } from './wire-index-tail.ts'

/** One declared root field, its argument paths (`input.ownerId`) and where it is declared (a `graphql-operations.jsonl` row). */
export interface DeclaredGraphqlRow {
  readonly opType: GraphqlOpType
  readonly field: string
  readonly args: readonly string[]
  readonly declaringFile: RepoRelativePath
  readonly line: number
  /** The schema the declaring document belongs to. */
  readonly schemaGroup: SchemaGroupId
}

/** What shows that a `2xx` answer executed the fields its request selected. */
type GraphqlAnswerBasis =
  | { readonly kind: 'wire'; readonly envelope: GraphqlResponseEnvelopeFact }
  /** A browser frame or an answer kept from before the seed: its response body was not kept. */
  | { readonly kind: 'status_only' }

/** A declared root field on the path that serves it, with its argument paths. */
interface PlacedGraphqlOperation extends Pick<GraphqlRootField, 'args' | 'paramRead'> {
  readonly operation: DeclaredSpecOperation
}

const fieldKey = (opType: string, field: string): string => `${opType}:${field}`

/** Root fields on the path that serves them. */
const placedOn = (
  path: CanonicalRouteTemplate,
  fields: readonly GraphqlRootField[],
): PlacedGraphqlOperation[] =>
  fields.map(({ opType, field, args, paramRead }) => ({
    operation: { kind: 'graphql_sdl', transport: { kind: 'observed', path }, opType, field },
    args,
    paramRead,
  }))

/**
 * Every root field the walk's SDL documents declare, once per file. A document whose path is withheld by custody still
 * completes the schema it belongs to, but its own fields are only counted (`withheldDocuments`): its path must not reach a
 * worker.
 */
export function declaredGraphqlRowsOf(
  repoRoot: string,
  topology: SurfaceTopology,
): {
  readonly rows: readonly DeclaredGraphqlRow[]
  /** SDL documents read, those declaring no root operation included. */
  readonly documents: number
  readonly unread: number
  readonly withheldDocuments: number
  /** Joins of documents into one schema refused as contradictory. */
  readonly groupingConflicts: number
} {
  const { documents, unread } = readSdlDocuments(repoRoot, topology)
  const { operations, groupings, conflictCount } = groupSdlDocuments(documents)
  const withheldDocuments = [...groupings].filter(
    ([rel, { kind }]) =>
      kind !== 'no_root_operations' && parseRepoRelativePath(rel).kind === 'rejected',
  ).length
  const rows: DeclaredGraphqlRow[] = []
  const seen = new Set<string>()
  for (const { type, field, args, file, line, schemaGroup } of operations) {
    const declaring = parseRepoRelativePath(file)
    if (declaring.kind === 'rejected') continue
    const opType = graphqlOpTypeOf(type)
    const key = `${declaring.path} ${fieldKey(opType, field)}`
    if (seen.has(key)) continue
    seen.add(key)
    rows.push({ opType, field, args, declaringFile: declaring.path, line, schemaGroup })
  }
  return {
    rows,
    documents: documents.length,
    unread,
    withheldDocuments,
    groupingConflicts: conflictCount,
  }
}

/** The operations of a decoded request (`[]`: none, or more were sent than were read). */
function callsOf(opId: string): readonly GraphqlCallReading[] {
  const reading = readGraphqlOpId(opId)
  switch (reading.kind) {
    case 'single':
      return [reading.call]
    case 'batch':
      return reading.calls
    case 'batch_overflow':
    case 'not_graphql':
    case 'malformed':
      return []
    default:
      return assertNever(reading, 'GraphqlOpIdReading')
  }
}

/**
 * The path an introspection answer came from (`null`: not one). `opId` is the operation the host decoded from the request:
 * a schema dump a plain `GET` downloads, or a REST route echoing one, carries the same JSON but says nothing of where its
 * operations are served.
 */
function introspectedPathOf(ex: { readonly path: string; readonly opId: string }): string | null {
  const introspects = callsOf(ex.opId).some(
    c => c.kind === 'root_fields' && c.opType === 'query' && c.fields.includes('__schema'),
  )
  return introspects ? (URL.parse(ex.path, 'http://path.invalid')?.pathname ?? null) : null
}

/** The schema a served body declares; `path`: where it is served (`introspectedPathOf`). */
type IntrospectionReading =
  | { readonly kind: 'none' }
  | { readonly kind: 'unparsable' }
  | {
      readonly kind: 'schema'
      readonly fields: readonly GraphqlRootField[]
      readonly path: string | null
    }

export function readIntrospection(
  text: string,
  ex: Parameters<typeof introspectedPathOf>[0],
): IntrospectionReading {
  if (!text.includes('"__schema"')) return { kind: 'none' }
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch {
    return { kind: 'unparsable' }
  }
  const fields = parseGraphqlIntrospectionOperations(json)
  return fields.length === 0
    ? { kind: 'none' }
    : { kind: 'schema', fields, path: introspectedPathOf(ex) }
}

export function writeDeclaredGraphqlDoc(rows: readonly DeclaredGraphqlRow[], outDir: string): void {
  const body = rows.map(r => `${JSON.stringify(r)}\n`).join('')
  writeFileAtomic(join(outDir, GRAPHQL_OPERATIONS_DOC), body, SHARED_FILE_MODE)
}

/** The plane's published rows (`[]`: a repo without a schema document); a malformed row throws. */
export function planeDeclaredGraphqlOf(planeHostDir: string): DeclaredGraphqlRow[] {
  let text: string
  try {
    text = readFileSync(join(planeHostDir, GRAPHQL_OPERATIONS_DOC), 'utf8')
  } catch (err) {
    if (isMissingFile(err)) return []
    throw err
  }
  return text
    .split('\n')
    .filter(line => line !== '')
    .map(line => JSON.parse(line) as DeclaredGraphqlRow)
}

/** The root fields a request selected and its answer shows were executed, as field keys. */
function executedFieldKeysOf(opId: string, basis: GraphqlAnswerBasis): readonly string[] {
  const selected = callsOf(opId).flatMap(c =>
    c.kind === 'root_fields' ? c.fields.map(field => fieldKey(c.opType, field)) : [],
  )
  if (basis.kind === 'status_only') return selected
  const { envelope } = basis
  if (envelope.kind !== 'graphql_envelope') return []
  const executed = new Set([...envelope.servedOperations, ...envelope.failedOperations])
  return selected.filter(key => executed.has(`gql:${key}`))
}

/** Credit served roots without attributing whole-response canaries or inputs to them. */
function recordGraphqlMemberAnswers(
  ledger: RunSurfaceLedger,
  sighting: SurfaceExchange,
  members: readonly string[],
): void {
  const { path, opId } = splitOperationSuffix(sighting.path)
  for (const member of members) {
    if (member === opId) continue
    const answer = {
      ...sighting,
      path: withOperationSuffix(path, member),
      graphqlErrors: undefined,
      attestedOwners: [],
      wireObservedServedIdParams: [],
    }
    // The compound row already records a partial answer. Update a root only if it has its own row.
    if (sighting.graphqlErrors?.kind === 'partial') {
      const root = ledger.identityOf(answer)
      if (root.kind === 'rejected' || ledger.operation(root.identity.key) === null) continue
    }
    ledger.recordExchange(answer)
  }
}

/** Run-scoped, owned by the run's `RunSurfaceAdapter`; bounded by the declared documents. */
export class DeclaredGraphqlSurface {
  private readonly rowsByGroup = new Map<SchemaGroupId, DeclaredGraphqlRow[]>()
  private readonly groupsByField = new Map<string, Set<SchemaGroupId>>()
  /** Declared fields each `<origin> <path>` answered. */
  private readonly answered = new Map<string, Set<string>>()
  /** `<origin> <path>`s each schema is bound to. */
  private readonly places = new Map<SchemaGroupId, Set<string>>()
  private readonly ledger: RunSurfaceLedger
  private readonly counter: (name: string, delta?: number) => void

  constructor(ledger: RunSurfaceLedger, counter: (name: string, delta?: number) => void) {
    this.ledger = ledger
    this.counter = counter
  }

  seed(rows: readonly DeclaredGraphqlRow[]): void {
    if (rows.length === 0) return
    for (const row of rows) {
      const { schemaGroup } = row
      const key = fieldKey(row.opType, row.field)
      const known = this.rowsByGroup.get(schemaGroup) ?? []
      this.rowsByGroup.set(schemaGroup, [...known, row])
      this.groupsByField.set(key, (this.groupsByField.get(key) ?? new Set()).add(schemaGroup))
    }
    for (const { identity, answers, liveExemplar } of this.ledger.snapshot().operations)
      // An answer that served no field may have refused one its server never declared.
      if (answers.some(isServedAnswer))
        this.observe(identity, { kind: 'status_only' }, liveExemplar)
  }

  /** A browser frame has no response body; the frame's status is the only answer available. */
  observeStatus(identity: OperationIdentity, status: number): void {
    if (status >= 200 && status < 300) this.observe(identity, { kind: 'status_only' }, null)
  }

  observeHop(
    identity: OperationIdentity,
    sighting: SurfaceExchange,
    envelope: GraphqlResponseEnvelopeFact,
  ): void {
    if (sighting.status < 200 || sighting.status >= 300) return
    if (envelope.kind === 'graphql_result_only') this.counter('route_ledger.graphql_result_only')
    if (envelope.kind !== 'graphql_envelope') return
    recordGraphqlMemberAnswers(this.ledger, sighting, envelope.servedOperations)
    this.observe(identity, { kind: 'wire', envelope }, sighting.liveExemplar)
  }

  /** A GraphQL request the target answered `2xx`: the declared operations it newly binds to that request's path. */
  private observe(
    { origin, operation }: OperationIdentity,
    basis: GraphqlAnswerBasis,
    liveExemplar: string | null,
  ): void {
    const executed = executedFieldKeysOf(operation.opId, basis)
    const declared = executed.filter(k => this.groupsByField.has(k))
    if (declared.length === 0) return
    const place = `${origin} ${operation.template}`
    const answered = new Set([...(this.answered.get(place) ?? []), ...declared])
    this.answered.set(place, answered)
    const serving = this.groupsServing(answered, new Set(this.rowsByGroup.keys()))
    this.recordPlaced(origin, this.bind(serving, origin, operation.template), liveExemplar)
  }

  /**
   * The whole schema a path answered an introspection query with: the declared operations it newly binds there. Only a
   * declared schema every field of which the answer holds can be that one.
   */
  observeIntrospection(
    servingOrigin: string,
    servedPath: string,
    fields: readonly GraphqlRootField[],
    exemplar: string | null,
  ): number {
    const exactPath = scrubWireRoute(servedPath, [])
    const named =
      exactPath === null
        ? null
        : this.ledger.identityOf({
            origin: servingOrigin,
            method: 'POST',
            path: exactPath,
          })
    if (exactPath === null || named?.kind !== 'identified') {
      this.counter('route_ledger.introspection_unplaced')
      return 0
    }
    const {
      origin,
      operation: { template },
    } = named.identity
    const liveExemplar =
      exactPath === exemplar && !exactPath.split('/').includes(':id') ? exactPath : null
    this.recordGraphql(origin, placedOn(template, fields), 'served_spec', liveExemplar)
    this.counter('route_ledger.introspected_operations', fields.length)
    const served = new Set(fields.map(f => fieldKey(f.opType, f.field)))
    const held = [...this.rowsByGroup].flatMap(([group, rows]) =>
      rows.every(r => served.has(fieldKey(r.opType, r.field))) ? [group] : [],
    )
    const eligible = new Set(held)
    const shared = [...served].filter(k => this.declarersOf(k, eligible).length > 0)
    this.recordPlaced(
      origin,
      this.bind(this.groupsServing(shared, eligible), origin, template),
      liveExemplar,
    )
    return fields.length
  }

  /** The declared operations of every schema no path is known to serve, schema by schema. */
  unplaced(): readonly DeclaredGraphqlRow[] {
    return [...this.rowsByGroup].flatMap(([group, rows]) => (this.places.has(group) ? [] : rows))
  }

  private recordPlaced(
    origin: CanonicalOrigin,
    operations: readonly PlacedGraphqlOperation[],
    liveExemplar: string | null,
  ): void {
    this.recordGraphql(origin, operations, 'declared_spec', liveExemplar)
    if (operations.length > 0)
      this.counter('route_ledger.graphql_operations_placed', operations.length)
  }

  private recordGraphql(
    origin: CanonicalOrigin,
    operations: readonly PlacedGraphqlOperation[],
    source: 'declared_spec' | 'served_spec',
    liveExemplar: string | null,
  ): void {
    for (const { operation, args, paramRead } of operations) {
      const path = declaredTemplateOf(operation, origin)
      const out = this.ledger.recordDiscovery(
        { origin, method: 'POST', path, source },
        liveExemplar,
      )
      if (out.kind === 'rejected') {
        this.counter(`route_ledger.discovery_${out.reason}`)
        continue
      }
      const declaredBy: readonly ParamDeclarationSource[] = [
        paramRead === 'whole' ? 'graphql' : 'graphql_partial',
        // The repo's schema comes from a file; an introspection answer names none.
        ...(source === 'declared_spec' ? (['source_anchored'] as const) : []),
      ]
      this.ledger.recordDeclaredParams(out.key, paramNamesOf('graphql_arg', args), declaredBy)
      if (paramRead === 'whole' && args.length === 0) this.ledger.recordNoInput(out.key)
    }
  }

  private bind(
    groups: ReadonlySet<SchemaGroupId>,
    origin: CanonicalOrigin,
    path: CanonicalRouteTemplate,
  ): PlacedGraphqlOperation[] {
    const place = `${origin} ${path}`
    return [...groups].flatMap(group => {
      const places = this.places.get(group) ?? new Set<string>()
      if (places.has(place)) return []
      this.places.set(group, places.add(place))
      const rows = this.rowsByGroup.get(group) ?? []
      return placedOn(
        path,
        rows.map(row => ({ ...row, paramRead: 'whole' })),
      )
    })
  }

  private declarersOf(key: string, eligible: ReadonlySet<SchemaGroupId>): SchemaGroupId[] {
    return [...(this.groupsByField.get(key) ?? [])].filter(g => eligible.has(g))
  }

  /** The schemas among `eligible` that `answered` singles out. */
  private groupsServing(
    answered: Iterable<string>,
    eligible: ReadonlySet<SchemaGroupId>,
  ): ReadonlySet<SchemaGroupId> {
    const declarers = [...answered].map(k => this.declarersOf(k, eligible))
    const serving = new Set(declarers.flatMap(groups => (groups.length === 1 ? groups : [])))
    const [first, ...others] = declarers
    const covering = (first ?? []).filter(g => others.every(groups => groups.includes(g)))
    if (covering.length === 1) serving.add(covering[0]!)
    return serving
  }
}

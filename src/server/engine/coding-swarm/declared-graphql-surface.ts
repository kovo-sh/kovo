/**
 * The repo's declared GraphQL root fields on the run's surface. A schema document names no URL, so its operations wait
 * here, attributed to the declaring file, until an answered GraphQL request shows the path that serves them; only then do
 * they enter the surface ledger, under the exact `POST <path>#gql:<kind>:<field>` key the wire spells.
 *
 * A file is bound to a path by evidence alone: the path answered a root field only that file declares, or that file is the
 * only one declaring every declared field the path answered. Two schemas sharing a field stay unbound until another field
 * tells them apart. Advisory facts: nothing is ranked or gated, and nothing here confirms a finding.
 *
 * A schema the target itself answers with (introspection) needs none of that: the path that answered it serves it
 * (`parseGraphqlIntrospectionOperations`, `introspectedPathOf`).
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { OperationIdentity } from '../../core/coverage/operation-identity.ts'
import { parseRepoRelativePath, type RepoRelativePath } from '../../core/path/repo-relative-path.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { SHARED_FILE_MODE, writeFileAtomic } from '../../core/scratch/shared-plane-files.ts'
import {
  graphqlOpTypeOf,
  type DeclaredSpecOperation,
  type GraphqlOpType,
} from '../../discovery/declared-spec-operation.ts'
import { readSdlDocuments } from '../../discovery/providers/phase0/static-routes.ts'
import {
  argPathsOf,
  parseGraphqlSdlOperations,
  type GraphqlInputField,
} from '../../discovery/route-ir/graphql-sdl.ts'
import type { SurfaceTopology } from '../../discovery/surface-topology.ts'
import { GRAPHQL_OPERATIONS_DOC } from './shared-plane-readme.ts'
import { isMissingFile } from './wire-index-tail.ts'

/** One root field and its argument paths (`input.ownerId`), whoever declares it. */
type GraphqlRootField = Pick<DeclaredGraphqlRow, 'opType' | 'field' | 'args'>

/** One declared root field, its argument paths (`input.ownerId`) and where it is declared (a `graphql-operations.jsonl` row). */
export interface DeclaredGraphqlRow {
  readonly opType: GraphqlOpType
  readonly field: string
  readonly args: readonly string[]
  readonly declaringFile: RepoRelativePath
  readonly line: number
}

/** A declared root field on the path that serves it, with its argument paths. */
export interface PlacedGraphqlOperation extends Pick<DeclaredGraphqlRow, 'args'> {
  readonly operation: DeclaredSpecOperation
}

const fieldKey = (opType: string, field: string): string => `${opType}:${field}`

/**
 * Every root field the walk's SDL documents declare, once per file. A document whose path is withheld by custody is only
 * counted (`withheldDocuments`): its path must not reach a worker.
 */
export function declaredGraphqlRowsOf(
  repoRoot: string,
  topology: SurfaceTopology,
): {
  readonly rows: readonly DeclaredGraphqlRow[]
  readonly unread: number
  readonly withheldDocuments: number
} {
  const { documents, unread } = readSdlDocuments(repoRoot, topology)
  const rows: DeclaredGraphqlRow[] = []
  let withheldDocuments = 0
  for (const { rel, code } of documents) {
    const file = parseRepoRelativePath(rel)
    if (file.kind === 'rejected') {
      withheldDocuments += 1
      continue
    }
    const seen = new Set<string>()
    for (const { type, field, args, line } of parseGraphqlSdlOperations(code, rel)) {
      const opType = graphqlOpTypeOf(type)
      const key = fieldKey(opType, field)
      if (seen.has(key)) continue
      seen.add(key)
      rows.push({ opType, field, args, declaringFile: file.path, line })
    }
  }
  return { rows, unread, withheldDocuments }
}

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const recordsOf = (v: unknown): readonly Readonly<Record<string, unknown>>[] =>
  Array.isArray(v) ? v.filter(isRecord) : []

/** The named type below every `NON_NULL` / `LIST` wrapper (`''`: the query asked for too few `ofType` levels to show it). */
function namedTypeOf(type: unknown): string {
  let at = type
  while (isRecord(at) && isRecord(at['ofType'])) at = at['ofType']
  return isRecord(at) && typeof at['name'] === 'string' ? at['name'] : ''
}

const inputFieldsOf = (v: unknown): GraphqlInputField[] =>
  recordsOf(v).flatMap(({ name, type }) =>
    typeof name === 'string' ? [{ name, type: namedTypeOf(type) }] : [],
  )

/**
 * The root fields an introspection answer (`data.__schema.types`) declares, in type order, each with the argument paths a
 * schema document of it would give (`argPathsOf`: an input type is expanded once per operation, so a cycle ends). `[]`: any
 * other JSON. A root the query did not ask for has its default name; one answered `null` does not exist.
 */
export function parseGraphqlIntrospectionOperations(json: unknown): GraphqlRootField[] {
  const data = isRecord(json) ? json['data'] : null
  const schema = isRecord(data) ? data['__schema'] : null
  if (!isRecord(schema)) return []
  const types = recordsOf(schema['types'])
  const roots = new Map<unknown, GraphqlOpType>()
  for (const type of ['Query', 'Mutation', 'Subscription'] as const) {
    const opType = graphqlOpTypeOf(type)
    const root = schema[`${opType}Type`]
    if (root === undefined) roots.set(type, opType)
    else if (isRecord(root) && typeof root['name'] === 'string') roots.set(root['name'], opType)
  }
  const inputs = new Map(
    types.flatMap(({ kind, name, inputFields }) =>
      kind === 'INPUT_OBJECT' && typeof name === 'string'
        ? [[name, inputFieldsOf(inputFields)] as const]
        : [],
    ),
  )
  return types.flatMap(({ name, fields }) => {
    const opType = roots.get(name)
    if (opType === undefined) return []
    return recordsOf(fields).flatMap(({ name: field, args }) =>
      typeof field === 'string'
        ? [{ opType, field, args: argPathsOf(inputFieldsOf(args), inputs) }]
        : [],
    )
  })
}

/**
 * The path a GraphQL answer came from (`null`: not one). A schema dump a plain `GET` downloads carries the same JSON, but
 * says nothing of where its operations are served.
 */
export function introspectedPathOf(ex: {
  readonly method: string
  readonly path: string
}): string | null {
  const url = URL.parse(ex.path, 'http://path.invalid')
  if (url === null) return null
  return ex.method.toUpperCase() === 'POST' || url.searchParams.has('query') ? url.pathname : null
}

export function writeDeclaredGraphqlDoc(rows: readonly DeclaredGraphqlRow[], outDir: string): void {
  const body = rows.map(r => `${JSON.stringify(r)}\n`).join('')
  writeFileAtomic(join(outDir, GRAPHQL_OPERATIONS_DOC), body, SHARED_FILE_MODE)
}

/** The plane's published rows (`[]`: a black-box run or a repo without a schema document); a malformed row throws. */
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

/** The root fields of a decoded `gql:<kind>:<a,b>` opId, as field keys (`[]`: persisted, batched or truncated). */
function rootFieldKeysOf(opId: string): readonly string[] {
  const [protocol, kind, names, ...rest] = opId.split(':')
  if (protocol !== 'gql' || names === undefined || rest.length > 0) return []
  switch (kind) {
    case 'query':
    case 'mutation':
    case 'subscription':
      return names.split(',').map(name => fieldKey(kind, name))
    default:
      return []
  }
}

/** Run-scoped, owned by the run's `RunSurfaceAdapter`; bounded by the declared documents. */
export class DeclaredGraphqlSurface {
  private readonly rowsByFile = new Map<RepoRelativePath, DeclaredGraphqlRow[]>()
  private readonly filesByField = new Map<string, Set<RepoRelativePath>>()
  /** Declared fields each `<origin> <path>` answered. */
  private readonly answered = new Map<string, Set<string>>()
  /** `<origin> <path>`s each file is bound to. */
  private readonly places = new Map<RepoRelativePath, Set<string>>()

  seed(rows: readonly DeclaredGraphqlRow[]): void {
    for (const row of rows) {
      const key = fieldKey(row.opType, row.field)
      this.rowsByFile.set(row.declaringFile, [
        ...(this.rowsByFile.get(row.declaringFile) ?? []),
        row,
      ])
      this.filesByField.set(
        key,
        new Set([...(this.filesByField.get(key) ?? []), row.declaringFile]),
      )
    }
  }

  /** A GraphQL request the target answered `2xx`: the declared operations it newly binds to that request's path. */
  observe({ origin, operation }: OperationIdentity): {
    readonly origin: CanonicalOrigin
    readonly operations: readonly PlacedGraphqlOperation[]
  } {
    const declared = rootFieldKeysOf(operation.opId).filter(k => this.filesByField.has(k))
    if (declared.length === 0) return { origin, operations: [] }
    const place = `${origin} ${operation.template}`
    const answered = new Set([...(this.answered.get(place) ?? []), ...declared])
    this.answered.set(place, answered)
    const transport = { kind: 'observed', path: operation.template } as const
    const operations: PlacedGraphqlOperation[] = []
    for (const file of this.filesServing(answered)) {
      const places = this.places.get(file) ?? new Set<string>()
      if (places.has(place)) continue
      this.places.set(file, places.add(place))
      for (const { opType, field, args } of this.rowsByFile.get(file) ?? [])
        operations.push({ operation: { kind: 'graphql_sdl', transport, opType, field }, args })
    }
    return { origin, operations }
  }

  /** The declared operations of every file no path is known to serve, in document order. */
  unplaced(): readonly DeclaredGraphqlRow[] {
    return [...this.rowsByFile].flatMap(([file, rows]) => (this.places.has(file) ? [] : rows))
  }

  private filesServing(answered: ReadonlySet<string>): ReadonlySet<RepoRelativePath> {
    const declarers = [...answered].map(k => this.filesByField.get(k) ?? new Set<never>())
    const serving = new Set(declarers.flatMap(files => (files.size === 1 ? [...files] : [])))
    const [first, ...others] = declarers
    const covering = [...(first ?? [])].filter(f => others.every(files => files.has(f)))
    if (covering.length === 1) serving.add(covering[0]!)
    return serving
  }
}

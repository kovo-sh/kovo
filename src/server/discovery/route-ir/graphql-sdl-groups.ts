/**
 * Which of a repo's SDL documents make up one schema. A schema is often split over files (`type Query` in one, `extend
 * type Query` in the modules, `schema { query: RootQuery }` in a third), and a file read alone then loses its root type or
 * its `input` arguments.
 *
 * An anchor is a document that defines a root type or holds a `schema { }` block. In order:
 *   1. a `schema { }` block takes the document defining each root type it names: in its own directory, else above or below
 *      it, else (a name of its own, never `Query`) the only one in the repo;
 *   2. the anchors of one directory are one schema;
 *   3. a document that only extends a root type joins the nearest enclosing directory's schema.
 *
 * Documents that cannot be one valid schema (two `schema { }` blocks, one type or field defined twice) are never joined;
 * nor is a module of an emitted schema further up that already holds all its root fields. `input` types of documents
 * without root operations are only looked up, so a file two services share never joins them.
 */
import { posix } from 'node:path'
import {
  inputTypesOf,
  parseGraphqlSdlOperations,
  readSdlDefinitions,
  rootTypesOf,
  type GraphqlInputField,
  type GraphqlSdlOperation,
  type SdlDefinition,
  type SdlInputLookup,
} from './graphql-sdl.ts'

declare const schemaGroupBrand: unique symbol
/** An opaque ordinal (`sdl-1`), never a file path: a group may hold a document whose path is withheld. */
export type SchemaGroupId = string & { readonly [schemaGroupBrand]: true }

export type SdlDocumentGrouping =
  | { readonly kind: 'grouped'; readonly group: SchemaGroupId }
  | {
      readonly kind: 'standalone'
      readonly group: SchemaGroupId
      readonly reason: 'sole_document' | 'no_enclosing_anchor' | 'conflicting_definitions'
    }
  | { readonly kind: 'no_root_operations' }

export interface GroupedSdlOperation extends GraphqlSdlOperation {
  readonly schemaGroup: SchemaGroupId
}

const DEFAULT_ROOTS: ReadonlySet<string> = new Set(rootTypesOf([]).keys())

interface Doc {
  readonly rel: string
  readonly code: string
  readonly dir: string
  readonly definitions: readonly SdlDefinition[]
  /** It holds a `schema { }` block, not just an extension of one. */
  readonly explicit: boolean
  /** The types it defines (never one it only extends). */
  readonly types: ReadonlySet<string>
  /** What no other document of its schema may define again: a type name, or `Type.field`. */
  readonly claims: ReadonlySet<string>
}

/** The documents of one schema, and the directories an extension may find it from. */
interface Cluster {
  readonly docs: Doc[]
  readonly homes: Set<string>
}

const isBase = (d: SdlDefinition): boolean => !d.extension && d.name !== ''

function docOf({ rel, code }: { readonly rel: string; readonly code: string }): Doc {
  const definitions = readSdlDefinitions(code)
  const objects = definitions.filter(d => d.keyword === 'type')
  return {
    ...{ rel, code, definitions, dir: posix.dirname(rel) },
    explicit: definitions.some(d => d.keyword === 'schema' && !d.extension),
    types: new Set(objects.filter(isBase).map(d => d.name)),
    claims: new Set([
      // The same scalar declared twice says the same thing.
      ...definitions.filter(d => isBase(d) && d.keyword !== 'scalar').map(d => d.name),
      ...objects.flatMap(d => d.fields.map(f => `${d.name}.${f.name}`)),
    ]),
  }
}

const definitionsOf = (docs: readonly Doc[]): SdlDefinition[] => docs.flatMap(d => d.definitions)

/** What two or more of `docs` define. */
function definedTwice(docs: readonly Doc[]): ReadonlySet<string> {
  const seen = new Set<string>()
  const twice = new Set<string>()
  for (const { claims } of docs)
    for (const claim of claims) (seen.has(claim) ? twice : seen).add(claim)
  return twice
}

/** `docs` read as one valid schema, and no root type of one of them stops being a root beside the others. */
function areOneSchema(docs: readonly Doc[]): boolean {
  if (docs.filter(d => d.explicit).length > 1 || definedTwice(docs).size > 0) return false
  const roots = rootTypesOf(definitionsOf(docs))
  return docs.every(d => {
    const own = rootTypesOf(d.definitions)
    return [...d.types].every(type => !own.has(type) || roots.has(type))
  })
}

/** `dir` and every directory above it, nearest first. */
function enclosingDirs(dir: string): string[] {
  const dirs = [dir]
  for (let at = dir; at !== posix.dirname(at); at = posix.dirname(at)) dirs.push(posix.dirname(at))
  return dirs
}

const isNested = (a: string, b: string): boolean =>
  enclosingDirs(a).includes(b) || enclosingDirs(b).includes(a)

class SdlGrouper {
  readonly docs: readonly Doc[]
  readonly clusters = new Map<Doc, Cluster>()
  readonly conflicted = new Set<Doc>()
  conflictCount = 0

  constructor(docs: readonly Doc[]) {
    this.docs = docs
    for (const doc of docs) {
      const roots = rootTypesOf(doc.definitions)
      if (doc.explicit || [...doc.types].some(type => roots.has(type)))
        this.clusters.set(doc, { docs: [doc], homes: new Set([doc.dir]) })
    }
    this.claimNamedRoots()
    this.joinDirectories()
    this.joinExtensions()
  }

  private conflict(docs: readonly Doc[]): void {
    this.conflictCount += 1
    for (const doc of docs) this.conflicted.add(doc)
  }

  private merge(docs: readonly Doc[]): void {
    const cluster: Cluster = { docs: [...docs], homes: new Set(docs.map(d => d.dir)) }
    for (const doc of docs) this.clusters.set(doc, cluster)
  }

  private claimNamedRoots(): void {
    const definers = new Map<string, Doc[]>()
    for (const doc of this.docs)
      if (!doc.explicit)
        for (const type of doc.types) definers.set(type, [...(definers.get(type) ?? []), doc])
    const claimants = new Map<Doc, Doc[]>()
    const claims = new Map<Doc, Set<Doc>>()
    for (const schema of this.docs.filter(d => d.explicit)) {
      const claimed = new Set<Doc>()
      claims.set(schema, claimed)
      for (const type of rootTypesOf(schema.definitions).keys()) {
        if (schema.types.has(type)) continue
        const all = definers.get(type) ?? []
        const beside = all.filter(d => d.dir === schema.dir)
        const nested = all.filter(d => isNested(d.dir, schema.dir))
        const anywhere = DEFAULT_ROOTS.has(type) ? [] : all
        const found = [beside, nested, anywhere].find(docs => docs.length > 0) ?? []
        if (found.length > 1) this.conflict([schema, ...found])
        else for (const doc of found) claimed.add(doc)
      }
      for (const doc of claimed) claimants.set(doc, [...(claimants.get(doc) ?? []), schema])
    }
    for (const [doc, schemas] of claimants) if (schemas.length > 1) this.conflict([doc, ...schemas])
    for (const [schema, claimed] of claims) {
      const docs = [schema, ...claimed]
      if (claimed.size === 0 || docs.some(d => this.conflicted.has(d))) continue
      if (areOneSchema(docs)) this.merge(docs)
      else this.conflict(docs)
    }
  }

  private clustersIn(dir: string): Cluster[] {
    return [...new Set(this.clusters.values())].filter(c => c.homes.has(dir))
  }

  private joinDirectories(): void {
    for (const dir of new Set([...this.clusters.keys()].map(d => d.dir))) {
      const here = this.clustersIn(dir)
      if (here.length < 2) continue
      const docs = here.flatMap(c => c.docs)
      if (!docs.some(d => this.conflicted.has(d)) && areOneSchema(docs)) this.merge(docs)
      else this.conflict(docs)
    }
  }

  private joinExtensions(): void {
    const byDir = new Map<string, readonly { cluster: Cluster; roots: ReadonlySet<string> }[]>()
    const schemasIn = (dir: string) => {
      const known = byDir.get(dir)
      if (known !== undefined) return known
      const read = this.clustersIn(dir).map(cluster => ({
        cluster,
        roots: new Set(rootTypesOf(definitionsOf(cluster.docs)).keys()),
      }))
      byDir.set(dir, read)
      return read
    }
    const joining = new Map<Cluster, Doc[]>()
    for (const doc of this.docs) {
      if (this.clusters.has(doc)) continue
      const extended = doc.definitions.filter(d => d.keyword === 'type' && d.extension)
      const [nearest, ...further] = enclosingDirs(doc.dir)
        .map(dir => schemasIn(dir).filter(s => extended.some(d => s.roots.has(d.name))))
        .filter(schemas => schemas.length > 0)
      const target = nearest?.[0]
      if (nearest === undefined || target === undefined) continue
      const rootFields = extended
        .filter(d => target.roots.has(d.name))
        .flatMap(d => d.fields.map(f => `${d.name}.${f.name}`))
      if (rootFields.length === 0) continue
      const emitted = further
        .flat()
        .some(({ cluster }) => rootFields.every(f => cluster.docs.some(d => d.claims.has(f))))
      if (nearest.length > 1 || emitted) this.conflict([doc])
      else joining.set(target.cluster, [...(joining.get(target.cluster) ?? []), doc])
    }
    for (const [cluster, docs] of joining) {
      const twice = definedTwice([...cluster.docs, ...docs])
      const isFree = (doc: Doc): boolean => ![...doc.claims].some(claim => twice.has(claim))
      for (const doc of docs) if (!isFree(doc)) this.conflict([doc])
      const joined = docs.filter(isFree)
      if (joined.length > 0) this.merge([...cluster.docs, ...joined])
    }
  }
}

/** The `input` types of `docs`, and of the documents in `shared` for a type they do not define themselves. */
function inputLookupOf(docs: readonly Doc[], shared: ReadonlyMap<string, readonly Doc[]>) {
  const definitions = definitionsOf(docs)
  const own = inputTypesOf(definitions)
  const defined = new Set(
    definitions.filter(d => d.keyword === 'input' && isBase(d)).map(d => d.name),
  )
  const sharedFieldsOf = (type: string): readonly GraphqlInputField[] | undefined => {
    const all = shared.get(type) ?? []
    const found = all.length > 1 ? all.filter(d => docs.some(m => isNested(d.dir, m.dir))) : all
    // Two documents that both fit name neither.
    return found.length === 1 ? inputTypesOf(found[0]!.definitions).get(type) : undefined
  }
  const lookup: SdlInputLookup = {
    get(type) {
      const mine = own.get(type)
      const theirs = defined.has(type) ? undefined : sharedFieldsOf(type)
      return theirs === undefined ? mine : [...theirs, ...(mine ?? [])]
    },
  }
  return lookup
}

/** Every root operation of `docs`, in document order, read in its whole schema; `conflictCount`: joins refused. */
export function groupSdlDocuments(
  docs: readonly { readonly rel: string; readonly code: string }[],
): {
  readonly operations: readonly GroupedSdlOperation[]
  readonly groupings: ReadonlyMap<string, SdlDocumentGrouping>
  readonly conflictCount: number
} {
  const read = docs.map(docOf)
  const { clusters, conflicted, conflictCount } = new SdlGrouper(read)
  const shared = new Map<string, Doc[]>()
  for (const doc of read) {
    if (clusters.has(doc) || parseGraphqlSdlOperations(doc.code, doc.rel).length > 0) continue
    const inputs = doc.definitions.filter(d => d.keyword === 'input' && isBase(d))
    for (const type of new Set(inputs.map(d => d.name)))
      shared.set(type, [...(shared.get(type) ?? []), doc])
  }
  const schemas = new Map<Cluster, Parameters<typeof parseGraphqlSdlOperations>[2]>()
  const ids = new Map<Cluster, SchemaGroupId>()
  const operations: GroupedSdlOperation[] = []
  const clusterOf = new Map(
    read.map(doc => [doc, clusters.get(doc) ?? { docs: [doc], homes: new Set<string>() }]),
  )
  for (const [doc, cluster] of clusterOf) {
    const schema = schemas.get(cluster) ?? {
      roots: rootTypesOf(definitionsOf(cluster.docs)),
      inputs: inputLookupOf(cluster.docs, shared),
    }
    schemas.set(cluster, schema)
    for (const operation of parseGraphqlSdlOperations(doc.code, doc.rel, schema)) {
      const schemaGroup = ids.get(cluster) ?? (`sdl-${ids.size + 1}` as SchemaGroupId)
      ids.set(cluster, schemaGroup)
      operations.push({ ...operation, schemaGroup })
    }
  }
  const groupingOf = (doc: Doc, cluster: Cluster): SdlDocumentGrouping => {
    const group = ids.get(cluster)
    if (group === undefined) return { kind: 'no_root_operations' }
    if (cluster.docs.length > 1) return { kind: 'grouped', group }
    if (conflicted.has(doc)) return { kind: 'standalone', group, reason: 'conflicting_definitions' }
    const reason = clusters.has(doc) ? 'sole_document' : 'no_enclosing_anchor'
    return { kind: 'standalone', group, reason }
  }
  const groupings = new Map([...clusterOf].map(([doc, c]) => [doc.rel, groupingOf(doc, c)]))
  return { operations, groupings, conflictCount }
}

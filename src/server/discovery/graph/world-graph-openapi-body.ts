/**
 * Request bodies of one declared OpenAPI / Swagger operation: every declared media type, the keys its schema declares
 * for an object or for the objects of an array, and the dotted paths of the keys nested below them (names only, never
 * values).
 */
import {
  type BodyParamLocation,
  bodyParamLocationOfMediaType,
} from '../../core/http/body-media-location.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  asRecord,
  type DeclaredParamRead,
  type Located,
  type RefResolver,
  type SpecDocument,
  wireName,
} from './world-graph-openapi-refs.ts'

type Keys = readonly [string, ...string[]]

/** Declared shape of one request body; `complete: false` when the schema may declare more keys, at any depth, than were read. */
export type DeclaredBodyShape =
  | { readonly kind: 'object'; readonly keys: Keys; readonly complete: boolean }
  | { readonly kind: 'array_of_objects'; readonly itemKeys: Keys; readonly complete: boolean }
  /** No key was read; `unreadable`: a `$ref` resolves to nothing, or a declared key cannot be a wire name. */
  | { readonly kind: 'opaque'; readonly reason: 'scalar' | 'no_properties' | 'unreadable' }

export interface DeclaredOperationBodyMedia {
  /** Where the declared media type carries the keys. */
  readonly location: BodyParamLocation
  readonly shape: DeclaredBodyShape
  /** Every key the whole body schema declares, nested ones as dotted paths (`readBodySchema`). */
  readonly fieldPaths: readonly string[]
}

/** One declared request-body key and where it travels. */
export interface DeclaredBodySlot {
  readonly name: string
  readonly location: BodyParamLocation
}

const COMPOSITION_KEYWORDS = ['allOf', 'oneOf', 'anyOf'] as const

/** Whether a schema `type` (a name, or an OpenAPI 3.1 list of names) admits neither an object nor an array. */
function isScalarType(type: unknown): boolean {
  const names: readonly unknown[] = Array.isArray(type) ? type : [type]
  return names.some(n => typeof n === 'string') && !names.some(n => n === 'object' || n === 'array')
}

type SchemaLevel = 'body' | 'items'

/** One declared key, and the schema of its value in the document that declares it. */
interface DeclaredField {
  readonly name: string
  readonly doc: SpecDocument
  readonly schema: unknown
}

/** What one value's schema declares directly, and whether all of it could be read. */
interface SchemaValue {
  /** One per `properties` object, in declaration order. */
  readonly owners: readonly {
    readonly level: SchemaLevel
    readonly properties: object
    readonly fields: readonly DeclaredField[]
  }[]
  readonly scalar: boolean
  readonly complete: boolean
}

/**
 * The ONE reader of a value's schema: the objects that describe it (`body`: its composition branches) or the entries of
 * that array (`items`). Each is visited once per level, so a composition cycle ends without a depth ceiling. Whatever is
 * declared there and cannot be read (a dangling `$ref`, a key that is no wire name, a value that is no schema) clears
 * `complete`, whether the value is the body itself or a key nested in it.
 */
function readSchemaValue(refs: RefResolver, entry: SpecDocument, schema: unknown): SchemaValue {
  const seen = { body: new Set<object>(), items: new Set<object>() }
  const owners: SchemaValue['owners'][number][] = []
  let scalar = false
  let complete = true
  type Pending = {
    readonly doc: SpecDocument
    readonly schema: unknown
    readonly level: SchemaLevel
  }
  const pending: Pending[] = [{ doc: entry, schema, level: 'body' }]
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const { level } = next
    const at = refs.resolve(next.doc, next.schema)
    if (at.kind === 'not_an_object') {
      // Nothing there, or a boolean schema (JSON Schema 2020-12), declares no key; anything else is no schema.
      if (next.schema != null && typeof next.schema !== 'boolean') complete = false
      continue
    }
    if (at.kind === 'dangling') complete = false
    const { doc, node } = at
    if (seen[level].has(node)) continue
    seen[level].add(node)
    scalar ||= isScalarType(node.type)
    const properties = asRecord(node.properties)
    if (properties) {
      const fields = Object.entries(properties).flatMap(([key, value]): DeclaredField[] => {
        const name = wireName(key)
        return name ? [{ name, doc, schema: value }] : []
      })
      if (fields.length < Object.keys(properties).length) complete = false
      owners.push({ level, properties, fields })
    } else if (node.properties != null) complete = false
    const children: Pending[] = COMPOSITION_KEYWORDS.flatMap(keyword => {
      const list: unknown = node[keyword]
      if (Array.isArray(list)) return list.map((item: unknown) => ({ doc, schema: item, level }))
      if (list != null) complete = false
      return []
    })
    children.push({ doc, schema: node.items, level: 'items' })
    // Last in, first out: reversed, so keys keep their declaration order.
    for (const child of children.reverse()) pending.push(child)
  }
  return { owners, scalar, complete }
}

/** Shapes the body's own value declares, never empty: `oneOf: [Item, Item[]]` declares both an object and an array. */
function bodyShapesOf(
  { owners, scalar }: SchemaValue,
  complete: boolean,
): readonly DeclaredBodyShape[] {
  const keysAt = (level: SchemaLevel): readonly string[] => [
    ...new Set(owners.flatMap(o => (o.level === level ? o.fields.map(f => f.name) : []))),
  ]
  const shapes: DeclaredBodyShape[] = []
  const [key, ...keys] = keysAt('body')
  if (key !== undefined) shapes.push({ kind: 'object', keys: [key, ...keys], complete })
  const [itemKey, ...itemKeys] = keysAt('items')
  if (itemKey !== undefined)
    shapes.push({ kind: 'array_of_objects', itemKeys: [itemKey, ...itemKeys], complete })
  if (shapes.length > 0) return shapes
  return [
    { kind: 'opaque', reason: !complete ? 'unreadable' : scalar ? 'scalar' : 'no_properties' },
  ]
}

/**
 * The shapes of a body schema and every key it declares at any depth, shallowest first: `profile`, then `profile.tier`. An
 * array adds no segment, so the entries of `members: [{ roleId }]` spell `members.roleId`. A value is expanded only while
 * it declares properties no shallower value has: a recursive or shared schema is listed at each place and expanded at the
 * first, so the walk is bounded by the declared schemas, never by the paths through them. The shapes are `complete` only
 * when every value the walk reached was.
 */
function readBodySchema(
  refs: RefResolver,
  entry: SpecDocument,
  schema: unknown,
): {
  readonly shapes: readonly DeclaredBodyShape[]
  readonly fieldPaths: readonly string[]
} {
  const paths = new Set<string>()
  const expanded = new Set<object>()
  const body = readSchemaValue(refs, entry, schema)
  let complete = true
  const values = [{ value: body, prefix: '' }]
  // The list grows while it is read: breadth first.
  for (const { value, prefix } of values) {
    complete &&= value.complete
    if (value.owners.every(o => expanded.has(o.properties))) continue
    for (const { properties, fields } of value.owners) {
      expanded.add(properties)
      for (const field of fields) {
        const path = `${prefix}${field.name}`
        paths.add(path)
        values.push({
          value: readSchemaValue(refs, field.doc, field.schema),
          prefix: `${path}.`,
        })
      }
    }
  }
  return { shapes: bodyShapesOf(body, complete), fieldPaths: [...paths] }
}

/** Media types of a Swagger 2 `consumes` list (operation-level, else document-level, else JSON). */
function swaggerConsumes(
  root: Record<string, unknown>,
  op: Record<string, unknown>,
): readonly string[] {
  const consumes: unknown = Array.isArray(op.consumes) ? op.consumes : root.consumes
  const declared = Array.isArray(consumes) ? consumes.filter(c => typeof c === 'string') : []
  return declared.length > 0 ? declared : ['application/json']
}

/**
 * Request bodies of `operation`: its `requestBody`, and `bodyParameters`, the Swagger 2 `in: body` entries of its effective
 * parameter list (path item's included). `root` is the entry document (its `consumes` is the default). `read` is `whole`
 * only when every body it declares names its keys and none may declare more.
 */
export function declaredOperationBodies(
  refs: RefResolver,
  root: Record<string, unknown>,
  operation: Located,
  bodyParameters: readonly Located[],
): {
  readonly bodies: readonly DeclaredOperationBodyMedia[]
  readonly read: DeclaredParamRead
} {
  const { doc, node: op } = operation
  const bodies: DeclaredOperationBodyMedia[] = []
  const add = (location: BodyParamLocation, at: SpecDocument, schema: unknown): void => {
    const { shapes, fieldPaths } = readBodySchema(refs, at, schema)
    for (const shape of shapes) bodies.push({ location, shape, fieldPaths })
  }
  const body = refs.resolve(doc, op.requestBody)
  if (body.kind !== 'not_an_object')
    for (const [mediaType, media] of Object.entries(asRecord(body.node.content) ?? {}))
      add(bodyParamLocationOfMediaType(mediaType), body.doc, asRecord(media)?.schema)
  const isRequestBodyRead =
    op.requestBody == null || (body.kind === 'resolved' && bodies.length > 0)
  for (const param of bodyParameters) {
    const locations = new Set(swaggerConsumes(root, op).map(bodyParamLocationOfMediaType))
    for (const location of locations) add(location, param.doc, param.node.schema)
  }
  const isWhole = isRequestBodyRead && bodies.every(({ shape }) => isShapeWhole(shape))
  return { bodies, read: isWhole ? 'whole' : 'partial' }
}

/** Whether the shape names keys and the schema declares no more: an opaque body may take a key nobody declared. */
const isShapeWhole = (shape: DeclaredBodyShape): boolean =>
  shape.kind !== 'opaque' && !bodyMayMissKeys(shape)

function shapeKeys(shape: DeclaredBodyShape): readonly string[] {
  switch (shape.kind) {
    case 'object':
      return shape.keys
    case 'array_of_objects':
      return shape.itemKeys
    case 'opaque':
      return []
    default:
      return assertNever(shape, 'DeclaredBodyShape.kind')
  }
}

function distinctSlots(
  bodies: readonly DeclaredOperationBodyMedia[],
  namesOf: (body: DeclaredOperationBodyMedia) => readonly string[],
): readonly DeclaredBodySlot[] {
  const slots = new Map<string, DeclaredBodySlot>()
  for (const body of bodies)
    for (const name of namesOf(body))
      slots.set(`${body.location}:${name}`, { name, location: body.location })
  return [...slots.values()]
}

/** Every distinct top-level key and location the declared bodies carry, in declared order. */
export function declaredBodySlots(
  bodies: readonly DeclaredOperationBodyMedia[],
): readonly DeclaredBodySlot[] {
  return distinctSlots(bodies, body => shapeKeys(body.shape))
}

/** `declaredBodySlots` with the nested keys too, each as its dotted path (`profile.tier`). */
export function declaredBodyFieldPaths(
  bodies: readonly DeclaredOperationBodyMedia[],
): readonly DeclaredBodySlot[] {
  return distinctSlots(bodies, body => body.fieldPaths)
}

/** Whether the schema may declare keys that were not read. */
export function bodyMayMissKeys(shape: DeclaredBodyShape): boolean {
  switch (shape.kind) {
    case 'object':
    case 'array_of_objects':
      return !shape.complete
    case 'opaque':
      return shape.reason === 'unreadable'
    default:
      return assertNever(shape, 'DeclaredBodyShape.kind')
  }
}

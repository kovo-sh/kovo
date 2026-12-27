/**
 * Request bodies of one declared OpenAPI / Swagger operation: every declared media type, and the keys its schema declares
 * for an object or for the objects of an array (names only, never values).
 */
import {
  type BodyParamLocation,
  bodyParamLocationOfMediaType,
} from '../../core/http/body-media-location.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  asRecord,
  type Located,
  type RefResolver,
  type SpecDocument,
  wireName,
} from './world-graph-openapi-refs.ts'

type Keys = readonly [string, ...string[]]

/** Declared shape of one request body; `complete: false` when the schema may declare more keys than were read. */
export type DeclaredBodyShape =
  | { readonly kind: 'object'; readonly keys: Keys; readonly complete: boolean }
  | { readonly kind: 'array_of_objects'; readonly itemKeys: Keys; readonly complete: boolean }
  /** No key was read; `unreadable`: a `$ref` resolves to nothing, or a declared key cannot be a wire name. */
  | { readonly kind: 'opaque'; readonly reason: 'scalar' | 'no_properties' | 'unreadable' }

export interface DeclaredOperationBodyMedia {
  /** Where the declared media type carries the keys. */
  readonly location: BodyParamLocation
  readonly shape: DeclaredBodyShape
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

/**
 * Shapes one body schema declares, never empty: `oneOf: [Item, Item[]]` declares both an object and an array. The walk
 * visits each schema object once per level, so a composition cycle ends without a depth ceiling.
 */
function declaredBodyShapes(
  refs: RefResolver,
  entry: SpecDocument,
  schema: unknown,
): readonly DeclaredBodyShape[] {
  const levels = {
    body: { keys: new Set<string>(), seen: new Set<object>() },
    items: { keys: new Set<string>(), seen: new Set<object>() },
  }
  let complete = true
  let scalar = false
  type Pending = {
    readonly doc: SpecDocument
    readonly schema: unknown
    readonly level: keyof typeof levels
  }
  const pending: Pending[] = [{ doc: entry, schema, level: 'body' }]
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const at = refs.resolve(next.doc, next.schema)
    const { keys, seen } = levels[next.level]
    if (!at || seen.has(at.node)) continue
    const { doc, node } = at
    seen.add(node)
    // The resolver hands back the referencing object itself when its target does not exist.
    if (typeof node.$ref === 'string') complete = false
    for (const key of Object.keys(asRecord(node.properties) ?? {})) {
      const name = wireName(key)
      if (name) keys.add(name)
      else complete = false
    }
    scalar ||= isScalarType(node.type)
    const children: Pending[] = COMPOSITION_KEYWORDS.flatMap(keyword => {
      const list: unknown = node[keyword]
      return Array.isArray(list)
        ? list.map((item: unknown) => ({ doc, schema: item, level: next.level }))
        : []
    })
    children.push({ doc, schema: node.items, level: 'items' })
    // Last in, first out: reversed, so keys keep their declaration order.
    for (const child of children.reverse()) pending.push(child)
  }
  const shapes: DeclaredBodyShape[] = []
  const [key, ...keys] = levels.body.keys
  if (key !== undefined) shapes.push({ kind: 'object', keys: [key, ...keys], complete })
  const [itemKey, ...itemKeys] = levels.items.keys
  if (itemKey !== undefined)
    shapes.push({ kind: 'array_of_objects', itemKeys: [itemKey, ...itemKeys], complete })
  if (shapes.length > 0) return shapes
  return [
    { kind: 'opaque', reason: !complete ? 'unreadable' : scalar ? 'scalar' : 'no_properties' },
  ]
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
 * Request bodies of `operation`: its `requestBody`, and every Swagger 2 `in: body` entry of `parameters` (its effective
 * list, path item's included). `root` is the entry document (its `consumes` is the default).
 */
export function declaredOperationBodies(
  refs: RefResolver,
  root: Record<string, unknown>,
  operation: Located,
  parameters: readonly Located[],
): readonly DeclaredOperationBodyMedia[] {
  const { doc, node: op } = operation
  const out: DeclaredOperationBodyMedia[] = []
  const add = (location: BodyParamLocation, at: SpecDocument, schema: unknown): void => {
    for (const shape of declaredBodyShapes(refs, at, schema)) out.push({ location, shape })
  }
  const body = refs.resolve(doc, op.requestBody)
  for (const [mediaType, media] of Object.entries(asRecord(body?.node.content) ?? {})) {
    if (body) add(bodyParamLocationOfMediaType(mediaType), body.doc, asRecord(media)?.schema)
  }
  for (const param of parameters) {
    if (param.node.in !== 'body') continue
    const locations = new Set(swaggerConsumes(root, op).map(bodyParamLocationOfMediaType))
    for (const location of locations) add(location, param.doc, param.node.schema)
  }
  return out
}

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

/** Every distinct key and location the declared bodies carry, in declared order. */
export function declaredBodySlots(
  bodies: readonly DeclaredOperationBodyMedia[],
): readonly DeclaredBodySlot[] {
  const slots = new Map<string, DeclaredBodySlot>()
  for (const { location, shape } of bodies)
    for (const name of shapeKeys(shape)) slots.set(`${location}:${name}`, { name, location })
  return [...slots.values()]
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

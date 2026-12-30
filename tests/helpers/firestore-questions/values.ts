/** What the Firestore questions are written with: values, queries and changes in the API's JSON, and signed tokens. No calls here. */
import { createSign } from 'node:crypto'
import type { KeyObject } from 'node:crypto'

/** A piece of an answer: its form is what is asked, so nothing is taken for granted. */
export type Json = any
export type Fields = Record<string, unknown>
export type Fits = (event: string, index: number) => boolean

export const sleep = (ms: number): Promise<void> => new Promise(done => setTimeout(done, ms))

/** JSON with the names in order, so two equal objects give equal text. */
export const sorted = (value: unknown): string =>
  JSON.stringify(value ?? null, (_, inner: unknown) =>
    inner !== null && typeof inner === 'object' && !Array.isArray(inner)
      ? Object.fromEntries(Object.entries(inner).sort(([a], [b]) => (a < b ? -1 : 1)))
      : inner,
  )

/** Names and kinds of the fields of an answer, without a value. */
export function kindsOf(value: unknown): unknown {
  if (Array.isArray(value)) return value.slice(0, 1).map(kindsOf)
  if (value !== null && typeof value === 'object')
    return Object.fromEntries(Object.entries(value).map(([name, inner]) => [name, kindsOf(inner)]))
  if (typeof value !== 'string') return value === null ? 'null' : typeof value
  if (/^\d+$/.test(value)) return 'string of digits'
  return /^\d{4}-\d\d-\d\dT/.test(value) ? 'time' : 'string'
}

/** The error in an answer; a query's answer is a list that may hold one. */
export const errorOf = (body: Json): Json =>
  (Array.isArray(body) ? body.find(one => one?.error)?.error : body?.error) ?? null

/** A moment, as Firestore stores it. */
export class Time {
  readonly text: string
  constructor(ms: number) {
    this.text = new Date(ms).toISOString()
  }
}

export function encoded(value: unknown): Json {
  if (value === null) return { nullValue: null }
  if (value instanceof Time) return { timestampValue: value.text }
  if (Array.isArray(value)) return { arrayValue: { values: value.map(encoded) } }
  if (typeof value === 'object') return { mapValue: { fields: fieldsOf(value as Fields) } }
  if (typeof value === 'boolean') return { booleanValue: value }
  if (typeof value === 'number')
    return Number.isInteger(value) ? { integerValue: String(value) } : { doubleValue: value }
  return { stringValue: value }
}
export const fieldsOf = (data: Fields): Json =>
  Object.fromEntries(Object.entries(data).map(([name, value]) => [name, encoded(value)]))

function decoded(value: Json): unknown {
  const [kind, inner] = Object.entries<Json>(value)[0] ?? []
  if (kind === 'arrayValue') return (inner.values ?? []).map(decoded)
  if (kind === 'mapValue') return dataOf(inner)
  return kind === 'integerValue' ? Number(inner) : kind === 'nullValue' ? null : inner
}
export const dataOf = (document: Json): Record<string, Json> =>
  Object.fromEntries(
    Object.entries<Json>(document?.fields ?? {}).map(([name, value]) => [name, decoded(value)]),
  )
/** The path of a document, from its full name. */
export const idOf = (name: string): string => name.split('/documents/')[1] ?? name

export const field = (name: string, op: string, value: unknown): Json => ({
  fieldFilter: { field: { fieldPath: name }, op, value: encoded(value) },
})
export const and = (...filters: Json[]): Json => ({ compositeFilter: { op: 'AND', filters } })
export const order = (name: string, direction = 'ASCENDING'): Json => ({
  field: { fieldPath: name },
  direction,
})
export interface QueryParts {
  readonly where?: Json
  readonly orderBy?: Json[]
  readonly limit?: number
  /** Every collection of this name, wherever it is. */
  readonly all?: boolean
}
export const from = (
  collectionId: string,
  { where, orderBy, limit, all }: QueryParts = {},
): Json => ({
  from: [{ collectionId, ...(all ? { allDescendants: true } : {}) }],
  ...(where ? { where } : {}),
  ...(orderBy ? { orderBy } : {}),
  ...(limit ? { limit } : {}),
})

/** Values the server fills in. */
export const toServer = {
  time: (name: string): Json => ({ fieldPath: name, setToServerValue: 'REQUEST_TIME' }),
  plus: (name: string, n: number): Json => ({ fieldPath: name, increment: encoded(n) }),
  union: (name: string, values: unknown[]): Json => ({
    fieldPath: name,
    appendMissingElements: { values: values.map(encoded) },
  }),
  without: (name: string, values: unknown[]): Json => ({
    fieldPath: name,
    removeAllFromArray: { values: values.map(encoded) },
  }),
}

const part = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url')
export function signJwt(claims: object, key: KeyObject | string, header: object = {}): string {
  const data = `${part({ alg: 'RS256', typ: 'JWT', ...header })}.${part(claims)}`
  return `${data}.${createSign('RSA-SHA256').update(data).sign(key, 'base64url')}`
}
const readPart = (token: string, at: number): Json =>
  JSON.parse(Buffer.from(token.split('.')[at] ?? '', 'base64url').toString('utf8'))
export const headOf = (token: string): Json => readPart(token, 0)
export const claimsOf = (token: string): Json => readPart(token, 1)

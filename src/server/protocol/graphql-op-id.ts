/**
 * The one reader of the GraphQL opId the request codec writes (`decodeGraphqlRequest`, `codecs/graphql.ts`):
 * `gql:<query|mutation|subscription>:<a,b>`, `gql:persisted:<segment>`, `gql:truncated`, or a batch of those,
 * `gql:batch:[<slot>|<slot>]`, with `:overflow` behind a batch the codec cut short. No segment the codec writes holds a
 * `|`, so a slot never spills into its neighbour. Pure string scanning.
 */
import type { GraphqlOperationType } from '../core/graphql/lexer.ts'

/** One operation of a request: the root fields it selects, or why they are unknown. */
export type GraphqlCallReading =
  | {
      readonly kind: 'root_fields'
      readonly opType: GraphqlOperationType
      readonly fields: readonly string[]
    }
  | { readonly kind: 'persisted' }
  | { readonly kind: 'truncated' }

export type GraphqlOpIdReading =
  | { readonly kind: 'single'; readonly call: GraphqlCallReading }
  | { readonly kind: 'batch'; readonly calls: readonly GraphqlCallReading[] }
  /** More operations were sent than the codec read: no slot of it speaks for the request. */
  | { readonly kind: 'batch_overflow' }
  | { readonly kind: 'not_graphql' }
  | { readonly kind: 'malformed' }

const PREFIX = 'gql:'
const PERSISTED = 'persisted:'
const BATCH_OPEN = 'batch:['
const BATCH_CLOSE = ']'
const OVERFLOW = ':overflow'

const isNameStart = (c: number): boolean =>
  (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f
const isDigit = (c: number): boolean => c >= 0x30 && c <= 0x39

/** A GraphQL `Name` token (spec §2.1.9), whole. */
export function isGraphqlName(text: string): boolean {
  if (text === '' || !isNameStart(text.charCodeAt(0))) return false
  for (let i = 1; i < text.length; i += 1) {
    const c = text.charCodeAt(i)
    if (!isNameStart(c) && !isDigit(c)) return false
  }
  return true
}

/** One slot (`null`: the codec writes no such thing). */
function readCall(slot: string): GraphqlCallReading | null {
  if (!slot.startsWith(PREFIX)) return null
  const body = slot.slice(PREFIX.length)
  if (body === 'truncated') return { kind: 'truncated' }
  if (body.startsWith(PERSISTED))
    return body.length > PERSISTED.length ? { kind: 'persisted' } : null
  const colon = body.indexOf(':')
  const opType = body.slice(0, Math.max(0, colon))
  if (opType !== 'query' && opType !== 'mutation' && opType !== 'subscription') return null
  const fields = body.slice(colon + 1).split(',')
  return fields.every(isGraphqlName) ? { kind: 'root_fields', opType, fields } : null
}

export function readGraphqlOpId(opId: string): GraphqlOpIdReading {
  if (!opId.startsWith(PREFIX)) return { kind: 'not_graphql' }
  if (!opId.startsWith(BATCH_OPEN, PREFIX.length)) {
    const call = readCall(opId)
    return call === null ? { kind: 'malformed' } : { kind: 'single', call }
  }
  const overflow = opId.endsWith(OVERFLOW)
  const batch = overflow ? opId.slice(0, -OVERFLOW.length) : opId
  if (!batch.endsWith(BATCH_CLOSE)) return { kind: 'malformed' }
  if (overflow) return { kind: 'batch_overflow' }
  const calls: GraphqlCallReading[] = []
  const slots = batch.slice(PREFIX.length + BATCH_OPEN.length, -BATCH_CLOSE.length)
  for (const slot of slots.split('|')) {
    const call = readCall(slot)
    if (call === null) return { kind: 'malformed' }
    calls.push(call)
  }
  return { kind: 'batch', calls }
}

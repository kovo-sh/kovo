/**
 * C84-W1 (M3, R3-05): the multiplexed-envelope JSON readers behind the sealed outcome fold and its partial-data veto
 * (`foldSealedOutcome` / `sealedPartialOkVeto` in `kernel/support/typed-outcome.ts`).
 *
 * A multiplexed response (a GraphQL result, a tRPC / JSON-RPC batch) carries several answers in one `2xx` envelope. An
 * error slot beside surviving data is a partial result: it never credits `ok` (the errored field may be the one a claim
 * reads), and served data beside it still vetoes as public access even when the codec folded the envelope to an error
 * or denial (`worstOutcome` over a batch or a typed sibling error).
 *
 * This module reads only decoded JSON and imports no kernel module that reaches the sealed view, so the sealed fold and
 * its k3 callers import it without growing the kernel file SCC. Pure and synchronous: no I/O, clocks, randomness, or
 * module-level mutable state.
 */
import { unwrapSuperJson } from './codecs/trpc.ts'
import type { ProtocolTransport } from './operation-types.ts'
import { isRecord } from './wire-error.ts'

/** The slots of a tRPC / JSON-RPC envelope: a batch array, or a single item plus its keyed (non-array batch) members. */
const rpcItems = (json: unknown): readonly unknown[] =>
  Array.isArray(json) ? json : isRecord(json) ? [json, ...Object.values(json)] : []

const hasRpcError = (it: unknown): boolean =>
  isRecord(it) && it.error !== undefined && it.error !== null

const hasGqlErrors = (it: unknown): boolean =>
  isRecord(it) && Array.isArray(it.errors) && it.errors.length > 0

const isTrpcBatchShape = (json: unknown): boolean =>
  Array.isArray(json) &&
  json.length > 0 &&
  json.every(
    it =>
      isRecord(it) &&
      Object.keys(it).length === 1 &&
      ((isRecord(it.result) && 'data' in it.result) || isRecord(it.error)),
  )

const effectiveTransport = (transport: ProtocolTransport, json: unknown): ProtocolTransport =>
  transport === 'rest' && isTrpcBatchShape(json) ? 'trpc' : transport

/** A multiplexed envelope that decoded `ok` still carries an error slot (GraphQL `errors[]`, batch `error` items). */
export function envelopeCarriesErrors(transport: ProtocolTransport, json: unknown): boolean {
  const effective = effectiveTransport(transport, json)
  if (effective === 'graphql') return (Array.isArray(json) ? json : [json]).some(hasGqlErrors)
  if (effective !== 'trpc' && effective !== 'jsonrpc') return false
  return rpcItems(json).some(hasRpcError)
}

const isCanonicalDigitKey = (k: string): boolean => {
  if (k.length === 0 || (k.length > 1 && k.charCodeAt(0) === 48)) return false
  for (let i = 0; i < k.length; i++) {
    const c = k.charCodeAt(i)
    if (c < 48 || c > 57) return false
  }
  return true
}

/**
 * The answer slots of a multiplexed envelope: a batch array, a keyed (canonical digit keys) tRPC batch, else the one
 * envelope item.
 */
const envelopeSlots = (transport: ProtocolTransport, json: unknown): readonly unknown[] => {
  if (Array.isArray(json)) return json
  if (transport !== 'trpc' || !isRecord(json)) return [json]
  const keys = Object.keys(json)
  return keys.length > 0 && keys.every(isCanonicalDigitKey) ? Object.values(json) : [json]
}

/**
 * GraphQL slot: only a list `errors` and a `data` that is null or a record of null root fields (aliased `__typename` is
 * data). R3-05 review (pmr-1c8efe4d4060): a non-list `errors` member is no GraphQL error envelope and may carry data.
 */
const isDatalessGraphqlSlot = (it: unknown): boolean =>
  isRecord(it) &&
  Object.entries(it).every(
    ([k, v]) =>
      (k === 'errors' && Array.isArray(v)) ||
      (k === 'data' &&
        (v === null ||
          v === undefined ||
          (isRecord(v) && Object.values(v).every(dv => dv === null)))),
  )

/**
 * SuperJSON's spelling of a root `undefined`: `{ json: null, meta: { values: ['undefined'], v? } }`, the only annotation
 * it puts on a null root. Any other `meta` beside `json: null` is no annotation it emits, so it may carry data.
 */
const annotatesUndefined = (meta: unknown): boolean =>
  isRecord(meta) &&
  Object.keys(meta).every(k => k === 'values' || (k === 'v' && typeof meta.v === 'number')) &&
  Array.isArray(meta.values) &&
  meta.values.length === 1 &&
  meta.values[0] === 'undefined'

/** A tRPC result whose data is exactly null: bare, or in the codec's SuperJSON frame ({@link unwrapSuperJson}). */
const isNullTrpcResult = (v: unknown): boolean => {
  if (!isRecord(v) || Object.keys(v).length !== 1 || !Object.hasOwn(v, 'data')) return false
  const { data } = v
  if (unwrapSuperJson(data) !== null) return false
  return !isRecord(data) || !Object.hasOwn(data, 'meta') || annotatesUndefined(data.meta)
}

/** RPC slot: only `error` / `id` / `jsonrpc` and a null `result` (any other key or non-null result is data). */
const isDatalessRpcSlot = (transport: ProtocolTransport, it: unknown): boolean =>
  isRecord(it) &&
  Object.entries(it).every(
    ([k, v]) =>
      k === 'error' ||
      k === 'id' ||
      k === 'jsonrpc' ||
      (k === 'result' &&
        (v === null || v === undefined || (transport === 'trpc' && isNullTrpcResult(v)))),
  )

/**
 * R3-05 (the one multiplexed data-presence reader, positive): a GraphQL / tRPC / JSON-RPC envelope (a REST response
 * shaped as a tRPC batch reads as tRPC) serves no data only when it has at least one slot and every slot is positively
 * dataless: GraphQL `data` null or every root field null (an aliased `__typename`, a `false` / `0` / `''` scalar, an
 * array or any extra top-level key is data); RPC `result` null (or a tRPC null-data result) and no extra keys. Every
 * other shape, and every non-multiplexed transport, may have served data.
 */
export function multiplexedEnvelopeServesNoData(
  transport: ProtocolTransport,
  json: unknown,
): boolean {
  const effective = effectiveTransport(transport, json)
  if (effective !== 'graphql' && effective !== 'trpc' && effective !== 'jsonrpc') return false
  const slots = envelopeSlots(effective, json)
  return (
    slots.length > 0 &&
    slots.every(it =>
      effective === 'graphql' ? isDatalessGraphqlSlot(it) : isDatalessRpcSlot(effective, it),
    )
  )
}

/**
 * R3-05: a `2xx` multiplexed envelope that folded to an envelope error/denial (`worstOutcome` over a batch or a
 * GraphQL typed sibling error) still served data when it carries an error slot and is not positively dataless
 * (`multiplexedEnvelopeServesNoData`). A REST response shaped as a tRPC batch (a custom tRPC mount the route table did
 * not classify) reads as tRPC.
 */
export function multiplexedEnvelopeHasPartialData(
  transport: ProtocolTransport,
  json: unknown,
): boolean {
  return envelopeCarriesErrors(transport, json) && !multiplexedEnvelopeServesNoData(transport, json)
}

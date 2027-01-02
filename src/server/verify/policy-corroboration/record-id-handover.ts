/**
 * Whether what an answer handed a later request is nothing but the address of a record. Any listing and any receipt names
 * records by their ids, and a request that addresses one of them redeems nothing. The same value sent in a header, under a
 * grant or credential name, or on a grant route may be a capability, and so may one the answer shows as anything but an id.
 */
import { REDACTED } from '../../../secret-redaction.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { mayTargetAction, removesTarget } from '../../core/http/action-method.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { decodeHtmlWireCharRefs, htmlWireValues } from '../../core/http/html-wire-codec.ts'
import { hasShareOrGrantInput, isTransportHeaderKey } from '../../kernel/fact-graph/predicates.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { namesToken } from '../../kernel/support/response-leaves.ts'
import {
  buildOracleFactGraph,
  isOutsiderAudienceKey,
  shareyKey,
} from '../../kernel/support/share-grant-visibility.ts'
import { percentDecode } from '../../kernel/support/tenancy-grant-scope-helpers.ts'
import {
  isMethodOverridden,
  isOpenGrantSegment,
  keyHasPublicHead,
  publicishScalar,
} from '../../kernel/support/tenancy-visibility-helpers.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  type ScalarLeaf,
} from '../coding-prove/support/json-leaves.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'
import { toOracleExchange } from '../replay/kernel-input-snapshot-hydrator.ts'
import { isKisCredentialKey } from '../replay/kis-credential-slot-seal.ts'
import { showsSealedCredential } from '../replay/kis-fingerprint.ts'
import { readsAsIssued } from './issued-capability.ts'
import { perFact } from './per-fact-memo.ts'
import { leafKeyOf, pathSegmentsOf } from './referent-names.ts'
import { unreadCauseOf, type UnreadCause } from './wire-answer.ts'
import { decodedRequestOf, objectArgsOf } from './wire-request.ts'

/** The kernel's own reading of `f` alone. Every later capsule of a run carries its earlier writes, so each is read once. */
export const sealedFactOf = perFact(f => {
  const exchange = toOracleExchange(f)
  return buildOracleFactGraph([exchange]).exchangesById.get(oracleFactId(exchange))
})

/** The host itself flagged `f` as a share or a grant. */
export const isHostFlagged = (f: KisFact): boolean =>
  f.isShareOrGrantMutation === true || f.shareGrant !== undefined

/** The scalars of `value`, with their keys. `null`: it nests too deep to be read whole. */
function leavesOf(value: unknown): readonly ScalarLeaf[] | null {
  try {
    return scalarLeaves(value)
  } catch (err) {
    if (err instanceof NonAuthzLeafDepthExceededError) return null
    throw err
  }
}

/** The scalars `f` sent as arguments, with their keys. `null`: they cannot be read whole. */
export const sentLeavesOf = perFact((f): readonly ScalarLeaf[] | null => {
  const args = objectArgsOf(f, decodedRequestOf(f))
  return args === null ? null : leavesOf(args)
})

/** The kernel reads the argument name `key` as a grant for some value: `isPublic`, `visibility`, `members`, `inviteId`. */
const isGrantKey = (key: string): boolean =>
  shareyKey(key) ||
  isOutsiderAudienceKey(key) ||
  keyHasPublicHead(key) ||
  ['public', true, false].some(v => hasShareOrGrantInput({ requestJson: { [key]: v } }))

const isRedeemingKey = (key: string): boolean => isGrantKey(key) || isKisCredentialKey(key)

/** The decoded, folded path segments of `f`. */
export const segmentsNamedBy = (f: KisFact): string[] =>
  pathSegmentsOf(f.path).flatMap(seg => (seg === '' ? [] : [percentDecode(seg).toLowerCase()]))

/** `r` sent `id` in a header, on a grant route or under a grant or credential name, or cannot be read whole. */
export function mayRedeemBy(r: KisFact, id: string): boolean {
  const headers = Object.entries(r.requestHeaders ?? {}).filter(([k]) => !isTransportHeaderKey(k))
  const sent = sentLeavesOf(r)
  return (
    headers.some(([, v]) => namesToken(String(v).toLowerCase(), id)) ||
    (isOpenGrantSegment(r.path.split('?', 1)[0] ?? '') && segmentsNamedBy(r).includes(id)) ||
    sent === null ||
    sent.some(([keys, v]) => String(v).trim().toLowerCase() === id && keys.some(isRedeemingKey))
  )
}

/** The leaf under `keys` holds the id of a record, and none of its names speaks of a grant or a credential. */
export function isRecordIdLeaf(keys: readonly string[]): boolean {
  const named = keys.filter(k => !Number.isInteger(Number(k)))
  return leafKeyOf(named.join('.')).kind !== 'plain' && !named.some(isRedeemingKey)
}

type AnswerReading =
  /** The scalars of a JSON answer, with their keys; none for an empty body. */
  | { readonly kind: 'values'; readonly leaves: readonly ScalarLeaf[] }
  /** A page or another text, read whole: no key says what its words are. */
  | { readonly kind: 'text' }
  | { readonly kind: 'unread'; readonly why: UnreadCause }

/** What the answer of `f` holds. A blank body is an empty answer only when nothing was cut off it and no bytes stand beside it. */
const answeredLeavesOf = perFact((f): AnswerReading => {
  if (carriesBrokerCutMark(f.responseHeaders)) return { kind: 'unread', why: 'cut_off' }
  const json =
    f.responseJson === undefined
      ? parseJsonSafe(f.responseBody)
      : { ok: true as const, value: f.responseJson }
  if (json.ok) {
    const leaves = leavesOf(json.value)
    return leaves === null ? { kind: 'unread', why: 'too_deep' } : { kind: 'values', leaves }
  }
  const why = unreadCauseOf(f)
  if (why !== null) return { kind: 'unread', why }
  const isEmpty = (f.responseBody ?? '').trim() === '' && !f.responseBinary?.bodyBase64
  return isEmpty ? { kind: 'values', leaves: [] } : { kind: 'text' }
})

const NO_ORIGIN = 'http://base.invalid'

/** `link` addresses the record `id` by a path segment, or by a query value under an id key, off any grant route. */
function linksToRecord(link: string, id: string): boolean {
  // The value alone would parse as a relative link.
  if (link.trim().toLowerCase() === id || !URL.canParse(link, NO_ORIGIN)) return false
  const { pathname, searchParams, hash } = new URL(link, NO_ORIGIN)
  if (isOpenGrantSegment(pathname) || namesToken(hash, id)) return false
  const queried = [...searchParams].filter(([k, v]) => namesToken(`${k} ${v}`, id))
  if (!queried.every(([k, v]) => v.toLowerCase() === id && isRecordIdLeaf([k]))) return false
  return (
    queried.length > 0 ||
    pathname.split('/').some(seg => percentDecode(seg).trim().toLowerCase() === id)
  )
}

/** Every place of the page `f` that spells `id` addresses a record by it: a link, an id attribute or an id field. */
function isRecordIdOnPage(f: KisFact, id: string): boolean {
  const { values, truncated } = htmlWireValues(String(f.responseBody))
  if (truncated) return false
  const spelled = values.filter(({ raw }) => namesToken(decodeHtmlWireCharRefs(raw), id))
  return (
    spelled.length > 0 &&
    spelled.every(place => {
      if (place.kind !== 'attribute') return false
      const text = decodeHtmlWireCharRefs(place.raw).trim()
      if (text.toLowerCase() !== id) return linksToRecord(text, id)
      if (place.name !== 'value') return isRecordIdLeaf([place.name])
      const field = values.find(
        v => v.kind === 'attribute' && v.tag === place.tag && v.name === 'name',
      )
      return field !== undefined && isRecordIdLeaf([decodeHtmlWireCharRefs(field.raw)])
    })
  )
}

/** Every place of the answer of `f` that spells `id` shows it as the id of a record, or as a link to one. */
function isShownAsRecordId(f: KisFact, id: string): boolean {
  const answered = answeredLeavesOf(f)
  switch (answered.kind) {
    case 'unread':
      return false
    case 'text':
      return hasMediaType(f.responseHeaders, 'text/html') && isRecordIdOnPage(f, id)
    case 'values': {
      const spelled = answered.leaves.filter(([, v]) => namesToken(String(v), id))
      const isId = ([keys, v]: ScalarLeaf): boolean =>
        String(v).trim().toLowerCase() === id && isRecordIdLeaf(keys)
      return (
        spelled.some(isId) && spelled.every(leaf => isId(leaf) || linksToRecord(`${leaf[1]}`, id))
      )
    }
    default:
      return assertNever(answered, 'AnswerReading')
  }
}

/** Each of the `handed` values, which `f` showed and `read` sent, is the id of a record, and `read` redeems nothing by it. */
export const isRecordAddressing = (f: KisFact, read: KisFact, handed: readonly string[]): boolean =>
  !isOpenGrantSegment(read.path.split('?', 1)[0] ?? '') &&
  handed.every(id => isShownAsRecordId(f, id) && !mayRedeemBy(read, id))

/**
 * `f` is a REST `DELETE` (RFC 9110 §9.3.5) that only takes something away as far as its own wire shows: no host flag, no
 * method override, no cookie, no argument that speaks of a grant or a public audience, and no value in its receipt under a
 * grant or credential name that a server may have issued. What it removed may still have been a block: the caller holds it
 * against the refusals of the round.
 */
export const isRevocationReceipt = perFact((f): boolean => {
  if (!removesTarget(f.method) || isHostFlagged(f)) return false
  if (headerCI(f.responseHeaders, 'set-cookie') !== '') return false
  const sealed = sealedFactOf(f)
  if (sealed === undefined || sealed.transport !== 'rest' || isMethodOverridden(sealed))
    return false
  const [sent, answered] = [sentLeavesOf(f), answeredLeavesOf(f)]
  // A page names no field, and an answer that was not read whole may hold anything.
  if (sent === null || answered.kind !== 'values' || hasShareOrGrantInput(sealed)) return false
  const mayBeIssued = (v: string): boolean =>
    v.includes(REDACTED) || showsSealedCredential(v) || readsAsIssued(v)
  return (
    !sent.some(([keys, v]) => keys.some(isRedeemingKey) || publicishScalar(v)) &&
    !answered.leaves.some(
      ([keys, v]) => keys.some(isRedeemingKey) && mayBeIssued(`${v}`.toLowerCase()),
    )
  )
})

export type MadeIds =
  /** The ids the answer gives, folded; none for an answer that gives none, or for a request that makes no record. */
  | { readonly kind: 'read'; readonly ids: readonly string[] }
  /** The answer may give an id nobody saw. */
  | { readonly kind: 'unread'; readonly why: UnreadCause }

const NO_IDS: MadeIds = { kind: 'read', ids: [] }

/** What the answer of `f` says it made, when `f` is a write that may make a record. */
export const madeIdsOf = perFact((f): MadeIds => {
  if (!mayTargetAction(f.method)) return NO_IDS
  const answered = answeredLeavesOf(f)
  switch (answered.kind) {
    case 'unread':
      return answered
    case 'text':
      return NO_IDS
    case 'values': {
      const ids = answered.leaves.filter(([keys]) => isRecordIdLeaf(keys))
      return { kind: 'read', ids: ids.map(([, v]) => String(v).trim().toLowerCase()) }
    }
    default:
      return assertNever(answered, 'AnswerReading')
  }
})

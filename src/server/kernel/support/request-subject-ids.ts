/**
 * WRU-K2: the attested object a request addresses (pure k2 support leaf; zero-I/O, zero-regex, zero-wordlist).
 *
 * A request's subject is never read off a key NAME (`id`, `user_id`, ...): every decoded address slot of the request
 * (path segment, query / form value, JSON body string or number leaf) is a candidate, and a candidate is an object id
 * only when the wire MINTED it before the request (`first-sight.ts`: one exact JSON leaf of one principal's response,
 * never a value any requester sent first). The subject binds to its minting exchange, whose principal owns the object.
 *   - `bound`: exactly one distinct candidate is wire-minted.
 *   - `unbound`: no minted candidate (`no_minted_subject`), several distinct ones or a candidate whose first sight is
 *     ambiguous (`ambiguous_subject`), or a plane / host order that cannot be read (`unreadable_plane`). Every `unbound`
 *     fails closed at the caller: absent binding never stands in for an object.
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { AttestedExchangeRef, AttestedObjectId } from '../../../shared/brands.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { victimPrivateObjectHandle } from './entity-handle.ts'
import { firstSightUnder, type CreateReading, type SightingExchange } from './first-sight.ts'
import { extractRequestAddressSurface } from './object-address.ts'
import {
  foldRequestHeaders,
  type AddressRequest,
  type AddressSlot,
} from './object-address-planes.ts'
import type { CustodyArm } from './typed-outcome.ts'

/** One first-sight ledger row and the host exchange id the seal admitted it under. */
export interface SubjectRow {
  readonly exchangeId: string
  readonly sight: SightingExchange
}

export type RequestSubject =
  | {
      readonly kind: 'bound'
      readonly id: AttestedObjectId
      /** Host exchange id of the response that minted `id`. */
      readonly minter: string
      /**
       * The request's address operation with the subject elided: method plus every path segment and query value,
       * the subject's own slots blanked (two requests to one route on different objects share it; body leaves never
       * enter it).
       */
      readonly operation: string
      /** The blanked slot positions (`operationAt` re-applies them to another request of the same handler). */
      readonly positions: readonly string[]
    }
  | {
      readonly kind: 'unbound'
      readonly reason: 'no_minted_subject' | 'ambiguous_subject' | 'unreadable_plane'
    }

const unbound = (reason: Extract<RequestSubject, { kind: 'unbound' }>['reason']): RequestSubject =>
  Object.freeze({ kind: 'unbound', reason })
const LOSSY_BODY = Object.freeze({ kind: 'pre_parsed_lossy' } as const)

/** `arm`'s request as host custody sealed it (a lossy or cut body never decodes). */
function sealedRequest(view: EvidenceView, arm: CustodyArm): AddressRequest {
  const raw = view.rawBodyText(arm.ref, 'request')
  const body = !('kind' in raw)
    ? view.read(raw)
    : raw.suffix === 'envelope_absent'
      ? null
      : LOSSY_BODY
  return {
    method: arm.fact.method,
    target: arm.fact.pathAndQuery,
    headers: foldRequestHeaders(arm.fact.requestHeaders),
    attestedAuthHeaders: arm.fact.attestedAuthHeaders,
    body,
  }
}

/**
 * `arm` as a first-sight ledger row: a credential-free exchange is the `null` principal; a credentialed one with no
 * host-attested persona gets a key of its own (it never merges with, or stands in for, another principal).
 */
export function subjectRow(view: EvidenceView, arm: CustodyArm): SubjectRow {
  const f = arm.fact
  const principal = f.isAnonymous ? null : (f.canonicalActor ?? `unattributed:${f.exchangeId}`)
  return {
    exchangeId: f.exchangeId,
    sight: { ref: arm.ref, principal, request: sealedRequest(view, arm) },
  }
}

/**
 * The wire-minted object `row`'s request addresses, judged over `prior`: the rows strictly before `row`, in host order,
 * of the same sealed `view`, each mint read under `creates` (a caller that also vetoes on the subject reads both).
 */
export function requestSubject(
  view: EvidenceView,
  prior: readonly SubjectRow[],
  row: SubjectRow,
  creates: CreateReading,
): RequestSubject {
  const surface = extractRequestAddressSurface(row.sight.request)
  if (surface.kind === 'undecidable') return unbound('unreadable_plane')
  const ledger = prior.map(r => r.sight)
  const minterOf = (at: AttestedExchangeRef): string | null =>
    prior.find(r => r.sight.ref === at)?.exchangeId ?? null
  // An anonymous observer owns no mint: its key never equals a principal key.
  const observer = row.sight.principal ?? `anonymous:${row.exchangeId}`
  const candidates = new Set(
    surface.slots.flatMap(s => (s.valueType === 'json_literal' ? [] : [s.folded])),
  )
  const minted = new Map<string, string>()
  for (const value of candidates) {
    const p = firstSightUnder(view, value, ledger, observer, creates)
    switch (p.kind) {
      case 'server_minted':
      case 'observer_owns_mint': {
        const minter = minterOf(p.at)
        if (minter === null) return unbound('unreadable_plane')
        minted.set(value, minter)
        break
      }
      case 'value_collision':
        return unbound('ambiguous_subject')
      case 'unplaceable':
        if (p.why !== 'unslotted') return unbound('unreadable_plane')
        break
      case 'requester_supplied':
      case 'public':
      case 'unsighted':
        break
      default: {
        const unhandled: never = p
        return unhandled
      }
    }
  }
  if (minted.size > 1) return unbound('ambiguous_subject')
  const sole = [...minted][0]
  if (sole === undefined) return unbound('no_minted_subject')
  const [value, minter] = sole
  const handle = victimPrivateObjectHandle(value)
  if (handle.kind !== 'victim_private') return unbound('no_minted_subject')
  const positions = surface.slots.flatMap(s => {
    const at = positionOf(s)
    return at !== null && s.folded === value ? [at] : []
  })
  const operation = addressOperation(row.sight.request.method, surface.slots, positions)
  return Object.freeze({ kind: 'bound', id: handle.id, minter, operation, positions })
}

/** A path / query slot's position key (`null`: a body or header slot, never part of the address operation). */
function positionOf(s: AddressSlot): string | null {
  if (s.carrier.plane === 'path') return JSON.stringify(['path', s.carrier.index])
  return s.carrier.plane === 'query' ? JSON.stringify(['query', s.carrier.foldedKey]) : null
}
function addressOperation(
  method: string,
  slots: readonly AddressSlot[],
  blank: readonly string[],
): string {
  const address = slots.flatMap(s => {
    const at = positionOf(s)
    return at === null ? [] : [[at, blank.includes(at) ? null : s.exact]]
  })
  return JSON.stringify([method.toUpperCase(), address])
}

/**
 * `row`'s address operation with `positions` blanked (`null`: an unreadable plane): equal to a bound subject's
 * `operation` exactly when `row` is the same handler addressed through the same slot.
 */
export function operationAt(row: SubjectRow, positions: readonly string[]): string | null {
  const surface = extractRequestAddressSurface(row.sight.request)
  if (surface.kind === 'undecidable') return null
  return addressOperation(row.sight.request.method, surface.slots, positions)
}

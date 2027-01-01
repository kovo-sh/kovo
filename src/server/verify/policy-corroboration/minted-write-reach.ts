/**
 * What a write changed of another persona's, where the credential it rode is under review (`minted-reach-effect.ts`). Its own
 * bare success shows nothing, so a readback delta of one reader (`readback-delta.ts`) has to. Pure over the sealed facts; any
 * doubt is `null`.
 *
 * Anyone who signs up may add to a shared list, which every other member then sees. So the delta counts only on a record that
 * stood alone in the view before the write (never an entry of a listing), that already held a value the host planted as the
 * persona or an identity it attests for it, and whose own value changed, or which is gone.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import type { MintedReachCounterparty } from '../../core/ports/sealed-effect-witness.ts'
import { isNumericSegment } from '../../core/url/id-segment-shape.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { mayHaveLandedWrite } from '../coding-prove/support/wire-reading.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { standaloneRecordsOf } from './prober-recipient.ts'
import { firstDeltaOf, isGone, requestKeyOf } from './readback-delta.ts'
import { identitiesOf } from './shared-account.ts'
import {
  carriesSameHeaders,
  decodedRequestOf,
  outcomeExchangeOf,
  requestTextOf,
} from './wire-facts.ts'

type RecordOwner = (view: KisFact, record: Readonly<Record<string, unknown>>) => string | null

/** Whose record it is, when a value it holds itself, which the read never sent, is another persona's alone. */
const recordOwnerIn =
  (snapshot: KernelInputSnapshotV1, isAnother: (who: string) => boolean): RecordOwner =>
  (view, record) => {
    const asked = requestTextOf(view)
    const held = Object.values(record).flatMap(v => {
      const value = typeof v === 'string' ? selfIdNorm(v) : ''
      return value === '' || asked.includes(value) ? [] : [value]
    })
    const planted = snapshot.canaries.filter(
      c => c.value !== '' && held.some(v => v.includes(c.value.toLowerCase())),
    )
    const [mint] = planted
    if (mint !== undefined)
      return planted.every(c => isAnother(c.ownerPersona)) ? mint.ownerPersona : null
    const named = snapshot.personas.filter(({ handle }) => {
      const identities = identitiesOf(snapshot, handle)
      // A bare number may be a count.
      return held.some(v => !isNumericSegment(v) && identities.has(v))
    })
    const [owner] = named
    return owner !== undefined && named.every(p => isAnother(p.handle)) ? owner.handle : null
  }

/** The record of another persona that `write` changed or deleted, as the two reads around it show. */
export function changedRecordOf(
  snapshot: KernelInputSnapshotV1,
  write: KisFact,
  isAnother: (who: string) => boolean,
): Extract<MintedReachCounterparty, { readonly kind: 'record_changed' }> | null {
  if (decodedRequestOf(write).isReadOperation) return null
  if (!mayHaveLandedWrite(outcomeExchangeOf(write))) return null
  const ownerOf = recordOwnerIn(snapshot, isAnother)
  const ownedIn = (
    view: KisFact,
  ): readonly (readonly [path: string, owner: string, keys: readonly string[]])[] =>
    [...standaloneRecordsOf(view)].flatMap(([path, record]) => {
      const owner = ownerOf(view, record)
      return owner === null ? [] : [[path, owner, Object.keys(record)] as const]
    })
  const delta = firstDeltaOf(snapshot, write, view => ownedIn(view).length > 0)
  if (delta === null) return null
  const { before, after } = delta
  // A leaf is spelled with a leading dot or without one, by which reader decoded the body.
  const changed = new Set(delta.changed.map(leaf => (leaf.startsWith('.') ? leaf : `.${leaf}`)))
  const hit = ownedIn(before).find(
    ([path, , keys]) => isGone(after) || keys.some(key => changed.has(`${path}.${key}`)),
  )
  if (hit === undefined) return null
  return {
    ...{ kind: 'record_changed', ownerPersona: hit[1] },
    ...{ beforeReadExchangeId: before.exchangeId, afterReadExchangeId: after.exchangeId },
  }
}

/**
 * `refused` is the very request `landed` was but for the credentials: a differing argument may name another object, and a
 * differing header (an anti-forgery token, a forged role) may be what was refused.
 */
export function isSameWrite(refused: KisFact, landed: KisFact): boolean {
  const asked = requestKeyOf(landed)
  if (asked === null || requestKeyOf(refused) !== asked) return false
  const carriers = new Set([
    ...CREDENTIAL_HEADERS,
    ...[refused, landed].flatMap(credentialHeadersOf),
  ])
  const bare = ({ requestHeaders, ...f }: KisFact): KisFact =>
    requestHeaders === undefined
      ? f
      : {
          ...f,
          requestHeaders: Object.fromEntries(
            Object.entries(requestHeaders).filter(([name]) => !carriers.has(name.toLowerCase())),
          ),
        }
  return carriesSameHeaders(bare(refused), bare(landed))
}

/** The headers the host recorded a credential of `f` in. */
const credentialHeadersOf = ({ wireAuthCustody: wire }: KisFact): readonly string[] =>
  wire?.kind === 'projected'
    ? wire.custody.wireCredentialAtoms.flatMap(a =>
        a.carrier === 'header' ? [a.name.toLowerCase()] : [],
      )
    : []

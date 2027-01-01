/**
 * Whose account an issued credential opened, where the read shows no planted value: a sign-in that trusts a name (a proxy's
 * `X-Remote-User`), and then `GET /me`. Pure over the sealed facts; any doubt is `null`. It holds only when:
 *   - all the probe sent beyond the same request that was refused is one value, and the host attests that value as an
 *     identity of the target. A name is no secret: an access code, an API key or a password is no attested identity, so a
 *     sign-in that checks one never gets here. Nor does one sent with a credential the refused request lacked: a cookie an
 *     access code earned earlier may be what let it in;
 *   - the read shows an identity of the target where the target's own read of that address shows it, and did not send it;
 *   - no other account was shown the same there: a workspace page names its owner to every member.
 * Whether the target means to trust that name from this sender is the reviewer's question.
 */
import { isNumericSegment } from '../../core/url/id-segment-shape.ts'
import type { MintedReachCounterparty } from '../../core/ports/sealed-effect-witness.ts'
import { jsonPathLeaves, selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { isJarAccountPersona } from '../coding-prove/persona-aliases.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { servedLeavesOf } from './credential-takeover-effect.ts'
import { comparableReadWith } from './fork-universe-scope.ts'
import { identitiesOf, sharesAccount } from './shared-account.ts'
import {
  comparableHeadersOf,
  decodedRequestOf,
  isAnonymousKisFact,
  isSameOperation,
  namesProbedObject,
  objectArgsOf,
} from './wire-facts.ts'

/** Every value `f` sent beside its path, by the place it stood in; `null`: not recorded or not readable in full. */
function sentValuesOf(f: KisFact): ReadonlyMap<string, string> | null {
  const headers = comparableHeadersOf(f)
  const args = jsonPathLeaves(objectArgsOf(f, decodedRequestOf(f)))
  if (headers === null || args === null) return null
  const placed: readonly (readonly [place: string, value: string])[] = [
    // The media type is judged by the body it frames, a cookie by its custody (`refusalsOfProbe`).
    ...[...headers].filter(([name]) => name !== 'content-type' && name !== 'cookie'),
    ...args,
    // The decoded arguments keep one copy of a repeated query name; the pairs keep each.
    ...kisQueryPairsOf(f).map(([name, value]) => [`.${name}`, value] as const),
  ]
  return new Map(
    placed.map(([place, value]) => {
      const text = selfIdNorm(value)
      return [JSON.stringify([place, text]), text]
    }),
  )
}

/** The one value `probe` sent beyond `refused`, when it sent that value nowhere else. */
function soleAddedValueOf(probe: KisFact, refused: KisFact): string | null {
  const [sent, before] = [sentValuesOf(probe), sentValuesOf(refused)]
  if (sent === null || before === null) return null
  const [added, ...others] = [...sent].filter(([place]) => !before.has(place))
  if (added === undefined || others.length > 0) return null
  const [, value] = added
  return [...sent.values()].filter(v => v === value).length === 1 ? value : null
}

/**
 * The account of a vault persona that `read` opened, or `null` (module doc). `refusals`: the same request as `probe`,
 * refused under the very cookies and tokens the probe sent, if any, on the state it ran on.
 */
export function attestedAccountOpenedBy(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  read: KisFact,
  refusals: readonly KisFact[],
): MintedReachCounterparty | null {
  const shown = servedLeavesOf(read)
  const sentByRead = sentValuesOf(read)
  if (shown === null || sentByRead === null) return null
  const named = new Set(refusals.flatMap(f => soleAddedValueOf(probe, f) ?? []))
  if (named.size === 0) return null
  const sent = new Set(sentByRead.values())
  const sameReads = snapshot.facts.filter(
    f =>
      f !== read &&
      !isAnonymousKisFact(snapshot, f) &&
      !isJarAccountPersona(f.actorPersona ?? '') &&
      isSameOperation(f, read, null) &&
      namesProbedObject(snapshot, f, read),
  )
  for (const own of sameReads) {
    const target = own.actorPersona
    const theirs = servedLeavesOf(own)
    if (target === null || theirs === null || !comparableReadWith(read, own)) continue
    const identities = identitiesOf(snapshot, target)
    if (![...named].some(v => identities.has(v))) continue
    const others = sameReads.flatMap(f =>
      f.actorPersona !== null && sharesAccount(snapshot, f.actorPersona, target)
        ? []
        : [servedLeavesOf(f)],
    )
    const isAccount = [...shown].some(([path, v]) => {
      const id = selfIdNorm(v)
      // A bare number may be a count, and a value the read itself sent may be an echo.
      if (!identities.has(id) || isNumericSegment(id) || sent.has(id)) return false
      const isShownTo = (leaves: ReadonlyMap<string, string> | null): boolean =>
        selfIdNorm(leaves?.get(path)) === id
      return isShownTo(theirs) && !others.some(isShownTo)
    })
    if (isAccount)
      return {
        kind: 'attested_account_opened',
        targetPersona: target,
        ownerMeExchangeId: own.exchangeId,
      }
  }
  return null
}

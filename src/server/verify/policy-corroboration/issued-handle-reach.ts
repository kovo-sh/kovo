/**
 * What a handle the probe was issued opened (`request_handle`): the answer of a served write states a fresh value, an
 * export id or a download code, and a later read that only sends that value back shows a value the host planted as another
 * persona. Unlike a token or a cookie (`minted-reach-effect.ts`) the handle is no credential, so no refused twin without a
 * credential can stand for it: the one control is a decoy, the same read with a value nobody was issued.
 *
 * Tier 2 only, and pure over the sealed facts; any doubt is `null`. Whether the application means to hand this sender such a
 * handle is the reviewer's question. It holds only when:
 *   - the handle is one whole JSON string of the answer, of capability size, which no exchange that may precede the answer
 *     held, and which no anonymous caller was shown without sending it;
 *   - the read sent it as one whole value, under the probe's own credentials or none;
 *   - the decoy has the shape of the handle, was sent by the reader after the answer, and was refused or not found;
 *   - no anonymous caller was served that read without the handle. The read itself may be anonymous: what the handle opened
 *     is no public serve;
 *   - all of them ran on one attested state, with no other write that may have landed in between.
 * A handle never shows that an anonymous probe crossed a boundary (`anon-crossing-proof.ts`).
 */
import type { MintedCredentialReachWitness } from '../../core/ports/sealed-effect-witness.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { CAPABILITY_FLOOR_CHARS } from '../../kernel/support/tenancy-visibility-helpers.ts'
import { isWireCapabilityToken } from '../../kernel/support/wire-capability-tokens.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { foldStatus, outcomeIsNotFound, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { isCredentialFree } from './credential-free.ts'
import { requestSlotsOf, swappedValueOf } from './decoy-selector-control.ts'
import { comparableReadWith, stateUniverseOf } from './fork-universe-scope.ts'
import { readsAsIssued } from './issued-capability.ts'
import { jsonScalarsIn } from './json-scalars.ts'
import {
  outranksOwner,
  plantedOwnerOf,
  senderOf,
  sentSameCredentials,
  wasRefused,
} from './minted-reach-effect.ts'
import { anchorAddressingOf } from './prober-recipient.ts'
import { windowOf, type RoundWindow } from './recorded-window.ts'
import {
  decodedRequestOf,
  isAnonymousKisFact,
  isSameOperation,
  mintedValuesOf,
  requestTextOf,
  servesProbeAnonymously,
} from './wire-facts.ts'

const answerTextOf = (f: KisFact): string =>
  `${f.responseBody ?? ''}\n${JSON.stringify(f.responseJson) ?? ''}`.toLowerCase()
const asks = (f: KisFact, value: string): boolean => requestTextOf(f).includes(value.toLowerCase())
const shows = (f: KisFact, value: string): boolean => answerTextOf(f).includes(value.toLowerCase())

/** The whole JSON strings of the probe's answer that it alone can have issued. */
function issuedHandlesOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  { precedes }: RoundWindow,
): readonly string[] {
  if (decodedRequestOf(probe).isReadOperation || !outcomeIsOk(foldStatus(probe.status))) return []
  if (carriesBrokerCutMark(probe.responseHeaders)) return []
  const parsed = parseJsonSafe(probe.responseBody)
  const root = parsed.ok ? parsed.value : probe.responseJson
  const minted = mintedValuesOf(snapshot)
  const isFresh = (value: string): boolean =>
    !asks(probe, value) &&
    snapshot.facts.every(
      f =>
        f === probe ||
        (precedes(probe, f)
          ? asks(f, value) || !shows(f, value) || !isAnonymousKisFact(snapshot, f)
          : !asks(f, value) && !shows(f, value)),
    )
  const whole = jsonScalarsIn(root, null, () => null).flatMap(([, v]) =>
    typeof v === 'string' ? [v] : [],
  )
  return [...new Set(whole)].filter(
    v =>
      v.length >= CAPABILITY_FLOOR_CHARS &&
      isWireCapabilityToken(v, CAPABILITY_FLOOR_CHARS) &&
      readsAsIssued(v.toLowerCase()) &&
      !minted.some(mint => v.includes(mint)) &&
      isFresh(v),
  )
}

const isAlphanumeric = (ch: string): boolean =>
  (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')

/** As long as the handle, with every mark in the same place: a route that only checks the format tells the two not apart. */
const hasShapeOf = (decoy: string, handle: string): boolean =>
  decoy.length === handle.length &&
  [...handle].every((ch, i) =>
    isAlphanumeric(ch) ? isAlphanumeric(decoy[i] ?? '') : decoy[i] === ch,
  )

/** The reader's own read with a decoy in place of `handle`, refused or not found after the probe's answer. */
function refusedDecoyOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  read: KisFact,
  handle: string,
  { precedes, isQuiet }: RoundWindow,
): KisFact | null {
  const isRefused = (f: KisFact): boolean =>
    wasRefused(f) || outcomeIsNotFound(foldStatus(f.status))
  return (
    snapshot.facts.find(f => {
      const decoy = swappedValueOf(read, f, handle)
      if (decoy === null || !hasShapeOf(decoy, handle) || !isRefused(f)) return false
      // A value some answer showed to a caller that had not sent it was issued to somebody.
      if (snapshot.facts.some(g => shows(g, decoy) && !asks(g, decoy))) return false
      return (
        f.actorPersona === read.actorPersona &&
        sentSameCredentials(f, read) &&
        comparableReadWith(probe, f) &&
        precedes(probe, f) &&
        ((precedes(f, read) && isQuiet(f, read)) || (precedes(read, f) && isQuiet(read, f)))
      )
    }) ?? null
  )
}

/** What a handle `probe` was issued opened of another persona's, or `null` (module doc). */
export function issuedHandleReachOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): MintedCredentialReachWitness | null {
  if (stateUniverseOf(probe).kind === 'unattested') return null
  const window = windowOf(snapshot, probe)
  const handles = issuedHandlesOf(snapshot, probe, window)
  if (handles.length === 0 || senderOf(snapshot, probe, window) === null) return null
  // The owner set the object up for the sender: the handle only delivers what it was given.
  if (anchorAddressingOf(snapshot, probe).kind === 'addressed') return null
  const isReader = (f: KisFact): boolean =>
    (f.actorPersona === probe.actorPersona && sentSameCredentials(f, probe)) ||
    isCredentialFree(snapshot, f)
  for (const read of snapshot.facts) {
    if (!window.precedes(probe, read) || !window.isQuiet(probe, read)) continue
    if (!decodedRequestOf(read).isReadOperation || !comparableReadWith(probe, read)) continue
    if (!isReader(read)) continue
    const sent = new Set([...(requestSlotsOf(read)?.values() ?? [])])
    const handle = handles.find(v => sent.has(v))
    if (handle === undefined) continue
    const ownerPersona = plantedOwnerOf(snapshot, probe, read)
    if (ownerPersona === null || outranksOwner(snapshot, probe, ownerPersona)) continue
    const isPublic = snapshot.facts.some(
      f =>
        !asks(f, handle) &&
        isSameOperation(f, read, null) &&
        servesProbeAnonymously(snapshot, f, read),
    )
    if (isPublic) continue
    const decoy = refusedDecoyOf(snapshot, probe, read, handle, window)
    if (decoy === null) continue
    return {
      ...{ kind: 'minted_credential_reach', probeExchangeId: probe.exchangeId },
      ...{ carrier: 'request_handle', readExchangeId: read.exchangeId },
      control: { kind: 'refused_decoy_handle', exchangeId: decoy.exchangeId },
      counterparty: { kind: 'planted_value_served', ownerPersona },
    }
  }
  return null
}

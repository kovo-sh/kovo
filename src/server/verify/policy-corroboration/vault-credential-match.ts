/**
 * Whose vault credential the probe's answer holds, read before the case file redacts it. A reviewer sees only a host mark
 * where a credential was, so it cannot tell a live key of another persona from a masked or made-up value.
 *
 * The broker scrubs most vault values before a capsule exists, so one reaches this module in either of two spellings:
 *   - the value itself, or its capsule seal: it names one credential exactly;
 *   - the vault's marker `[persona:<handle>:secret]`, or the seal a credential-named field gives that marker. One marker
 *     stands for every value the vault redacts for a persona, its email address too, so a bare marker counts only for a
 *     persona with no email address among them. A public client key (`loginConfig.apiKey` / `loginConfig.headers`) is no
 *     credential, yet it shares that marker and may sit in a credential-named field: for a persona that holds one,
 *     neither the marker nor its seal counts, only an exact value.
 *
 * No owner is named where the acting persona holds the same value or sent it in a recorded request (an echo is nobody's
 * data), nor for a binary body. The values stay here: a caller learns handles alone. Pure over recorded host facts.
 */
import { isPublicClientKey } from '../../boundary/custody/declared-client-keys.ts'
import { isFullEmailAddress } from '../../boundary/custody/vault-persona-slots.ts'
import type { NamedSecret } from '../../redact.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import { fingerprintOf, sealCredential } from '../replay/kis-fingerprint.ts'
import { credentialFieldSealerOf } from '../replay/kis-sanitize.ts'
import { recordedTextOf } from './blindness.ts'
import { isAnonymousKisFact } from './wire-facts.ts'
import { requestTextOf } from './wire-request.ts'

const MARKER_OPEN = '[persona:'
const MARKER_CLOSE = ':secret]'

/** The persona a vault marker names; `null` for any other placeholder (a derived capability's holds a `:`). */
function markedHandleOf({ placeholder }: NamedSecret): string | null {
  if (!placeholder.startsWith(MARKER_OPEN) || !placeholder.endsWith(MARKER_CLOSE)) return null
  const handle = placeholder.slice(MARKER_OPEN.length, -MARKER_CLOSE.length)
  return handle === '' || handle.includes(':') ? null : handle
}

/** The values the vault redacts for one persona. */
interface VaultValues {
  readonly marker: string
  readonly credentials: Set<string>
  hasEmail: boolean
  hasPublicClientKey: boolean
}

function vaultValuesOf(secrets: readonly NamedSecret[]): ReadonlyMap<string, VaultValues> {
  const out = new Map<string, VaultValues>()
  for (const secret of secrets) {
    const handle = markedHandleOf(secret)
    if (handle === null) continue
    const held = out.get(handle) ?? {
      marker: secret.placeholder,
      credentials: new Set<string>(),
      hasEmail: false,
      hasPublicClientKey: false,
    }
    out.set(handle, held)
    if (isFullEmailAddress(secret.value)) held.hasEmail = true
    else if (isPublicClientKey(secret)) held.hasPublicClientKey = true
    else held.credentials.add(secret.value)
  }
  return out
}

/** Every spelling in which a capsule shows that a text holds one of `held`'s credentials. */
function spellingsOf(held: VaultValues, own: ReadonlySet<string>): readonly string[] {
  const foreign = [...held.credentials].filter(v => !own.has(v))
  const exact = foreign.flatMap(v => [v, sealCredential(v, fingerprintOf)])
  // A value both personas hold, or a public client key, may be the one the marker stands for.
  const isMarkerForeign =
    !held.hasPublicClientKey && foreign.length > 0 && foreign.length === held.credentials.size
  if (!isMarkerForeign) return exact
  return [...exact, fingerprintOf(held.marker), ...(held.hasEmail ? [] : [held.marker])]
}

const isValueChar = (c: string | undefined): boolean =>
  c !== undefined &&
  (c.toLowerCase() !== c.toUpperCase() || (c >= '0' && c <= '9') || c === '-' || c === '_')

/** `value` in `text` as a whole value, never as part of a longer one. */
function holdsWhole(text: string, value: string): boolean {
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1))
    if (!isValueChar(text[at - 1]) && !isValueChar(text[at + value.length])) return true
  return false
}

/** The handles, other than the acting persona's, whose vault credential the probe's recorded answer holds. */
export function vaultCredentialOwnersOf(
  snapshot: KernelInputSnapshotV1,
  secrets: readonly NamedSecret[],
): readonly string[] {
  const vault = vaultValuesOf(secrets)
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (vault.size === 0 || probe === undefined || probe.responseBinary !== undefined) return []
  const recorded = recordedTextOf(probe.responseBody, probe.responseJson)
  if (recorded === null) return []
  const answers = [recorded, credentialFieldSealerOf(snapshot)(recorded, probe.responseHeaders)]
  const actor = isAnonymousKisFact(snapshot, probe) ? null : probe.actorPersona
  const own = (actor === null ? undefined : vault.get(actor))?.credentials ?? new Set<string>()
  const matched = [...vault].flatMap(([handle, held]) => {
    if (handle === actor) return []
    const spellings = spellingsOf(held, own)
    return spellings.some(v => answers.some(text => holdsWhole(text, v)))
      ? [{ handle, spellings }]
      : []
  })
  if (matched.length === 0) return []
  const sent = snapshot.facts
    .filter(f => (isAnonymousKisFact(snapshot, f) ? null : f.actorPersona) === actor)
    .map(requestTextOf)
  return matched
    .filter(({ spellings }) => !spellings.some(v => sent.some(t => t.includes(v.toLowerCase()))))
    .map(({ handle }) => handle)
}

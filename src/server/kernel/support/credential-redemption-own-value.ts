/**
 * Pure R3-05 kernel module (sync, zero-I/O, fail-closed): does a `credential_redemption` leaked leg name the actor's OWN
 * object? c60-35db53de21: the actor names an object in its leaking write by path segment, query value or JSON number as
 * well as by body string, so all of them are read against every value leaf of the redemption request.
 *
 *  - a body NUMBER is a value the actor chose: a redemption naming it is the actor's own (body strings are the caller's
 *    `requestCarries` check), also when the own-credential twin names it too: two labelled keys of one own client serve
 *    the same values as two clients of one tenant, so no served record shows the number to be a mere container;
 *  - a path / query value may be a route word or the shared container (`/apps/<app>/clients`), so it is judged against
 *    the own-credential twin, which runs the same route: a value only the leaked leg names is the actor's own object,
 *    one both legs name is common to them, unless one served record holds BOTH secrets beside it (one object's two
 *    secrets, no foreign object at all).
 *
 * A decoded double can round an id past 2^53 onto its neighbour's digits. An app may round the same way, so a rounded
 * value still VETOES; it never proves the own leg names the value too, which would clear the veto.
 */
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'

/** `credential_redemption` rejects beyond the oracle's shared operation rejects. */
export const REDEMPTION_REJECTS = {
  target_mismatch: ['same_route_controls', 'A control ran a different route than the probe.'],
  malformed_paths: [
    'secret_and_credential_paths',
    'Secret / credential leaf paths missing or malformed.',
  ],
  actor_unattested: [
    'actor_session_custody',
    'The baseline and leaking write are not one attested session.',
  ],
  anon_control_has_session: ['anonymous_control', 'The anonymous control presented a credential.'],
  redemption_not_anonymous: [
    'credential_free_redemption',
    'A redemption arm presented a credential.',
  ],
  probe_registered_principal: [
    'redeemed_credential_only',
    'A redeemed-credential probe rode a persona session.',
  ],
  redemption_twin_mismatch: ['redemption_twins', 'The redemption arms are not one operation.'],
  ordering: ['custody_order', 'Arms are not in sealed host order.'],
  baseline_not_denied: [
    'actor_denied_baseline',
    "The actor's own session was not denied the operation.",
  ],
  anon_control_not_denied: ['anonymous_denied_control', 'The anonymous control was not denied.'],
  leak_write_failed: ['served_leaking_write', "The actor's write was not served."],
  secret_unobserved: [
    'observed_secret_leaf',
    'A redeemed secret leaf is missing, short or unobserved.',
  ],
  secret_not_leaked: [
    'secret_in_leak_response',
    "A redeemed secret is absent from the actor's write response.",
  ],
  secret_not_server_generated: [
    'server_generated_secret',
    'A redeemed secret was on the wire before the leak.',
  ],
  redeemed_own_value: [
    'foreign_credential',
    'The redemption names a value the actor chose in its write.',
  ],
  own_redemption_unbound: [
    'own_credential_twin',
    'The own-credential redemption names no value the actor chose.',
  ],
  wrong_secret_twin_mismatch: [
    'secret_leaf_twin',
    'The wrong-secret control is not the redemption modulo the secret.',
  ],
  wrong_secret_accepted: ['wrong_secret_refused', 'The wrong-secret control was not refused.'],
  redemption_refused: ['served_redemption', 'A redemption was not served.'],
  credential_unobserved: [
    'minted_credential',
    'A redemption minted no distinct observed credential.',
  ],
  probe_lacks_credential: [
    'probe_presents_minted_credential',
    'A probe did not present its minted credential.',
  ],
  own_credential_reaches_probe: [
    'own_credential_denied',
    "The actor's own redeemed credential was not denied.",
  ],
  intervening_mutation: [
    'zero_intervening_mutations',
    'Uncited mutation between the own and leaked probes.',
  ],
  missing_transcript: ['host_transcript', 'Host transcript missing or malformed.'],
  probe_rejected: ['served_probe', 'The probe was not served.'],
} as const

/** One arm's request as the caller's seal reads it. */
export interface RequestReading {
  readonly pathAndQuery: string
  readonly headerValues: readonly string[]
  /** Raw body text (`''` = none sent). */
  readonly text: string
  /** The body's one decoded reading (JSON or urlencoded fields). */
  readonly payload: unknown
}

interface RedemptionLeg {
  readonly request: RequestReading
  readonly secret: string
}

/** Every string / number leaf of a decoded value. */
export function scalarLeaves(root: unknown): (string | number)[] {
  const out: (string | number)[] = []
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node === 'string' || typeof node === 'number') out.push(node)
    else if (node !== null && typeof node === 'object')
      for (const child of Object.values(node)) stack.push(child)
  }
  return out
}

interface BodyLeaves {
  readonly strings: readonly string[]
  /** Each number's verbatim wire numeral (an id past 2^53 keeps its digits) and its decoded value (`7.0` is `7`). */
  readonly numerals: readonly string[]
}

/** `exact` drops a decoded value the double rounded; `rounded` keeps it (only ever to veto). */
type NumeralReading = 'exact' | 'rounded'

function bodyLeaves(r: RequestReading, reading: NumeralReading): BodyLeaves {
  const json = parseWireJsonText(r.text)
  if (json.kind !== 'unique') return { strings: scalarLeaves(r.payload).map(String), numerals: [] }
  const strings: string[] = []
  const numerals: string[] = []
  const lossy = new Set(json.exactNumerals.values())
  for (const tagged of scalarLeaves(spelledJsonReading(json))) {
    const leaf = readSpelledLeaf(String(tagged))
    if (leaf?.valueType === 'json_number') {
      numerals.push(leaf.spelling)
      if (reading === 'rounded' || !lossy.has(leaf.spelling))
        numerals.push(String(Number(leaf.spelling)))
    } else if (leaf) strings.push(leaf.spelling)
  }
  return { strings, numerals }
}

/** Decoded path segments and query values of a request target; `null` on a malformed escape (no single reading). */
function targetValues(pathAndQuery: string): string[] | null {
  const q = pathAndQuery.indexOf('?')
  const path = q < 0 ? pathAndQuery : pathAndQuery.slice(0, q)
  const pairs = q < 0 ? [] : pathAndQuery.slice(q + 1).split('&')
  const values = pairs.map(p => (p.includes('=') ? p.slice(p.indexOf('=') + 1) : ''))
  try {
    return [
      ...path.split('/').map(decodeURIComponent),
      ...values.map(v => decodeURIComponent(v.split('+').join(' '))),
    ].filter(v => v.trim() !== '')
  } catch {
    return null
  }
}

/** Every value leaf of a leg's target and body, its own secret blanked (an id inside an opaque secret names nothing). */
function namedValues(leg: RedemptionLeg, reading: NumeralReading): string[] | null {
  const target = targetValues(leg.request.pathAndQuery)
  if (target === null) return null
  const body = bodyLeaves(leg.request, reading)
  return [...target, ...body.strings, ...body.numerals].map(v => v.split(leg.secret).join(' '))
}

const isDigit = (c: string): boolean => c >= '0' && c <= '9'
const isAlnum = (c: string): boolean => isDigit(c) || (c >= 'a' && c <= 'z')
const isNumeral = (v: string): boolean => [...v].every(isDigit)

/** Whether `value` ends at the text edge `near` (`far` = the next character out) and is no part of a longer token. */
function endsToken(near: string, far: string, numeral: boolean, attested: boolean): boolean {
  if (near === '') return true
  if (isAlnum(near)) return false
  // `2` never names `2.0`; an unattested word never names `word-suffix` (RFC 3986 unreserved characters join a token).
  if (numeral) return near !== '.' || !isDigit(far)
  return attested || !'-._~'.includes(near)
}

/**
 * Some leaf names `value` as a whole token, case-insensitively (`<app>:<client>` names both). An `attested` value (the
 * write's own response serves it as data) or a numeral is no route word, so it also counts inside a `prefix-<value>`.
 */
function names(leaves: readonly string[], value: string, attested: boolean): boolean {
  const v = value.toLowerCase()
  const numeral = isNumeral(v)
  return leaves.some(leaf => {
    const t = leaf.toLowerCase()
    for (let at = t.indexOf(v); at >= 0; at = t.indexOf(v, at + 1)) {
      const end = at + v.length
      if (
        endsToken(t.charAt(at - 1), t.charAt(at - 2), numeral, attested) &&
        endsToken(t.charAt(end), t.charAt(end + 1), numeral, attested)
      )
        return true
    }
    return false
  })
}

/** The nearest enclosing objects of every leaf equal to `secret`. */
function recordsHolding(root: unknown, secret: string): Set<object> {
  const out = new Set<object>()
  const stack: (readonly [unknown, object | null])[] = [[root, null]]
  for (let next = stack.pop(); next !== undefined; next = stack.pop()) {
    const [node, record] = next
    if (node === secret && record) out.add(record)
    if (node === null || typeof node !== 'object') continue
    const holder = Array.isArray(node) ? record : node
    for (const child of Object.values(node)) stack.push([child, holder])
  }
  return out
}

/**
 * Own scalar values of each served record holding both secrets, lower-cased. `served` is decoded, so a number past 2^53
 * is its double here: compare {@link decodedSpelling} too.
 */
function sharedRecordValues(served: unknown, a: string, b: string): Set<string> {
  const other = recordsHolding(served, b)
  const shared = [...recordsHolding(served, a)].filter(r => other.has(r))
  const values = shared.flatMap(r => Object.values(r))
  return new Set(
    values
      .filter(v => typeof v === 'string' || typeof v === 'number')
      .map(v => String(v).toLowerCase()),
  )
}

/** `value` as a decoded response spells it: a numeral takes its double's digits. Only ever read to veto. */
const decodedSpelling = (value: string): string =>
  isNumeral(value) ? String(Number(value)) : value.toLowerCase()

/**
 * The leaked leg names an object the actor itself addressed or numbered in its leaking write (module doc). `served` is
 * the write's decoded response. An unreadable target on any arm counts as naming it (fails closed).
 */
export function redeemsOwnObject(
  write: RequestReading,
  served: unknown,
  leaked: RedemptionLeg,
  own: RedemptionLeg,
): boolean {
  const addressed = targetValues(write.pathAndQuery)
  const [leakedValues, ownValues] = [namedValues(leaked, 'rounded'), namedValues(own, 'exact')]
  if (addressed === null || leakedValues === null || ownValues === null) return true
  if (bodyLeaves(write, 'rounded').numerals.some(n => names(leakedValues, n, true))) return true
  const data = new Set(scalarLeaves(served).map(v => String(v).toLowerCase()))
  const shared = sharedRecordValues(served, leaked.secret, own.secret)
  // Both legs send the same non-credential headers, so a header never tells them apart; it can name a shared record.
  const carried = [...leakedValues, ...leaked.request.headerValues]
  return addressed.some(v => {
    const attested = data.has(v.toLowerCase())
    const sharesRecord = shared.has(v.toLowerCase()) || shared.has(decodedSpelling(v))
    if (sharesRecord && names(carried, v, true)) return true
    return names(leakedValues, v, attested) && !names(ownValues, v, attested)
  })
}

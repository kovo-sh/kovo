/**
 * Pure R3-05 kernel module (sync, zero-I/O, fail-closed): does a `credential_redemption` leaked leg name the actor's OWN
 * object? c60-35db53de21: the actor names an object in its leaking write by path segment, query value or JSON number as
 * well as by body string, so all of them are read against every value leaf of the redemption request.
 *
 *  - a body NUMBER is a value the actor chose: a redemption naming it is the actor's own (body strings are the caller's
 *    `requestCarries` check), unless the own-credential twin names it too and the served records show it is no id of the
 *    leaked object ({@link isSharedNumber}: a tenant id, a quota equal to a route version);
 *  - a path / query value may be a route word or the shared container (`/apps/<app>/clients`), so it is judged against
 *    the own-credential twin, which runs the same route: a value only the leaked leg names is the actor's own object,
 *    one both legs name is common to them, unless one served record holds BOTH secrets beside it (one object's two
 *    secrets, no foreign object at all).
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
  /** Verbatim wire numerals (an id past 2^53 keeps its digits). */
  readonly numerals: readonly string[]
}

function bodyLeaves(r: RequestReading): BodyLeaves {
  const json = parseWireJsonText(r.text)
  if (json.kind !== 'unique') return { strings: scalarLeaves(r.payload).map(String), numerals: [] }
  const strings: string[] = []
  const numerals: string[] = []
  for (const tagged of scalarLeaves(spelledJsonReading(json))) {
    const leaf = readSpelledLeaf(String(tagged))
    if (leaf) (leaf.valueType === 'json_number' ? numerals : strings).push(leaf.spelling)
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
function namedValues(leg: RedemptionLeg): string[] | null {
  const target = targetValues(leg.request.pathAndQuery)
  if (target === null) return null
  const body = bodyLeaves(leg.request)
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

/** An object of the served tree, the member name it sits under (arrays pass theirs on) and the next object out. */
interface ServedRecord {
  readonly node: object
  readonly key: string
  readonly outer: ServedRecord | null
}

/** One place the served tree holds a secret: its member name and nearest enclosing object. */
interface Holder {
  readonly key: string
  readonly record: ServedRecord
}

function holdersOf(root: unknown, secret: string): Holder[] {
  const out: Holder[] = []
  const stack: { node: unknown; key: string; record: ServedRecord | null }[] = [
    { node: root, key: '', record: null },
  ]
  for (let next = stack.pop(); next !== undefined; next = stack.pop()) {
    const { node, key, record } = next
    if (node === secret && record) out.push({ key, record })
    if (node === null || typeof node !== 'object') continue
    if (Array.isArray(node)) for (const child of node) stack.push({ node: child, key, record })
    else {
      const holder = { node, key, outer: record }
      for (const [k, child] of Object.entries(node))
        stack.push({ node: child, key: k, record: holder })
    }
  }
  return out
}

/** Own non-blank string / number members of a served object. */
const ownScalars = (node: object): string[] =>
  Object.values(node)
    .filter(v => typeof v === 'string' || typeof v === 'number')
    .map(String)
    .filter(v => v.trim() !== '')

/** Own scalar values of each served record holding both secrets, lower-cased. */
function sharedRecordValues(served: unknown, a: string, b: string): Set<string> {
  const other = new Set(holdersOf(served, b).map(h => h.record.node))
  const shared = holdersOf(served, a).filter(h => other.has(h.record.node))
  return new Set(shared.flatMap(h => ownScalars(h.record.node)).map(v => v.toLowerCase()))
}

/** What identifies a secret in the served tree: its nearest records' values and names, and those further out. */
function servedContext(holders: readonly Holder[], secrets: readonly string[]) {
  const labels = (r: ServedRecord): string[] => [
    r.key,
    ...ownScalars(r.node).filter(v => !secrets.includes(v)),
  ]
  const outer: string[] = []
  for (const h of holders)
    for (let r = h.record.outer; r !== null; r = r.outer) outer.push(...labels(r))
  return { inner: holders.flatMap(h => [h.key, ...labels(h.record)]), outer }
}

/**
 * A body number both legs name is no id of the leaked object. All must hold, else it counts as the actor's own object:
 *  - no served record holds both secrets (one object's two secrets);
 *  - wherever the served tree ties the number to the leaked secret, it ties it to the own secret as closely;
 *  - the leaked leg names a value of the leaked secret's record that neither the own leg nor the own record has: the
 *    foreign object itself, beside the shared number.
 */
function isSharedNumber(
  n: string,
  served: unknown,
  legs: { readonly leaked: RedemptionLeg; readonly own: RedemptionLeg },
  named: { readonly leaked: readonly string[]; readonly own: readonly string[] },
): boolean {
  // `served` is decoded: a numeral it cannot spell back (past 2^53, `2.0`) cannot be looked up in it.
  if (String(Number(n)) !== n) return false
  const secrets = [legs.leaked.secret, legs.own.secret]
  const holders = {
    leaked: holdersOf(served, legs.leaked.secret),
    own: holdersOf(served, legs.own.secret),
  }
  const ownRecords = new Set(holders.own.map(h => h.record.node))
  if (holders.leaked.some(h => ownRecords.has(h.record.node))) return false
  const leaked = servedContext(holders.leaked, secrets)
  const own = servedContext(holders.own, secrets)
  const ownInner = names(own.inner, n, true)
  if (names(leaked.inner, n, true) && !ownInner) return false
  if (names(leaked.outer, n, true) && !ownInner && !names(own.outer, n, true)) return false
  return holders.leaked
    .flatMap(h => ownScalars(h.record.node))
    .some(
      v =>
        !secrets.includes(v) &&
        names(named.leaked, v, true) &&
        !names(named.own, v, true) &&
        !names(own.inner, v, true),
    )
}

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
  const [leakedValues, ownValues] = [namedValues(leaked), namedValues(own)]
  if (addressed === null || leakedValues === null || ownValues === null) return true
  const [legs, named] = [
    { leaked, own },
    { leaked: leakedValues, own: ownValues },
  ]
  const ownNumber = (n: string): boolean =>
    names(leakedValues, n, true) &&
    !(names(ownValues, n, true) && isSharedNumber(n, served, legs, named))
  if (bodyLeaves(write).numerals.some(ownNumber)) return true
  const data = new Set(scalarLeaves(served).map(v => String(v).toLowerCase()))
  const shared = sharedRecordValues(served, leaked.secret, own.secret)
  // Both legs send the same non-credential headers, so a header never tells them apart; it can name a shared record.
  const carried = [...leakedValues, ...leaked.request.headerValues]
  return addressed.some(v => {
    const attested = data.has(v.toLowerCase())
    if (shared.has(v.toLowerCase()) && names(carried, v, true)) return true
    return names(leakedValues, v, attested) && !names(ownValues, v, attested)
  })
}

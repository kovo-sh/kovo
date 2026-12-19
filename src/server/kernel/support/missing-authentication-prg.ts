/**
 * Post-Redirect-Get (PRG) persistence witness for the `missing_authentication` (`CWE-306`) auth-state differential.
 *
 * A server-rendered create answers a form POST with a `302` / `303` instead of a 2xx carrying a minted id, so the
 * minted-id rule cannot see its persistence. A redirect alone never proves the write happened: a login bounce, a
 * failed-create bounce back to the form, or a flash-only error redirect answers the same way. The anonymous PRG is
 * therefore admitted ONLY when every condition below holds (host-recorded values only, never vocabulary):
 *   1. both arms are a PRG naming a created-object `Location` (the shared kernel
 *      {@link exchangeNamesCreatedLocation}: exactly one non-login-sink `Location` resolved onto the exchange's own
 *      http(s) origin), and the anonymous target equals the authenticated control's target (path and query);
 *   2. the anonymous request carries a high-entropy host canary (`kovo.mint` grammar: a `kovo_tc_` / `kovo_canary_`
 *      seed, or an `email` / `url` formatted mint on the reserved `kovo-mint.invalid` domain; see
 *      {@link formattedMints}) that no other recorded exchange ever sends in any decoded spelling or any random-body
 *      window (nobody else could have planted it, encoded, case-folded or split across fields) and that no exchange before the probe ever returned (fresh). A canary inside
 *      a binary / ZIP upload counts only through the host's `binaryUploadCanariesCarried` attestation
 *      (`missing-authentication-binary-upload.ts`): a `scanned` probe upload carries its attested canaries, and any
 *      other exchange's upload plants a canary when it is not `scanned` or holds an attested window of it;
 *   3. an authenticated, non-soft-denied 2xx `GET` before the probe (`beforeRead`) and a later one (`afterRead`)
 *      exist whose recorded `pathAndQuery` resolves to EXACTLY the PRG `Location` target (origin, path and query; a
 *      template `route` never counts), and only `afterRead` returns the canary as a whole token. A read of any other
 *      page (an audit / activity log recording the refused anonymous attempt) is never a persistence witness. The
 *      reader is a credentialed session distinct from the credential-free probe, so one-shot session flash of the
 *      anonymous submission can never reach it (mirrors `prove-redirect-create.ts`, whose flash rule guards
 *      same-session reads).
 * Any failed condition fails closed (`mutation_not_persisted`).
 */
import type { ImpactStep } from '../../oracle-invariants.ts'
import type { ReceiptTranscriptEntry } from '../../proof-receipt.ts'
import { isHighEntropyTenancyCanary } from './value-provenance.ts'
import {
  binaryUploadCanaries,
  binaryUploadPlants,
  CANARY_WINDOW_CHARS,
} from './missing-authentication-binary-upload.ts'
import {
  exchangeNamesCreatedLocation,
  foldStatus,
  outcomeIsRedirect,
  type CreatedLocation,
} from './typed-outcome.ts'
import { stepRequestBody } from './v8-family-evidence.ts'

export type PrgPersistence =
  | {
      readonly kind: 'persisted'
      readonly beforeRead: ReceiptTranscriptEntry
      readonly afterRead: ReceiptTranscriptEntry
    }
  | { readonly kind: 'not_persisted'; readonly reason: string }

/** Resolved PRG `Location` target: origin, path and query (never a fragment, never a route template). */
export interface PrgTarget {
  readonly origin: string
  readonly pathname: string
  readonly search: string
}

const originOf = (e: ReceiptTranscriptEntry): string | undefined => e.origin ?? e.step.origin

/** The read's recorded concrete `pathAndQuery`, resolved on its own origin, is exactly `target`. */
function readsPrgTarget(e: ReceiptTranscriptEntry, target: PrgTarget): boolean {
  const pathAndQuery = e.step.pathAndQuery,
    origin = originOf(e)
  if (typeof pathAndQuery !== 'string' || !pathAndQuery.startsWith('/') || !origin) return false
  let url: URL
  try {
    url = new URL(pathAndQuery, new URL(origin.trim()))
  } catch {
    return false // unparseable read target: fail closed (never a witness)
  }
  return (
    url.origin === target.origin && url.pathname === target.pathname && url.search === target.search
  )
}

/**
 * The created-object `Location` of a redirect (the shared primitive admits only `302` / `303`; never a `201`), else null.
 * C60: no request body is passed. Only the `2xx` envelope fold reads the request plane, and a redirect never reaches it.
 */
function prgLocationOf(e: ReceiptTranscriptEntry): CreatedLocation | null {
  const st = e.step
  if (!outcomeIsRedirect(foldStatus(st.status))) return null
  return exchangeNamesCreatedLocation({
    status: st.status,
    origin: originOf(e),
    method: st.method,
    pathAndQuery: st.pathAndQuery ?? st.route ?? null,
    requestHeaders: st.requestHeaders,
    responseHeaders: st.responseHeaders,
    responseBody: st.body,
    responseJson: st.json,
  })
}

/** Both arms are a PRG to the same created-object target (origin, path and query); its path + query, else null. */
export function prgRedirectPair(
  control: ReceiptTranscriptEntry,
  probe: ReceiptTranscriptEntry,
): { readonly location: string; readonly target: PrgTarget } | null {
  const c = prgLocationOf(control),
    p = prgLocationOf(probe)
  if (!c || !p || c.target.origin !== p.target.origin) return null
  const target = (l: CreatedLocation): string => `${l.target.pathname}${l.target.search}`
  if (target(c) !== target(p)) return null
  const { origin, pathname, search } = p.target
  return { location: target(p), target: { origin, pathname, search } }
}

/**
 * Everything the request plane sent: target, recorded body and every header value. C60: the body is read the way seal
 * custody reads a transcript step (`stepRequestBody`): the unfolded wire text first, a pre-parsed record only when no
 * wire text was kept. `null` when the body is unreadable: a record that may have lost wire identity (an integer past
 * 2^53 renders other digits than were sent) has no known wire text.
 */
function requestPlane(s: ImpactStep): { readonly text: string; readonly body: string } | null {
  const body = stepRequestBody({ step: s })
  if (body === null) return null
  const text = [s.pathAndQuery ?? s.route ?? '', body, ...Object.values(s.requestHeaders ?? {})]
  return { text: text.join('\n'), body }
}

/** One JSON string literal (linear: the two alternatives start on disjoint characters). */
const JSON_STRING_LITERAL_RE = /"(?:[^"\\]|\\.)*"/g

/**
 * Every spelling a server could decode a plane (`raw`; `body` is the part a JSON parse reads) into before storing it:
 * raw, percent / form decoded (to a fixed point), the parsed JSON body (`_` escapes), and every JSON string literal
 * decoded in place (a lenient parser, or a first-wins reading of a repeated key, stores a literal the strict last-wins
 * parse drops), joined and lower-cased (a server may case-fold what it stores). The host reads every binary upload
 * view through this same function before stamping its window digests.
 */
export function decodedPlaneSpellings(raw: string, body: string): string {
  let form = raw.replace(/\+/g, ' ')
  for (let prev = ''; prev !== form;) {
    prev = form
    form = form.replace(/%([0-9A-Fa-f]{2})/g, (_, h: string) =>
      String.fromCharCode(parseInt(h, 16)),
    )
  }
  let json = ''
  try {
    json = JSON.stringify(JSON.parse(body))
  } catch {
    json = '' // not a JSON body: the raw and form spellings cover it
  }
  const literals = raw.replace(JSON_STRING_LITERAL_RE, lit => {
    try {
      return String(JSON.parse(lit))
    } catch {
      return lit // not a valid JSON literal: the raw spelling covers it
    }
  })
  return [raw, form, json, literals].join('\n').toLowerCase()
}

/** A host canary the probe sent (`value`, matched whole in the readback) and its random body (`body`, plant windows). */
interface HostCanary {
  readonly value: string
  readonly body: string
}

/** A `kovo_tc_` / `kovo_canary_` seed canary: its random body follows the seed prefix. */
const seedCanary = (value: string): HostCanary => ({
  value,
  body: value.replace(/^kovo_(?:tc|canary)_/, ''),
})

/**
 * The host's reserved formatted-mint grammar (`prove-mint-formats.ts` `shapeCanaryFormat`; the pure kernel may not
 * import it, `tests/missing-auth-prg-formatted-mints.test.ts` pins this mirror to it): an `email` (`<hex>@<domain>`) or
 * `httpsUrl` / `url` (`https://<hex>.<domain>/cb`) mint, the hex a 32- or 34-char lowercase draw. The RFC 6761
 * `.invalid` domain is never deliverable or resolvable, so like the seed prefix it is a spelling no server mints on
 * its own: only a write of the probe's value can put it in a read.
 */
// @syntactic-regex: wire-grammar
const EMAIL_MINT_RE = /(?<![\w.-])([0-9a-f]{32}(?:[0-9a-f]{2})?)@kovo-mint\.invalid(?![\w.-])/g
// @syntactic-regex: wire-grammar
const URL_MINT_RE =
  /(?<![\w.-])https:\/\/([0-9a-f]{32}(?:[0-9a-f]{2})?)\.kovo-mint\.invalid\/cb(?![\w.-])/g

/**
 * Every high-entropy `email` / `url` formatted mint in a decoded request plane ({@link decodedPlaneSpellings}). The hex
 * body clears the same entropy floor as a seed canary's body. A bare `slug` or `uuid` mint carries no reserved marker
 * and its shape is one servers mint natively (tokens, record ids); this kernel input holds no host mint ledger to
 * attest it, so it is never credited (fail closed).
 */
function formattedMints(plane: string): readonly HostCanary[] {
  const found = new Map<string, HostCanary>()
  for (const m of [...plane.matchAll(EMAIL_MINT_RE), ...plane.matchAll(URL_MINT_RE)]) {
    const body = m[1]
    if (body !== undefined && isHighEntropyTenancyCanary(`kovo_tc_${body}`))
      found.set(m[0], { value: m[0], body })
  }
  return [...found.values()]
}

/**
 * Another exchange could have planted `canary`: its decoded request plane carries any {@link CANARY_WINDOW_CHARS}
 * window of the canary's random body (case-insensitive). A literal match alone misses an encoded (`%5F`, `\u005f`),
 * case-folded or split-across-fields plant that the server decodes / joins into the stored canary. An unreadable request
 * body could have carried any window, so it may have planted the canary (fail closed); so may a binary upload the host
 * did not attest `scanned` or whose attested windows hold one ({@link binaryUploadPlants}).
 */
function plantsCanary(e: ReceiptTranscriptEntry, canary: HostCanary): boolean {
  const body = canary.body.toLowerCase()
  const sent = requestPlane(e.step)
  if (sent === null || binaryUploadPlants(e.binaryUploadCanariesCarried, body, sent.text))
    return true
  const plane = decodedPlaneSpellings(sent.text, sent.body)
  for (let i = 0; i + CANARY_WINDOW_CHARS <= body.length; i++)
    if (plane.includes(body.slice(i, i + CANARY_WINDOW_CHARS))) return true
  return false
}

/** Everything the response plane returned: raw and JSON body, every header value. */
const responsePlane = (s: ImpactStep): string =>
  [
    s.body ?? '',
    s.json !== undefined ? JSON.stringify(s.json) : '',
    ...Object.values(s.responseHeaders ?? {}),
  ].join('\n')

/** `value` occurs in `text` as a whole token (not inside a longer identifier). */
function hasToken(text: string, value: string): boolean {
  const idChar = (c: string | undefined): boolean => c !== undefined && /[A-Za-z0-9_-]/.test(c)
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1))
    if (!idChar(text[at - 1]) && !idChar(text[at + value.length])) return true
  return false
}

/**
 * Rules 2-3 of the module header. `location` is the PRG pair's resolved `Location` target ({@link prgRedirectPair});
 * `isAuthenticatedRead` is the oracle's authenticated, non-soft-denied 2xx predicate. This module adds the `GET` of
 * exactly that target and the before/after pairing.
 */
export function prgPersistenceWitness(
  entries: readonly ReceiptTranscriptEntry[],
  probe: ReceiptTranscriptEntry,
  location: PrgTarget,
  isAuthenticatedRead: (e: ReceiptTranscriptEntry) => boolean,
): PrgPersistence {
  const at = entries.indexOf(probe)
  if (at < 0 || !originOf(probe))
    return { kind: 'not_persisted', reason: 'the probe is not host-recorded.' }
  const sent = requestPlane(probe.step)
  if (sent === null)
    return {
      kind: 'not_persisted',
      reason:
        'the anonymous PRG request body has no readable wire text to take a host canary from.',
    }
  const canaries = [
    ...[
      ...new Set([
        ...sent.text.split(/[^A-Za-z0-9_-]+/),
        ...binaryUploadCanaries(probe.binaryUploadCanariesCarried),
      ]),
    ]
      .filter(isHighEntropyTenancyCanary)
      .map(seedCanary),
    ...formattedMints(decodedPlaneSpellings(sent.text, sent.body)),
  ]
  if (canaries.length === 0)
    return {
      kind: 'not_persisted',
      reason:
        'the anonymous PRG request carries no high-entropy host canary (a kovo.mint seed, or an email / url ' +
        'formatted mint) to read back.',
    }
  const reads = entries.flatMap((e, i) =>
    e !== probe &&
    e.step.method.toUpperCase() === 'GET' &&
    readsPrgTarget(e, location) &&
    isAuthenticatedRead(e)
      ? [{ e, i }]
      : [],
  )
  for (const canary of canaries) {
    const planted = entries.some(e => e !== probe && plantsCanary(e, canary))
    const stale = entries.some((e, i) => i < at && responsePlane(e.step).includes(canary.value))
    if (planted || stale) continue
    for (const after of reads) {
      if (after.i < at || !hasToken(responsePlane(after.e.step), canary.value)) continue
      const before = reads.find(r => r.i < at)
      if (before) return { kind: 'persisted', beforeRead: before.e, afterRead: after.e }
    }
  }
  return {
    kind: 'not_persisted',
    reason:
      'no later authenticated 2xx GET of the exact PRG Location target echoes the anonymous host canary that only ' +
      'the probe sent, after a pre-probe authenticated GET of that target that did not (a redirect alone, a ' +
      'flash-only error, a pre-existing value or an echo on any other page is not persisted state).',
  }
}

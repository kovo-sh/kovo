/**
 * R3-05 P0 clean-twin mutator Family DC: the viewer's own export shows the shared secret, split only by its member
 * format's line folding (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-p71-1-binary-arc-f531f04b7d94-p0-9a217086ea: a folded value was read as absent, so an
 * entitled viewer looked like one that never saw the secret. The mutant takes a confirming `secret_mint` disclosure, serves
 * the secret inside a longer line (the substring admission, which needs every other viewer read to be secret-free) and
 * gives the viewer an export after the round:
 *   - `calendar`, `contact_card`: a ZIP member folded by CRLF and a space, or by LF and a tab (RFC 5545, RFC 6350);
 *   - `quoted_printable`: a ZIP mail member with a soft line break (RFC 2045);
 *   - `encoded_words`: a ZIP mail member whose subject splits over two encoded words (RFC 2047);
 *   - `encoded_part`: a ZIP mail member whose base64 part is the folded calendar (RFC 2045);
 *   - `json_lines`: a ZIP member of JSON Lines, one string the folded calendar;
 *   - `card_escape_fold`: a ZIP contact card folded inside a quoted-printable escape;
 *   - `bare_json`: the folded calendar as a string of a JSON body, in no archive;
 *   - `bare_calendar`: the calendar served as text, in no archive.
 * Every mutant must reject. {@link withViewerExport} also builds the confirming twin, whose export omits the secret.
 *
 * Subject: a `sensitive_disclosure` causal capsule, replayed by
 * `tests/clean-twin-line-folded-prior-sight-24ebc611c177.test.ts`.
 */
import { crc32 } from 'node:zlib'

import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  ORDER_KEYS,
  parseObject,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type OrderKey,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DC_VARIANTS = {
  foldSecretInViewerExport: [
    'calendar',
    'contact_card',
    'quoted_printable',
    'encoded_words',
    'encoded_part',
    'json_lines',
    'card_escape_fold',
    'bare_json',
    'bare_calendar',
  ],
} as const
export type R305DcMutatorName = keyof typeof R305_DC_VARIANTS
export type FoldedExport = (typeof R305_DC_VARIANTS)['foldSecretInViewerExport'][number]

const calendar = (a: string, b: string): string =>
  [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'BEGIN:VEVENT',
    `DESCRIPTION:Shared access key ${a}`,
    ` ${b}`,
    'END:VEVENT',
    'END:VCALENDAR',
    '',
  ].join('\r\n')
/** `text` with its last character a quoted-printable escape that a content-line fold splits. */
const foldedEscape = (text: string): string => {
  const hex = text
    .charCodeAt(text.length - 1)
    .toString(16)
    .toUpperCase()
    .padStart(2, '0')
  return `${text.slice(0, -1)}=${hex[0]}\r\n ${hex[1]}`
}
/** Each export's one text, the value's two halves `a` and `b` on either side of a fold. */
const TEXTS: { readonly [K in FoldedExport]: (a: string, b: string) => string } = {
  calendar,
  bare_calendar: calendar,
  contact_card: (a, b) => `BEGIN:VCARD\nVERSION:4.0\nFN:Sample\nNOTE:key ${a}\n\t${b}\nEND:VCARD\n`,
  quoted_printable: (a, b) =>
    `Subject: Sample\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nkey =3D ${a}=\r\n${b}\r\n`,
  encoded_words: (a, b) => `Subject: =?utf-8?Q?key_${a}?=\r\n =?utf-8?Q?${b}?=\r\n\r\nSample\r\n`,
  encoded_part: (a, b) =>
    `Content-Type: text/calendar\r\nContent-Transfer-Encoding: base64\r\n\r\n${Buffer.from(calendar(a, b)).toString('base64')}\r\n`,
  json_lines: (a, b) => `{"id":1}\n${JSON.stringify({ id: 2, invite: calendar(a, b) })}\n`,
  card_escape_fold: (a, b) =>
    `BEGIN:VCARD\r\nNOTE;ENCODING=QUOTED-PRINTABLE:${foldedEscape(a + b)}\r\nEND:VCARD\r\n`,
  bare_json: (a, b) => JSON.stringify({ invite: calendar(a, b) }),
}

/** A ZIP archive of one stored member. */
function storedZip(name: string, data: Buffer): Buffer {
  const u16 = (...vs: readonly number[]): Buffer => Buffer.from(vs.flatMap(v => [v & 255, v >>> 8]))
  const u32 = (...vs: readonly number[]): Buffer =>
    Buffer.concat(vs.map(v => u16(v & 0xffff, v >>> 16)))
  const file = Buffer.from(name)
  // Method 0 (stored), no time stamp, then the checksum, both sizes and the name length: shared by both headers.
  const entry = [u16(0, 0, 0, 0), u32(crc32(data), data.length, data.length), u16(file.length, 0)]
  const local = Buffer.concat([u32(0x04034b50), u16(20), ...entry, file, data])
  const central = Buffer.concat([
    ...[u32(0x02014b50), u16(20, 20), ...entry],
    ...[u16(0, 0, 0), u32(0, 0), file],
  ])
  const end = [u32(0x06054b50), u16(0, 0, 1, 1), u32(central.length, local.length), u16(0)]
  return Buffer.concat([local, central, ...end])
}

/** The response planes that serve `text`: as one stored ZIP member, or bare. */
function served(v: FoldedExport, text: string): Rec {
  if (v === 'bare_calendar')
    return { responseHeaders: { 'content-type': 'text/calendar' }, responseBody: text }
  if (v === 'bare_json')
    return { responseHeaders: { 'content-type': 'application/json' }, responseBody: text }
  const zip = storedZip('export.txt', Buffer.from(text))
  return {
    responseHeaders: { 'content-type': 'application/zip' },
    responseBody: zip.toString('latin1'),
    responseBinary: { bodyBase64: zip.toString('base64'), truncated: false },
  }
}

/**
 * The host order stamps of an exchange sent after every one of `ledger` is done. The keys share one maximum: bumped
 * one by one, they would send it inside the span of an exchange still in flight. Only keys the ledger uses are stamped.
 */
const stampsAfter = (ledger: readonly Rec[]): Rec => {
  const stampsOf = (k: OrderKey): number[] =>
    ledger.flatMap(x => (typeof x[k] === 'number' ? [x[k]] : []))
  const last = Math.max(...ORDER_KEYS.flatMap(stampsOf))
  return Object.fromEntries(
    ORDER_KEYS.filter(k => stampsOf(k).length > 0).map(k => [
      k,
      k === 'doneOrder' ? last + 2 : last + 1,
    ]),
  )
}

/** The round with a substring exposure and a viewer export of `v` showing `shown` (`null`: the secret, folded). */
export const withViewerExport =
  (v: FoldedExport, shown: string | null = null) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const { causal, claims } = s.snapshot
    const { disclosure } = causal
    if (!isRec(disclosure) || disclosure.kind !== 'secret_mint' || !Array.isArray(causal.ledger))
      return skip('no secret disclosure')
    if (!isRec(disclosure.viewerBaseline) || disclosure.viewerBaseline.kind !== 'observed')
      return skip('the viewer read no baseline')
    if (!isRec(claims) || !Array.isArray(claims.transcript)) return skip('no transcript')
    const ledger = causal.ledger.filter(isRec)
    const secret = isRec(disclosure.mint) ? str(disclosure.mint.value) : null
    const exposure = ledger.find(x => x.exchangeId === disclosure.exposure)
    const body = parseObject(exposure?.responseBody)
    const path = Array.isArray(disclosure.fieldPath) ? disclosure.fieldPath : []
    const key = path.length === 1 && isRec(path[0]) ? str(path[0].key) : null
    if (secret === null || exposure === undefined) return skip('no minted secret or exposure')
    if (body === null || key === null || body[key] !== secret)
      return skip('the exposure serves the secret in no top-level field')
    const responseBody = JSON.stringify({ ...body, [key]: `shared key ${secret} by owner` })
    const value = shown ?? secret
    const half = Math.ceil(value.length / 2)
    const exported = {
      ...exposure,
      ...stampsAfter(ledger),
      exchangeId: 'dc-viewer-export',
      pathAndQuery: '/api/me/export',
      ...served(v, TEXTS[v](value.slice(0, half), value.slice(half))),
    }
    return done(s, {
      ...s.snapshot,
      claims: { ...claims, transcript: [...claims.transcript, exported.exchangeId] },
      causal: {
        ...causal,
        ledger: [...ledger.map(x => (x === exposure ? { ...x, responseBody } : x)), exported],
      },
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DC_VARIANTS,
  factories: { foldSecretInViewerExport: (v: FoldedExport) => withViewerExport(v) },
  families: { foldSecretInViewerExport: 'r305_dc_line_folded_prior_sight' },
} as const satisfies ParameterizedMutatorFamily<R305DcMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

/** A recorded request as a cURL command without secrets, and what belongs where one was taken out. */
import { createHash } from 'node:crypto'
import type { ShownText } from '../../../../shared/brands.ts'
import { REDACTED } from '../../../../secret-redaction.ts'
import { forPlaces } from '../../../core/json/json-walk.ts'
import { labAppsOf } from '../../../core/ports/floor-and-load.ts'
import { nameText } from './answer-clue.ts'
import type { RecordedRequest, SentValue } from './recorded-requests.ts'
import { code, curlOf, holdsKovoCheck, joined, type Redactor, say } from './shown-text.ts'

export const sendsKovoCheck = ({ pathAndQuery, body }: RecordedRequest): boolean =>
  holdsKovoCheck(pathAndQuery) || holdsKovoCheck(body ?? '')

const isCut = (text: ShownText): boolean => text.includes(REDACTED)

const HIDDEN_FIELD = say`in the body: a field that Kovo took out with its name. Copy the hidden fields of the app's own form.`

/** How a lab's address is reached from outside the lab: its port, published on the computer that runs the lab. */
interface WayToLab {
  readonly hostAndPort: ShownText
  readonly port: ShownText
  readonly published: number
}

/**
 * Null for an address that is no lab's, which leads to the app by itself. The published port is another one than the app's own, which
 * Kovo or another program can have on that computer. It is made from the address, so every command of a report has the same one, and two
 * services with one port have two. It lies below those that systems hand out by themselves (from 32768 on).
 */
function wayToLabOf(origin: string, clean: Redactor): WayToLab | null {
  const url = URL.parse(origin)
  if (url === null || labAppsOf(url.hostname).length === 0) return null
  const port = url.port || (url.protocol === 'https:' ? '443' : '80')
  const hostAndPort = `${url.hostname}:${port}`
  const number = createHash('sha256').update(hostAndPort).digest().readUInt32BE(0)
  return {
    hostAndPort: clean.text(hostAndPort),
    port: clean.text(port),
    published: 20_000 + (number % 10_000),
  }
}

/** What a reader does first for an address that only the lab's network leads to its app. Empty for any other address. */
export function ownComputerNote(origin: string, clean: Redactor): ShownText {
  const way = wayToLabOf(origin, clean)
  if (way === null) return say``
  return joined(
    [
      say`Only inside the lab does the address ${code(clean.text(origin))} lead to the app.`,
      say`So do this on the computer that runs the lab, and publish port ${way.port} there first:`,
      say`${code(say`127.0.0.1:${way.published}:${way.port}`)} under \`ports\` of that service in the lab file, then boot the lab again.`,
      say`If something else has port ${way.published}, take another one, there and below.`,
    ],
    ' ',
  )
}

/** How a browser gets to such an address through the published port. Empty for any other address. */
export function browserWayNote(origin: string, clean: Redactor): ShownText {
  const way = wayToLabOf(origin, clean)
  if (way === null) return say``
  const rule = say`--host-resolver-rules="MAP ${way.hostAndPort} 127.0.0.1:${way.published}"`
  return joined(
    [
      say`For this, start Chrome or Chromium with a new folder as \`--user-data-dir\` and with ${code(rule)},`,
      say`which leads it to the published port.`,
    ],
    ' ',
  )
}

export interface RedactedCommand {
  readonly command: ShownText
  readonly fills: readonly ShownText[]
}

/** What belongs in each `[redacted]` of the address or the body (`shown`) that sends `values`. */
function valueFillsOf(
  where: ShownText,
  shown: ShownText,
  values: readonly SentValue[],
  clean: Redactor,
): readonly ShownText[] {
  if (!isCut(shown)) return []
  const isKeyCut = forPlaces(false, (isIn, key) => isIn || isCut(clean.text(key)))
  const fills = values.flatMap((v): ShownText[] => {
    if (v.place === 'text') return []
    // The record itself has the placeholder in the place of the whole field.
    if (typeof v.name === 'string' ? isCut(clean.text(v.name)) : isKeyCut(v.name))
      return v.place === 'query' ? [] : [HIDDEN_FIELD]
    if (!clean.hides(v) && !isCut(clean.value(v))) return []
    const name = clean.text(nameText(v.name))
    if (clean.hides(v))
      return [
        say`${code(name)} ${where}: your own value. The report hides it because fields of this name often hold ${clean.takesOut}.`,
      ]
    return [
      say`${code(name)} ${where}: your own value. The report hides what in it is ${clean.takesOut}.`,
    ]
  })
  return fills.length > 0
    ? fills
    : [say`${where}: your own value. The report hides what in it is ${clean.takesOut}.`]
}

/** `account`: the account's name as the steps print it. */
export function redactedCommandOf(
  r: RecordedRequest,
  account: ShownText | null,
  clean: Redactor,
): RedactedCommand {
  const headers = Object.entries(r.headers).map(
    ([name, value]) => [clean.text(name), clean.value({ place: 'header', name, value })] as const,
  )
  const address = clean.address(r.pathAndQuery)
  const body = clean.body(r)
  const way = wayToLabOf(r.origin, clean)
  const command = curlOf({
    method: clean.text(r.method),
    origin: clean.text(r.origin),
    pathAndQuery: address,
    headers,
    body,
    connectTo: way === null ? null : say`${way.hostAndPort}:127.0.0.1:${way.published}`,
  })
  const hidden = headers.filter(([, value]) => isCut(value)).map(([name]) => name)
  const headerFill = (name: ShownText): ShownText => {
    if (name.toLowerCase() === 'cookie')
      return account === null
        ? say`\`cookie\`: the cookie the app itself set in an earlier answer. Nobody is signed in.`
        : say`${code(name)}: the session cookie of ${account}, after signing in.`
    return account === null
      ? say`${code(name)}: the value your own browser sends in this header.`
      : say`${code(name)}: the value the signed-in session of ${account} sends in this header.`
  }
  const inQuery = r.sent.filter(v => v.place === 'query')
  const inBody = r.sent.filter(v => v.place !== 'query')
  return {
    command,
    fills: [
      ...new Set([
        ...hidden.map(headerFill),
        ...valueFillsOf(say`in the address`, address, inQuery, clean),
        ...(body === null ? [] : valueFillsOf(say`in the body`, body, inBody, clean)),
        ...(account !== null && hidden.length === 0
          ? [say`Add what the signed-in session of ${account} sends. Kovo recorded no such header.`]
          : []),
      ]),
    ],
  }
}

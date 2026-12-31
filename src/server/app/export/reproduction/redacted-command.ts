/** A recorded request as a cURL command without secrets, and what belongs where one was taken out. */
import type { ShownText } from '../../../../shared/brands.ts'
import { REDACTED } from '../../../../secret-redaction.ts'
import { forPlaces } from '../../../core/json/json-walk.ts'
import { secureLabAppOf } from '../../../core/ports/floor-and-load.ts'
import { nameText } from './answer-clue.ts'
import type { RecordedRequest, SentValue } from './recorded-requests.ts'
import { code, curlOf, holdsKovoCheck, joined, type Redactor, say } from './shown-text.ts'

export const sendsKovoCheck = ({ pathAndQuery, body }: RecordedRequest): boolean =>
  holdsKovoCheck(pathAndQuery) || holdsKovoCheck(body ?? '')

const isCut = (text: ShownText): boolean => text.includes(REDACTED)

const HIDDEN_FIELD = say`in the body: a field that Kovo took out with its name. Copy the hidden fields of the app's own form.`

/**
 * What a reader has to know of an address that only the lab's network leads to its app: at a lab's secure name, every other
 * program asks the reader's own computer. Empty for any other address, which leads to the app or nowhere.
 */
export function ownComputerNote(origin: string, clean: Redactor): ShownText {
  const url = URL.parse(origin)
  if (url === null || secureLabAppOf(url.hostname) === null) return say``
  const port = clean.text(url.port || '80')
  const published = code(say`127.0.0.1:${port}:${port}`)
  return joined(
    [
      say`The address ${code(clean.text(origin))} leads to your own computer, with \`curl\` always.`,
      say`So do this on the computer that runs the lab, and publish port ${port} there first:`,
      say`${published} under \`ports\` of that service in the lab file.`,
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
  const command = curlOf({
    method: clean.text(r.method),
    origin: clean.text(r.origin),
    pathAndQuery: address,
    headers,
    body,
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

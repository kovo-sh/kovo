/** A recorded request as a cURL command without secrets, and what belongs where one was taken out. */
import { redactHeaders } from '../../../redact.ts'
import type { NamedSecret } from '../../../redact.ts'
import { redact } from '../../../redact.ts'
import { REDACTED, redactCredentialText } from '../../../../secret-redaction.ts'
import { formatExchangeAsCurl } from '../../../../shared/curl-parser.ts'
import type { RecordedRequest } from './recorded-requests.ts'

/** The check only Kovo's own browser has. A normal browser shows the same script run as an alert box. */
const ATTESTED_CALL = '__kovoAttestExecution'

/** Everything that stands for a taken-out secret: `[redacted]`, `[redacted:model-key]`, `[persona:alice:secret]`. */
// @syntactic-regex: redaction `[redacted:<kind>]` / `[persona:<handle>:secret]` — the host's own placeholders, never target text
const PLACEHOLDER = /\[(?:redacted|persona)(?::[^\]\n]*)?\]/g

/** Makes a text safe to show: every secret of the run and every credential-shaped value reads `[redacted]`. */
export type Redactor = (text: string) => string

export const redactorOf =
  (secrets: readonly NamedSecret[]): Redactor =>
  text =>
    redactCredentialText(redact(text, secrets)).replace(PLACEHOLDER, REDACTED)

export const holdsKovoCheck = (text: string): boolean => text.includes(ATTESTED_CALL)

export const sendsKovoCheck = ({ pathAndQuery, body }: RecordedRequest): boolean =>
  holdsKovoCheck(pathAndQuery) || holdsKovoCheck(body ?? '')

/** The same script as a normal browser can run it. */
export const inNormalBrowser = (text: string): string => text.replaceAll(ATTESTED_CALL, 'alert')

// @syntactic-regex: rfc RFC 8259 §4 — an object member name and the opening quote of its string value
const JSON_MEMBER = /"([^"]+)"\s*:\s*"$/

/** The names in front of each `[redacted]` of a query or body: `name=[redacted]` or `"name":"[redacted]"`. */
function redactedNamesOf(text: string): readonly (string | null)[] {
  return text
    .split(REDACTED)
    .slice(0, -1)
    .map(before => {
      const pair = before.slice(Math.max(before.lastIndexOf('&'), before.lastIndexOf('?')) + 1)
      if (pair.endsWith('=')) return pair.slice(0, -1)
      return JSON_MEMBER.exec(before)?.[1] ?? null
    })
}

const HIDDEN_FIELD =
  "in the body: a field that Kovo took out with its name. Copy the hidden fields of the app's own form."

export interface RedactedCommand {
  readonly command: string
  readonly fills: readonly string[]
}

/** `account`: the account's name as the steps print it. */
export function redactedCommandOf(
  r: RecordedRequest,
  account: string | null,
  clean: Redactor,
  secrets: readonly NamedSecret[],
): RedactedCommand {
  const headers = Object.entries(redactHeaders({ ...r.headers }, [...secrets])).map(
    ([name, value]) => [name, clean(value)] as const,
  )
  const address = clean(inNormalBrowser(r.pathAndQuery))
  const body = r.body === null ? null : clean(inNormalBrowser(r.body))
  const command = formatExchangeAsCurl({
    method: r.method,
    origin: r.origin,
    pathAndQuery: address,
    reqHeaders: Object.fromEntries(headers),
    body,
  })
  const hidden = headers.filter(([, value]) => value.includes(REDACTED)).map(([name]) => name)
  const headerFill = (name: string): string => {
    if (name.toLowerCase() === 'cookie')
      return account === null
        ? '`cookie`: the cookie the app itself set in an earlier answer. Nobody is signed in.'
        : `\`${name}\`: the session cookie of ${account}, after signing in.`
    return account === null
      ? `\`${name}\`: the value your own browser sends in this header.`
      : `\`${name}\`: the value the signed-in session of ${account} sends in this header.`
  }
  const valueFill = (where: string, name: string | null): string =>
    name === null
      ? HIDDEN_FIELD
      : `\`${name}\` ${where}: your own value. The report hides it because fields of this name often hold a secret.`
  return {
    command,
    fills: [
      ...new Set([
        ...hidden.map(headerFill),
        ...redactedNamesOf(address).map(name => valueFill('in the address', name)),
        ...redactedNamesOf(body ?? '').map(name => valueFill('in the body', name)),
        ...(account !== null && hidden.length === 0
          ? [`Add what the signed-in session of ${account} sends. Kovo recorded no such header.`]
          : []),
      ]),
    ],
  }
}

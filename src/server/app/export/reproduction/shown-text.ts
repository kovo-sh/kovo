/**
 * The one way a value of the run's evidence gets into a text that tells how to repeat a finding. `redactorOf` knows the whole
 * policy of the run and is asked with the value's name and place; the sentences are then put together from `ShownText` only.
 */
import type { ShownText } from '../../../../shared/brands.ts'
import { formatExchangeAsCurl } from '../../../../shared/curl-parser.ts'
import {
  isCredentialFieldName,
  REDACTED,
  redactCredentialText,
  redactSecretQueryParams,
} from '../../../../secret-redaction.ts'
import { forPlaces, jsonText } from '../../../core/json/json-walk.ts'
import {
  decodeUrlValue,
  encodeAroundPlaceholders,
  redactExportJson,
} from '../../../core/redact/redact-export.ts'
import { rebuildJson } from '../../../core/redact/redact-heuristic.ts'
import {
  redactExactValues,
  redactExportText,
  redactHeaders,
  type RedactionPolicy,
} from '../../../redact.ts'
import { type AnswerValue, holdsValue } from './answer-clue.ts'
import { bodyOf, type RecordedRequest, type SentValue } from './recorded-requests.ts'

/** The check only Kovo's own browser has. A normal browser shows the same script run as an alert box. */
const ATTESTED_CALL = '__kovoAttestExecution'

export const holdsKovoCheck = (text: string): boolean => text.includes(ATTESTED_CALL)

/** The same script as a normal browser can run it. */
const inNormalBrowser = (text: string): string => text.replaceAll(ATTESTED_CALL, 'alert')

/** Everything that stands for a taken-out value: `[redacted]`, `[redacted:model-key]`, `[persona:alice:secret]`, `[pii:email]`. */
// @syntactic-regex: redaction `[redacted:<kind>]` / `[persona:<handle>:secret]` / `[pii:<kind>]` — the host's own placeholders
const PLACEHOLDER = /\[(?:redacted|persona|pii)(?::[^\]\n]*)?\]/g

// @syntactic-regex: rfc RFC 3986 §3 — the delimiters around the path, query pairs and fragment of an address
const ADDRESS_PARTS = /([?&#])/

/** JSON's own words are never a secret, whatever their name (`"password_set": true`). */
const isJsonWord = (value: string): boolean =>
  value === 'true' || value === 'false' || value === 'null'

/** `work` done once for each text: a nested document has the same few keys at every level. */
function remembered<T>(work: (text: string) => T): (text: string) => T {
  const done = new Map<string, T>()
  return text => {
    if (!done.has(text)) done.set(text, work(text))
    return done.get(text)!
  }
}

// @syntactic-regex: wire-grammar form field nesting `user[password]` and JSON paths `user.password` — splits, never matches words
const NAME_PARTS = /[.[\]]+/

// --- Putting texts together -----------------------------------------------------------------------

/** A sentence: fixed words around values that were redacted. */
export const say = (
  words: TemplateStringsArray,
  ...values: readonly (ShownText | number)[]
): ShownText => String.raw({ raw: words }, ...values) as ShownText

export const joined = (
  parts: readonly ShownText[],
  separator: ' ' | ', ' | ', and with ' | '\n' | '\n\n',
): ShownText => parts.filter(part => part !== '').join(separator) as ShownText

/** Markdown code. A line break or a backtick inside would end it. */
export const code = (text: ShownText): ShownText =>
  `\`${text.replace(/\s+/g, ' ').replaceAll('`', "'")}\`` as ShownText

export const HIDDEN = say`[redacted]`

export interface ShownRequest {
  readonly method: ShownText
  readonly origin: ShownText
  readonly pathAndQuery: ShownText
  readonly headers: readonly (readonly [name: ShownText, value: ShownText])[]
  readonly body: ShownText | null
  /** Where the connection goes when the address itself does not lead there. */
  readonly connectTo: ShownText | null
}

export const curlOf = ({ headers, ...request }: ShownRequest): ShownText =>
  formatExchangeAsCurl({ ...request, reqHeaders: Object.fromEntries(headers) }) as ShownText

// --- Redacting ------------------------------------------------------------------------------------

export interface Redactor {
  /** What the policy takes out, in words. */
  readonly takesOut: ShownText
  /** Whether a value is hidden for its name, whatever it says. */
  readonly hides: (value: SentValue) => boolean
  /** A text without a name: a title, a path, the name of a value. */
  readonly text: (text: string) => ShownText
  readonly value: (value: SentValue) => ShownText
  readonly answer: (value: AnswerValue) => ShownText
  /** An address or a path, with its query. */
  readonly address: (address: string) => ShownText
  readonly body: (request: RecordedRequest) => ShownText | null
  /** The same redactor for steps that send `requests`: what is hidden in one of them is hidden wherever it comes back. */
  readonly knowing: (requests: readonly RecordedRequest[]) => Redactor
}

export function redactorOf(
  policy: RedactionPolicy,
  secretValues: readonly string[] = [],
): Redactor {
  const secretsSent = secretValues.map(value => ({ value, placeholder: REDACTED }))

  const clean = (text: string): string =>
    redactCredentialText(redactExportText(inNormalBrowser(text), policy)).replace(
      PLACEHOLDER,
      REDACTED,
    )

  const isSecretName = remembered(
    (part: string): boolean =>
      isCredentialFieldName(part) ||
      Object.values(redactExportJson({ [part]: 'v' }, policy, null))[0] !== 'v',
  )
  const partsOf = (name: string): string[] => name.split(NAME_PARTS).filter(Boolean)
  const isInSecret = forPlaces(false, (isIn, key) => isIn || partsOf(key).some(isSecretName))

  const hides = ({ place, name, value }: SentValue): boolean => {
    if (value === '') return false
    if (typeof name !== 'string') return !isJsonWord(value) && isInSecret(name)
    if (place === 'header' && redactHeaders({ [name]: value })[name] === value) {
      // The public marker Kovo sends as a wrong credential is no secret.
      if (redactHeaders({ [name]: 'v' })[name] !== 'v') return false
    }
    // `user[password]` and `user.password` hold a password as `password` does.
    const parts = place === 'header' ? [name] : partsOf(name)
    if (place === 'query' || place === 'form')
      if (parts.some(part => redactSecretQueryParams(`?${part}=v`).endsWith(REDACTED))) return true
    return !isJsonWord(value) && parts.some(isSecretName)
  }

  const known = (text: string): string => redactExactValues(text, secretsSent)
  const shownValue = (v: SentValue): string => (hides(v) ? REDACTED : clean(known(v.value)))

  /** `name=value` of a query or a form, exactly as it was sent unless something in it is hidden. */
  const pair = (raw: string, place: 'query' | 'form'): string => {
    const at = raw.indexOf('=')
    if (at < 0) return known(raw)
    const value = decodeUrlValue(raw.slice(at + 1))
    const shown = shownValue({ place, name: decodeUrlValue(raw.slice(0, at)), value })
    return shown === value ? raw : `${raw.slice(0, at)}=${encodeAroundPlaceholders(shown)}`
  }

  const addressOf = (address: string): string => {
    const [path = '', ...rest] = inNormalBrowser(address).split(ADDRESS_PARTS)
    const pairs = rest.map((part, i) => (i % 2 === 0 ? part : pair(part, 'query')))
    return clean([path.split('/').map(known).join('/'), ...pairs].join(''))
  }

  const jsonOf = (document: unknown): unknown =>
    rebuildJson(document, {
      key: remembered(clean),
      leaf: (value, name) => {
        const text = String(value)
        const shown = shownValue({ place: 'json', name, value: text })
        return shown === text ? value : shown
      },
      entry: () => 'walk',
    })

  const bodyText = (raw: string, request: RecordedRequest): string => {
    const body = bodyOf(request.headers, raw)
    switch (body.kind) {
      case 'form':
        return raw
          .split('&')
          .map(part => pair(part, 'form'))
          .join('&')
      case 'multipart': {
        let [out, rest] = ['', raw]
        for (const { name, headerSeparator, rawBody } of body.parts) {
          const start = `${headerSeparator}${rawBody}`
          const at = rest.indexOf(start)
          if (name === null || at < 0) continue
          const shown = shownValue({ place: 'form', name, value: rawBody })
          out += `${rest.slice(0, at)}${headerSeparator}${shown}`
          rest = rest.slice(at + start.length)
        }
        return out + rest
      }
      case 'json': {
        const shown = jsonText(jsonOf(body.document))
        return shown === jsonText(body.document) ? raw : shown
      }
      case 'text':
        return known(raw)
    }
  }

  return {
    takesOut: policy.zdr ? say`a secret or personal data` : say`a secret`,
    hides,
    text: text => clean(text) as ShownText,
    value: value => shownValue(value) as ShownText,
    answer: ({ value, places }) => {
      if (places.some(name => hides({ place: 'json', name, value }))) return HIDDEN
      // An answer that gives back even a short hidden value would tell it: the clue names where it was sent.
      const without = secretValues
        .filter(secret => holdsValue(value, secret))
        .reduce((text, secret) => text.replaceAll(secret, REDACTED), value)
      return clean(known(without)) as ShownText
    },
    address: address => addressOf(address) as ShownText,
    body: request =>
      request.body === null
        ? null
        : (clean(bodyText(inNormalBrowser(request.body), request)) as ShownText),
    knowing: requests => {
      const hidden = requests.flatMap(r => r.sent).filter(v => hides(v) && !isJsonWord(v.value))
      const values = new Set([...secretValues, ...hidden.map(v => v.value)])
      return redactorOf(
        policy,
        [...values].toSorted((a, b) => b.length - a.length),
      )
    },
  }
}

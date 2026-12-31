/**
 * The labels the free-text scrub cuts out of a recorded text together with the token they label (`token=<value>`,
 * `Bearer <value>`). A bare placeholder equals nothing, so the capsule seal reads each such token as a credential of its
 * own: it then carries one fingerprint wherever the capsule spells it, and an answer that showed it still compares with the
 * request that presents it. A value this reading does not see keeps its placeholder. Pure, zero I/O.
 */
import {
  isCredentialFieldName,
  isSensitiveHttpHeaderName,
  isTokenShaped,
} from '../../../secret-redaction.ts'
import { isSensitiveCredentialKey } from '../../redact.ts'

/** `name=`, `Name: ` or `"name": "`, each with an optional auth scheme, or an auth scheme alone; and nothing else. */
const BARE_LABEL_RE =
  // @syntactic-regex: redaction the scrub's own `name=value` / `Name: value` / RFC 9110 auth-scheme framing
  /^["']?(?:([A-Za-z][\w-]*)["']?\s*[:=]\s*(?:(?:Bearer|Basic|Token)[ \t]+)?|(?:Bearer|Basic|Token)[ \t]+)["']?$/i
/** The same label with the whole token behind it. An escape after the token is another spelling, so none is read there. */
const LABELLED_TOKEN_RE =
  // @syntactic-regex: rfc RFC 6750 §2.1 `b64token` behind `BARE_LABEL_RE`
  /(?<![\w-])(?:([A-Za-z][\w-]*)["']?\s*[:=]\s*(?:(?:Bearer|Basic|Token)[ \t]+)?|(?:Bearer|Basic|Token)[ \t]+)["']?([\w.~+/-]+=*)(?![\w.~+/=%\\-])/gi

/** A label with no name is an auth scheme; a name counts only when it names a credential. */
const isCredentialLabel = (name: string | undefined): boolean =>
  name === undefined ||
  isSensitiveCredentialKey(name) ||
  isCredentialFieldName(name) ||
  isSensitiveHttpHeaderName(name)

/** A scrubbed run that holds no value: a label alone, or the quote that closes one. The seal beside it is the value. */
export function isBareLabel(run: string): boolean {
  if (run === '"' || run === "'") return true
  // @syntactic-regex: redaction `BARE_LABEL_RE`
  const label = BARE_LABEL_RE.exec(run)
  return label !== null && isCredentialLabel(label[1])
}

/** `token` without the full stops of the sentence it ends. */
function withoutStops(token: string): string {
  let end = token.length
  while (token[end - 1] === '.') end -= 1
  return token.slice(0, end)
}

/** Every token-shaped value `text` spells behind a credential label. */
export const labelledTokensOf = (text: string): readonly string[] =>
  // @syntactic-regex: redaction `LABELLED_TOKEN_RE`
  [...text.matchAll(LABELLED_TOKEN_RE)].flatMap(([, name, token = '']) => {
    const value = withoutStops(token)
    return isCredentialLabel(name) && isTokenShaped(value) ? [value] : []
  })

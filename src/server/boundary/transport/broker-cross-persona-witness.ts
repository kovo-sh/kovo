/**
 * Cross-persona disclosure witness for the broker's redacted response body.
 *
 * `redact()` maps a Persona Vault needle to its vault-minted `[persona:<handle>:secret]` marker, but the heuristic
 * key/value pass then overwrites any value under a credential-named JSON key with a bare `[redacted]`. When the viewing
 * principal's response carries ANOTHER persona's vault credential, that erases the only safe witness that host
 * readers (`deRedactIdentityValue`, `assessReadDisclosure`) and the LLM use to tell a foreign disclosure apart from
 * the viewer's own echoed credential.
 *
 * This restores exactly those leaves to their vault marker: a JSON scalar whose raw value equals, in full, a needle
 * the vault minted for a persona other than the viewer, and that the heuristic turned into `[redacted]`. Ownership
 * comes from the grant's persona handles and the vault's own placeholder (exact string equality, never value text).
 * Raw secret bytes never leave: only the vault placeholder (already disjoint from every needle) is written, and any
 * structural drift between the raw and redacted documents (non-JSON, truncation, a redacted key) leaves the redacted
 * body untouched (fail closed).
 */
import { type NamedSecret, redactClipped } from '../../redact.ts'

const HEURISTIC_PLACEHOLDER_TOKEN = '"[redacted]"'

interface ScalarToken {
  readonly path: string
  readonly start: number
  readonly end: number
}

type Frame =
  | { kind: 'object'; key: string | null; expectKey: boolean }
  | { kind: 'array'; index: number }

const framePath = (stack: readonly Frame[]): string =>
  JSON.stringify(stack.map(f => (f.kind === 'object' ? `.${f.key ?? ''}` : `#${f.index}`)))

function stringEnd(text: string, open: number): number {
  let at = open + 1
  while (at < text.length && text[at] !== '"') at += text[at] === '\\' ? 2 : 1
  return at + 1
}

/** Every scalar (value) token of a JSON document in document order with its container path; null when not JSON. */
function scalarTokens(text: string): ScalarToken[] | null {
  try {
    JSON.parse(text)
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
  const out: ScalarToken[] = []
  const stack: Frame[] = []
  for (let at = 0; at < text.length;) {
    const c = text[at]!
    const top = stack.at(-1)
    if (c === '{' || c === '[') {
      stack.push(
        c === '{' ? { kind: 'object', key: null, expectKey: true } : { kind: 'array', index: 0 },
      )
      at++
    } else if (c === '}' || c === ']') {
      stack.pop()
      at++
    } else if (c === ',') {
      if (top?.kind === 'object') top.expectKey = true
      else if (top?.kind === 'array') top.index++
      at++
    } else if (c === ':' || c === ' ' || c === '\t' || c === '\n' || c === '\r') {
      at++
    } else if (c === '"') {
      const end = stringEnd(text, at)
      if (top?.kind === 'object' && top.expectKey) {
        top.key = JSON.parse(text.slice(at, end)) as string
        top.expectKey = false
      } else out.push({ path: framePath(stack), start: at, end })
      at = end
    } else {
      let end = at
      while (end < text.length && !',]} \t\n\r'.includes(text[end]!)) end++
      out.push({ path: framePath(stack), start: at, end })
      at = end
    }
  }
  return out
}

/**
 * Redact `rawBody` for logs / LLM output and keep a foreign persona's vault marker where the heuristic pass erased it.
 * `ownHandle` is the persona the exchange was sent as (null for an anonymous exchange: every persona is foreign).
 * `clipped`: the body was cut at the response cap before redaction, so a secret straddling the cap is masked whole.
 */
export function redactWithCrossPersonaWitness(
  rawBody: string,
  secrets: readonly NamedSecret[],
  personas: { readonly handles: Iterable<string>; readonly ownHandle: string | null },
  clipped: boolean,
): string {
  const safeBody = redactClipped(rawBody, secrets, clipped)
  const markers = new Map<string, string>()
  const placeholders = new Set<string>()
  for (const handle of personas.handles)
    if (handle !== personas.ownHandle) placeholders.add(`[persona:${handle}:secret]`)
  for (const s of secrets)
    if (placeholders.has(s.placeholder) && rawBody.includes(s.value))
      markers.set(s.value, s.placeholder)
  if (markers.size === 0 || !safeBody.includes(HEURISTIC_PLACEHOLDER_TOKEN)) return safeBody
  // The vault keeps placeholders disjoint from every needle; re-check so a marker can never carry secret bytes.
  for (const marker of new Set(markers.values()))
    if (secrets.some(s => s.value.length > 0 && marker.includes(s.value))) return safeBody
  const raw = scalarTokens(rawBody)
  const safe = scalarTokens(safeBody)
  if (!raw || !safe || raw.length !== safe.length || raw.some((t, i) => t.path !== safe[i]!.path))
    return safeBody
  const parts: string[] = []
  let cursor = 0
  for (let i = 0; i < raw.length; i++) {
    const r = raw[i]!
    const t = safe[i]!
    if (safeBody.slice(t.start, t.end) !== HEURISTIC_PLACEHOLDER_TOKEN || rawBody[r.start] !== '"')
      continue
    const marker = markers.get(JSON.parse(rawBody.slice(r.start, r.end)) as string)
    if (marker === undefined) continue
    parts.push(safeBody.slice(cursor, t.start), JSON.stringify(marker))
    cursor = t.end
  }
  if (parts.length === 0) return safeBody
  parts.push(safeBody.slice(cursor))
  return parts.join('')
}

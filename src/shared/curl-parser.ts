/**
 * Browser-safe cURL *egress* helpers (Copy-as-cURL formatting + POSIX quoting). The single cURL *ingest*
 * parser lives in `src/shared/curl-parse.ts`.
 */
import { httpMethods } from '../domain.ts'
import type { HttpMethod } from '../domain.ts'
import { redactSecretQueryParams } from '../secret-redaction.ts'

const ALLOWED_HTTP_METHODS = new Set<string>(httpMethods)

/**
 * Validate and normalize an HTTP method strictly against the authoritative `HttpMethod` enum.
 * Any unrecognized, empty, or metacharacter-bearing method defaults safely to `'GET'`.
 */
export function normalizeCurlHttpMethod(method: string | undefined | null): HttpMethod {
  const normalized = typeof method === 'string' ? method.trim().toUpperCase() : ''
  return ALLOWED_HTTP_METHODS.has(normalized) ? (normalized as HttpMethod) : 'GET'
}

/**
 * Authoritative POSIX sh single-quote escaper (browser-safe, zero `node:*` dependencies).
 *
 * Strips NUL bytes (which cannot appear in POSIX argv C strings), wraps the value in single
 * quotes, and replaces embedded single quotes `'` with `'\''`. Inside POSIX single quotes every
 * other character (`$`, `` ` ``, `"`, `\`, `;`, `|`, `&`, spaces, newlines, globs) is literal
 * and cannot trigger expansion, substitution, or word splitting.
 */
export function quotePosixShellArg(value: string): string {
  const safe = String(value).replace(/\0/g, '')
  return `'${safe.replace(/'/g, "'\\''")}'`
}

export interface FormatCurlExchangeInput {
  method: string
  origin: string
  pathAndQuery: string
  reqHeaders?: Record<string, string>
  personaHandle?: string | null
  body?: string | null
  /** `host:port:address:port` for `--connect-to`: where the connection goes, while the request keeps its own address. */
  connectTo?: string | null
}

/**
 * Formats a broker exchange as a sanitized, copy-ready POSIX cURL command.
 * Every dynamic argument (validated HTTP method, URL, `--connect-to`, every `-H` header, persona placeholder,
 * and optional `--data-raw` body) is quoted with `quotePosixShellArg` (zero double quotes,
 * zero raw shell interpolation).
 */
export function formatExchangeAsCurl(ex: FormatCurlExchangeInput): string {
  const method = normalizeCurlHttpMethod(ex.method)
  // Clipboard is an external surface: stored exchanges keep signed-URL params verbatim (the `signed_url_mint` oracle reads
  // them), so scrub signature / credential / token query params here before the command can leave Kovo.
  const url = `${ex.origin}${redactSecretQueryParams(ex.pathAndQuery)}`
  const lines = [`curl -i -X ${quotePosixShellArg(method)} ${quotePosixShellArg(url)}`]
  if (ex.connectTo) lines.push(`  --connect-to ${quotePosixShellArg(ex.connectTo)}`)
  const entries = Object.entries(ex.reqHeaders ?? {})
  for (const [key, value] of entries) {
    if (key.toLowerCase() === 'host') continue
    lines.push(`  -H ${quotePosixShellArg(`${key}: ${String(value)}`)}`)
  }
  if (ex.personaHandle && !entries.some(([k]) => /^(cookie|authorization)$/i.test(k))) {
    lines.push(`  -H ${quotePosixShellArg(`Cookie: [persona:${ex.personaHandle}:secret]`)}`)
  }
  if (typeof ex.body === 'string' && ex.body.length > 0) {
    lines.push(`  --data-raw ${quotePosixShellArg(ex.body)}`)
  }
  return lines.join(' \\\n')
}

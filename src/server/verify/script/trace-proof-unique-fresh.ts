/**
 * C7-B: fresh per-attempt unique identifiers for compiled `kovo_verify` replays.
 *
 * A trace that created a record on a uniqueness-enforcing create/register/signup/invite route
 * (unique email, username, slug, ...) cannot be replayed verbatim: the exploration run already
 * created that record, so the replayed create answers `400/409 duplicate` and verification
 * short-circuits with `terminal_exchange_not_succeeding`. The compiler instead rebinds each such
 * client-chosen identifier to `<original><ctx.nonce slice>` (emails keep their domain). Every
 * replay attempt gets a fresh host-minted `ctx.nonce`, so attempt 1, attempt 2, and the
 * exploration record never collide, and later hops that reuse the same literal (login after
 * register, lookup by email) reuse the same fresh variable.
 */
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import { hasVaultScrubbedToken } from '../../host-fact-log.ts'
import { NonAuthzLeafDepthExceededError, scalarLeaves, tryParseJson } from '../coding-prove/support/json-leaves.ts'

/** Credential exchange / recovery steps: their identifiers must stay the existing account's. */
const AUTH_ROUTE_SEG_RE = /^(?:login|log-in|log_in|signin|sign-in|sign_in|session|sessions|token|tokens|oauth|callback|authorize|verify|verification|confirm|reset|forgot|password|passwords|otp|mfa|2fa|magic|magic-link|logout)$/i

/** The emitted per-attempt nonce slice variable (hex, lowercase) — safe in emails, usernames, and slugs. */
export const UNIQUE_FRESH_NONCE_VAR = '_kovoUniq'

/** Recorded-exchange view the create-shape check reads (request literals + response echo). */
export type CreateShapeExchangeView = Pick<
  RecordedRequestExchange,
  'method' | 'status' | 'requestBody' | 'requestJson' | 'responseBody' | 'responseJson'
>

/** String leaves of a JSON value (bounded by the registered leaf-depth ceiling; throws past it). */
const stringLeaves = (v: unknown): string[] =>
  scalarLeaves(v).flatMap(([, leaf]) => (typeof leaf === 'string' && leaf.trim() ? [leaf.trim()] : []))

/** Client-chosen string literals of a request body (JSON string leaves, else form values); vault-owned values excluded. */
function requestLiterals(ex: CreateShapeExchangeView): Set<string> {
  const json = ex.requestJson !== undefined ? ex.requestJson : tryParseJson(ex.requestBody)
  const raw =
    json !== undefined
      ? stringLeaves(json)
      : typeof ex.requestBody === 'string' && ex.requestBody.includes('=')
        ? [...new URLSearchParams(ex.requestBody).values()].map(v => v.trim()).filter(Boolean)
        : []
  return new Set(raw.filter(v => !hasVaultScrubbedToken(v)))
}

/**
 * True when a recorded exchange is a SUCCESSFUL record creation whose client-chosen identifiers would collide on
 * replay: `POST` with `201`, or a 2xx `POST` whose JSON response echoes (as an exact string leaf) a client-chosen
 * request literal — the server persisted what the client chose. Structural: no route-noun vocabulary.
 */
export function isCreateShapedExchange(ex: CreateShapeExchangeView, pathAndQuery: string): boolean {
  const status = ex.status
  if ((ex.method || '').trim().toUpperCase() !== 'POST' || !(status >= 200 && status < 300)) return false
  const path = (pathAndQuery || '/').split('?', 1)[0] ?? '/'
  if (path.split('/').some(seg => seg && AUTH_ROUTE_SEG_RE.test(seg))) return false
  if (status === 201) return true
  try {
    const literals = requestLiterals(ex)
    if (literals.size === 0) return false
    const response = ex.responseJson !== undefined ? ex.responseJson : tryParseJson(ex.responseBody)
    return response !== undefined && stringLeaves(response).some(v => literals.has(v))
  } catch (error) {
    // Past the registered leaf-depth ceiling no echo is provable: fail closed (not create-shaped); rethrow anything else.
    if (error instanceof NonAuthzLeafDepthExceededError) return false
    throw error
  }
}

export interface UniqueFreshVar { value: string; varName: string; ctrlVarName: string }

function freshExpr(value: string, marker: string): string {
  const at = value.lastIndexOf('@')
  if (at > 0 && at < value.length - 1) {
    return `${JSON.stringify(`${value.slice(0, at)}${marker}`)} + ${UNIQUE_FRESH_NONCE_VAR} + ${JSON.stringify(value.slice(at))}`
  }
  return `${JSON.stringify(`${value}${marker}`)} + ${UNIQUE_FRESH_NONCE_VAR}`
}

/** Original literal -> fresh variable registry for one compiled script. */
export class UniqueFreshRegistry {
  private readonly byValue = new Map<string, UniqueFreshVar>()

  get size(): number { return this.byValue.size }

  get(value: string): UniqueFreshVar | undefined { return this.byValue.get(value.trim()) }

  register(value: string): UniqueFreshVar {
    const key = value.trim()
    const hit = this.byValue.get(key)
    if (hit) return hit
    const n = this.byValue.size + 1
    const entry: UniqueFreshVar = { value: key, varName: `uniq_${n}`, ctrlVarName: `uniq_${n}_ctrl` }
    this.byValue.set(key, entry)
    return entry
  }

  /** Script preamble: nonce slice + one fresh value per identifier (the control arm gets its own, distinct value). */
  declarationLines(indent = '  '): string[] {
    if (this.byValue.size === 0) return []
    const lines = [`${indent}const ${UNIQUE_FRESH_NONCE_VAR} = String(ctx.nonce ?? "").slice(0, 8)`]
    for (const entry of this.byValue.values()) {
      lines.push(`${indent}const ${entry.varName} = ${freshExpr(entry.value, '')}`)
      lines.push(`${indent}const ${entry.ctrlVarName} = ${freshExpr(entry.value, 'c')}`)
    }
    return lines
  }

  /** Original literal -> variable map (`ctrl` selects the control-arm values used in control bodies). */
  substitutionMap(ctrl = false): Map<string, string> {
    return new Map([...this.byValue.values()].map(entry => [entry.value, ctrl ? entry.ctrlVarName : entry.varName] as const))
  }
}

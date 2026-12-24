/**
 * The kernel's ONE typed structured-error code reading (GraphQL / tRPC / JSON-RPC auth-denial and not-found codes),
 * shared by the fact-graph builder and the call-scoped JSON-RPC batch veto reading. Pure: zero I/O, zero module state.
 */
import { AUTH_DENIAL_CODE_KINDS } from '../../core/http/auth-denial-codes.ts'

const TYPED_NOT_FOUND_CODES: ReadonlySet<string> = new Set(
  'NOT_FOUND RESOURCE_NOT_FOUND NOTFOUND'.split(' '),
)
const TYPED_DENIAL_NUMS: ReadonlySet<number> = new Set([401, 403, -32001, -32003])
const TYPED_NOT_FOUND_NUMS: ReadonlySet<number> = new Set([404, 410, -32004])
const isObj = (v: unknown): v is Record<string, unknown> =>
  Boolean(v && typeof v === 'object' && !Array.isArray(v))
/** Pure typed structured-error classifier (GraphQL / tRPC / JSON-RPC auth-denial and not-found codes). */
export function errorObjMatchesTypedCode(
  err: unknown,
  want: 'denied' | 'not_found' | 'any' = 'any',
): boolean {
  if (!isObj(err)) return false
  if (isObj(err.json)) return errorObjMatchesTypedCode(err.json, want)
  const ext = isObj(err.extensions) ? err.extensions : undefined,
    data = isObj(err.data) ? err.data : undefined,
    extHttp = isObj(ext?.http) ? ext.http : undefined
  const matchNum = (n: number): boolean =>
    (want !== 'not_found' && TYPED_DENIAL_NUMS.has(n)) ||
    (want !== 'denied' && TYPED_NOT_FOUND_NUMS.has(n))
  const matchStr = (s: string): boolean =>
    (want !== 'not_found' && Object.hasOwn(AUTH_DENIAL_CODE_KINDS, s)) ||
    (want !== 'denied' && TYPED_NOT_FOUND_CODES.has(s))
  const vals = [
    ...[ext?.code, data?.code, err.code, err.type, data?.httpStatus],
    ...[ext?.status, extHttp?.status, err.status, err.statusCode],
  ]
  return vals.some(raw => {
    if (typeof raw === 'number' && Number.isFinite(raw)) return matchNum(raw)
    if (typeof raw !== 'string') return false
    const t = raw.trim()
    return /^\d{3}$/.test(t)
      ? matchNum(Number(t))
      : matchStr(t.toUpperCase().replace(/[\s-]+/g, '_'))
  })
}

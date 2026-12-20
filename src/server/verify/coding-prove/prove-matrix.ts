/**
 * `await kovo.matrix(url, init?)`: ONE request sent as one persona of every distinct host-attested `(tenant, role)`
 * stratum (plus the unauthenticated `anonymous` entry), returning one compact row per stratum: who sent it, the status,
 * the body byte length and the response itself (pass it to `kovo.bind` / `kovo.hop`). A single-persona read never
 * stands in for the whole access matrix.
 *
 * A pure composition over the round's `kovo.users` entries: every cell is that user's own brokered `user.fetch(url,
 * init)` (same jar, same request normalization, same exchange recording), sent sequentially in roster order (no
 * hidden concurrency; a write fans out once per stratum, exactly as written). Strata come from host-attested persona
 * metadata only (never a role or tenant name read); an authenticated persona with neither a tenant nor a role is its
 * own stratum (never merged by guess). Raw facts only: no verdict, no settlement (the host still settles every proof).
 */
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

/** The `kovo.users` entry fields the matrix reads (a structural subset of `SandboxUser`). */
interface MatrixUser {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
  fetch(url: unknown, init?: unknown): Promise<unknown>
}

/** One stratum's cell: the sender, its stratum key, and the raw response facts. */
interface MatrixRow {
  readonly stratum: string
  readonly persona: string
  readonly tenant: string | null
  readonly role: string | null
  readonly status: number
  /** Body byte length as recorded (the truncated prefix when `bodyTruncated`). */
  readonly bytes: number
  readonly bodyTruncated: boolean
  readonly exchangeId: string
  readonly response: unknown
}

const MATRIX_USAGE =
  "const rows = await kovo.matrix('/api/items/42', { method: 'GET' }); console.table(rows.map(({ response, ...r }) => r))"

/** A persona's stratum key: `anonymous`, `tenant=<t>,role=<r>` from attested metadata, else its own `persona=<id>`. */
function matrixStratumOf(u: Pick<MatrixUser, 'id' | 'tenant' | 'role' | 'authenticated'>): string {
  if (!u.authenticated) return 'anonymous'
  if (u.tenant === null && u.role === null) return `persona=${u.id}`
  return `tenant=${u.tenant ?? '-'},role=${u.role ?? '-'}`
}

/** The first user of each distinct stratum, in roster order (the anonymous entry stays where the roster puts it). */
function matrixStrata(users: readonly MatrixUser[]): MatrixUser[] {
  const seen = new Set<string>()
  return users.filter(u => {
    const key = matrixStratumOf(u)
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

interface MatrixResponseFacts {
  readonly status: number
  readonly bodyTruncated: boolean
  readonly exchangeId: string
  clone(): { bytes(): Promise<Uint8Array> }
}

function responseFactsOf(res: unknown): MatrixResponseFacts {
  const r = res as Partial<MatrixResponseFacts> | null
  if (r === null || typeof r !== 'object' || typeof r.status !== 'number' || typeof r.clone !== 'function')
    throw new TypeError('kovo.matrix: a stratum fetch resolved to a non-response value')
  return r as MatrixResponseFacts
}

/** `kovo.matrix(url, init?)` over the round's `kovo.users` entries. */
export function kovoMatrixApi(
  users: readonly MatrixUser[],
): (url: unknown, init?: unknown) => Promise<readonly MatrixRow[]> {
  const strata = matrixStrata(users)
  return async (url, init) => {
    if (typeof url !== 'string' && !(url instanceof URL) && typeof (url as { href?: unknown } | null)?.href !== 'string')
      throw new ProveSandboxApiMisuseError('kovo.matrix requires a url (string or URL)', MATRIX_USAGE)
    const rows: MatrixRow[] = []
    for (const user of strata) {
      const res = responseFactsOf(await user.fetch(url, init))
      const body = await res.clone().bytes()
      rows.push(
        Object.freeze({
          stratum: matrixStratumOf(user),
          persona: user.id,
          tenant: user.tenant,
          role: user.role,
          status: res.status,
          bytes: body.byteLength,
          bodyTruncated: res.bodyTruncated === true,
          exchangeId: res.exchangeId,
          response: res,
        }),
      )
    }
    return Object.freeze(rows)
  }
}

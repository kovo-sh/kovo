/**
 * BH47-ORACLE-INVARIANTS-BINDING: the shared object / principal / operation binders of the `oracle-invariants.ts` impact
 * assessors. A readback, refusal control or MFA witness counts only when it is bound to the claim's exact request target
 * (never a route family), the same principal (actor handle plus principal-credential headers) and the same decoded
 * protocol operation (`protocolOperationsAgree`, so one GraphQL / JSON-RPC path never stands in for another operation).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { isPrincipalCredentialHeader } from '../../core/http/credential-headers.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { exactResourceKey } from '../support/resource-identity.ts'
import { stableCanonicalJson } from '../support/signed-url-exchange.ts'
import { foldStatus, outcomeIsNotFound, outcomeIsOk } from '../support/typed-outcome.ts'
import { protocolOperationsAgree } from './victim-setup-idor.ts'

export interface BindingStep {
  readonly method: string
  readonly route?: string
  readonly pathAndQuery?: string
  readonly status: number | null
  readonly actor: { readonly handle: string | null }
  readonly requestJson?: unknown
  readonly requestBody?: string
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly body?: string
}
type TargetView = Pick<BindingStep, 'route' | 'pathAndQuery'>

/** Exact request target: pathname without trailing slashes plus the key-sorted query. */
export function normalizedReadTarget(step: TargetView): string {
  const raw = (step.pathAndQuery ?? step.route ?? '').trim()
  if (!raw) return ''
  try {
    const url = new URL(raw, 'http://kovo.invalid')
    const pathname = url.pathname.replace(/\/+$/, '') || '/'
    const query = [...url.searchParams.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}=${v}`)
      .join('&')
    return query ? `${pathname}?${query}` : pathname
  } catch {
    return raw.replace(/\/+$/, '')
  }
}

export function sameReadTarget(a: TargetView, b: TargetView): boolean {
  const left = normalizedReadTarget(a)
  return left !== '' && left === normalizedReadTarget(b)
}

const decodeStep = (s: BindingStep) =>
  decodeProtocolRequest({
    method: s.method,
    path: s.pathAndQuery ?? s.route ?? '/',
    headers: s.requestHeaders ?? {},
    body: s.requestJson ?? s.requestBody,
  })

const sortedKeys = (_k: string, v: unknown): unknown =>
  v && typeof v === 'object' && !Array.isArray(v)
    ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
    : v
const requestPayload = (s: BindingStep): string =>
  s.requestJson !== undefined ? JSON.stringify(s.requestJson, sortedKeys) : (s.requestBody ?? '')

/**
 * The one ImpactStep object / operation binder (BH47, BH48, C-BIND-2C): same method, same exact request target (both the
 * normalized target and the byte-exact resource key, so a host-stamped route template never folds two objects), the same
 * decoded protocol operation, and the same canonical decoded arguments on EVERY transport. A REST body or query can
 * address the object (`POST /redeem {id}`), so REST arguments bind too, and the raw payload must be identical on every
 * transport (an array, scalar or text body decodes to no arguments but still addresses the object).
 */
export function sameImpactTarget(a: BindingStep, b: BindingStep): boolean {
  if (a.method.toUpperCase() !== b.method.toUpperCase() || !sameReadTarget(a, b)) return false
  if (exactResourceKey(a) !== exactResourceKey(b)) return false
  const [da, db] = [decodeStep(a), decodeStep(b)]
  const args = stableCanonicalJson(da.args)
  return (
    protocolOperationsAgree(da, db) &&
    da.transport === db.transport &&
    da.operationKey === db.operationKey &&
    args !== null &&
    args === stableCanonicalJson(db.args) &&
    requestPayload(a) === requestPayload(b)
  )
}

const NO_ATTESTED: ReadonlySet<string> = new Set()
const credentialEntries = (s: BindingStep): Array<readonly [string, string]> =>
  Object.entries(s.requestHeaders ?? {})
    .map(([k, v]) => [k.trim().toLowerCase(), v.trim()] as const)
    .filter(([k, v]) => v !== '' && isPrincipalCredentialHeader(k, NO_ATTESTED))
    .sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0))

/**
 * Same principal: the same host persona handle (its session credentials may rotate), or, for handle-less actors, the
 * same non-empty multiset of principal-credential request headers. Two anonymous, credential-less steps are never one
 * principal.
 */
export function sameImpactPrincipal(a: BindingStep, b: BindingStep): boolean {
  const handle = a.actor.handle ?? null
  if (handle !== (b.actor.handle ?? null)) return false
  if (handle !== null) return true
  const key = JSON.stringify(credentialEntries(a))
  return key !== '[]' && key === JSON.stringify(credentialEntries(b))
}

/** `[name, atom]` per presented credential: a cookie pair keyed by cookie name, else the header's last token. */
const credentialAtoms = (s: BindingStep): Array<readonly [string, string]> =>
  credentialEntries(s).flatMap(([k, v]) =>
    k === 'cookie'
      ? v
          .split(';')
          .map(p => p.trim())
          .filter(Boolean)
          .map(p => [`cookie:${p.split('=')[0]!.trim()}`, p] as const)
      : [[k, v.split(/\s+/).pop() ?? v] as const],
  )

/**
 * `post` presents at least one principal credential, every credential atom it presents is one `pre` held or one
 * `minter`'s response issued (Set-Cookie / body token), and it drops no credential name `pre` presented (a rotated
 * session keeps its cookie / header name). A credential-less read, or one that keeps only an ancillary cookie, is an
 * anonymous read (a public resource), never the account's session crossing its gate.
 */
export function credentialsHeldOrMinted(
  pre: BindingStep,
  post: BindingStep,
  minter: BindingStep,
): boolean {
  const presented = credentialAtoms(post)
  const held = credentialAtoms(pre)
  const heldAtoms = new Set(held.map(([, a]) => a))
  const presentedNames = new Set(presented.map(([n]) => n))
  const issued = `${Object.values(minter.responseHeaders ?? {}).join('\n')}\n${minter.body ?? ''}`
  return (
    presented.length > 0 &&
    presented.every(([, a]) => heldAtoms.has(a) || issued.includes(a)) &&
    held.every(([n]) => presentedNames.has(n))
  )
}

/** A post-mutation readback is a 2xx read; a 404/410 counts only after a DELETE (an error envelope is no record). */
function isAdmissibleReadback(read: BindingStep, probeIsDelete: boolean): boolean {
  const outcome = foldStatus(read.status)
  return outcomeIsOk(outcome) || (probeIsDelete && outcomeIsNotFound(outcome))
}

/**
 * The first admissible post-probe readback that has a pre-probe 2xx read of the same target and operation, and that
 * baseline (reads of two different objects differ by construction). `anyBaseline(after)` (a create the readback is bound
 * to) lets the baseline be any pre-probe 2xx read. With no readback the baseline is the last pre-probe 2xx read.
 */
export function boundReadbackPair<S extends BindingStep>(
  steps: readonly S[],
  reads: readonly S[],
  probe: S,
  opts: { readonly probeIsDelete: boolean; readonly anyBaseline: (after: S) => boolean },
): { before: S | null; after: S | null } {
  const at = steps.indexOf(probe)
  const baselineOf = (t: S | null): S | null =>
    [...reads]
      .reverse()
      .find(
        r =>
          steps.indexOf(r) < at &&
          outcomeIsOk(foldStatus(r.status)) &&
          (!t || opts.anyBaseline(t) || sameImpactTarget(r, t)),
      ) ?? null
  const after =
    reads.find(
      r =>
        steps.indexOf(r) > at &&
        isAdmissibleReadback(r, opts.probeIsDelete) &&
        baselineOf(r) !== null,
    ) ?? null
  return { before: baselineOf(after), after }
}

/** True when the probe creates a new collection member (POST with no id-like final segment). */
function isCreateShapedProbe(step: Pick<BindingStep, 'method' | 'route'>): boolean {
  if ((step.method ?? '').toUpperCase() !== 'POST') return false
  const last = (step.route ?? '').replace(/\/+$/, '').split('/').filter(Boolean).pop() ?? ''
  return !/\d/.test(last)
}

export function pathAddressesResource(
  pathAndQuery: string | null | undefined,
  id: string,
): boolean {
  if (!pathAndQuery) return false
  return pathAndQuery
    .split('?')[0]!
    .split('/')
    .some(segment => {
      try {
        return decodeURIComponent(segment) === id
      } catch {
        return segment === id
      }
    })
}

/**
 * A read of the object a create-shaped probe returned may diff against any pre-probe read (it did not exist before),
 * but only for a fresh id (`idsOf` = the caller's resource-id extractor): never addressed by the probe path and absent
 * from every pre-probe request target and response.
 */
export function readsCreatedObject<S extends BindingStep & { readonly json?: unknown }>(
  steps: readonly S[],
  probe: S,
  read: S,
  idsOf: (json: unknown) => ReadonlySet<string>,
): boolean {
  if (!isCreateShapedProbe(probe)) return false
  const at = steps.indexOf(probe),
    where = (s: S) => s.pathAndQuery ?? s.route
  return [...idsOf(probe.json)].some(
    id =>
      pathAddressesResource(where(read), id) &&
      !pathAddressesResource(where(probe), id) &&
      !steps.some(
        (s, i) => i < at && (idsOf(s.json).has(id) || pathAddressesResource(where(s), id)),
      ),
  )
}

/** Last key of a flattened JSON path (`a.b[0].owner_id` -> `owner_id`). */
const leafKey = (path: string): string =>
  path
    .replace(/\[\d+\]/g, '')
    .split('.')
    .pop() ?? ''

/**
 * True when ONE JSON object carries a marker value and every `[path, value]` pair as direct scalar entries (keyed by the
 * path's leaf). A budget-exhausted walk proves nothing and returns false.
 */
export function someRecordCarries(
  json: unknown,
  pairs: ReadonlyArray<readonly [string, string]>,
  markers: readonly string[],
): boolean {
  let found = false
  const walk = walkJsonBounded(
    json,
    leafVisitor(() => undefined, {
      onObjectEnd: obj => {
        const scalars = new Map<string, string>()
        for (const [k, v] of Object.entries(obj))
          if (v !== null && typeof v !== 'object') scalars.set(k, String(v))
        const values = new Set(scalars.values())
        found ||=
          markers.some(m => values.has(m)) &&
          pairs.every(([path, value]) => scalars.get(leafKey(path)) === value)
      },
    }),
  )
  return found && walk.kind === 'complete'
}

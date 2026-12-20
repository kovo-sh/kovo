/**
 * PGI W1.8 (R3-05 confirmation kernel): who rides the bearer handle-flow cone (`./handle-flow.ts`) beside the prober's
 * principal state, and the token readings each cone hop presents. Every rule is a wire fact:
 *
 *  - Readings: a presented value's whole value plus each maximal RFC 3986 `unreserved` run; a GraphQL executable
 *    document at `request_body` `json:/query` (spec-lexed by `core/graphql/lexer.ts`) presents its GraphQL `Name`s
 *    (keywords, operation / field / argument / variable / type names, aliases) as schema keys and its string / number
 *    literals as values. A document that does not parse, or carries a comment, keeps the plain readings (fail closed).
 *    `occursHandle` (W1.7) bounds a reading's occurrence in an issuer haystack.
 *  - Short decimals: a 1-3 digit token on a non-credential request-target plane (`path` / `query` / `request_body`)
 *    is no bearer handle (a 4-digit PIN, or any header / cookie value, stays presented).
 *  - Anonymous redeemers (W1.7): an authenticated probe's cone also holds every credential-less hop not refused and not
 *    provably after the probe (a fulfilled anonymous GET of a capability URL may bind the invitee sessionlessly).
 *  - Tied third tenants (W1.8): a tenant that is neither the victim nor the prober's is tied to the prober when any of
 *    its requests (refused ones included, in any order) presents a handle-shaped request-target value the probe or any
 *    prober hop (refused ones included) also presented, host-minted canaries and probed object ids excepted. Ties
 *    close to a fixed point (a tied tenant's values tie further tenants); a blind request on either side ties (fail
 *    closed). Every non-refused hop of a tied tenant not provably after the probe joins the cone as a redeemer, and a
 *    tied tenant never serves as a third-tenant control (its denial says nothing about a value it shares).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { parseGraphqlExecutableDocument } from '../../core/graphql/lexer.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { PresentedToken } from './handle-flow-types.ts'
import type { WirePlane, WirePlaneValue } from './wire-value-planes.ts'

/** RFC 3986 `unreserved`: the characters a token run is made of. */
const isUnreserved = (c: string | undefined): boolean =>
  c !== undefined &&
  ((c >= 'a' && c <= 'z') ||
    (c >= 'A' && c <= 'Z') ||
    (c >= '0' && c <= '9') ||
    c === '-' ||
    c === '.' ||
    c === '_' ||
    c === '~')

/** A presented value's readings: the whole value plus, when it holds other characters, each maximal unreserved run. */
export function tokenReadings(value: string): readonly string[] {
  const out = new Set([value])
  let run = ''
  for (const c of `${value} `) {
    if (isUnreserved(c)) {
      run += c
    } else if (run.length > 0) {
      out.add(run)
      run = ''
    }
  }
  return [...out]
}

const isDigit = (c: string): boolean => c >= '0' && c <= '9'
const isLower = (c: string | undefined): boolean => c !== undefined && c >= 'a' && c <= 'z'
const isUpper = (c: string): boolean => c >= 'A' && c <= 'Z'

/** W1.7 handle floor: `>= 6` characters holding a digit or an internal capital (a lower-to-upper case step). */
export const isHandleShaped = (t: string): boolean =>
  t.length >= 6 && [...t].some((c, i) => isDigit(c) || (isUpper(c) && isLower(t[i - 1])))

/** `token` occurs in `hay` with no character `extends` accepts extending it on either side. */
function occursEdged(
  token: string,
  hay: string,
  extendsRun: (c: string | undefined) => boolean,
): boolean {
  for (let at = hay.indexOf(token); at >= 0; at = hay.indexOf(token, at + 1)) {
    const left = at === 0 || !extendsRun(hay[at - 1]) || !extendsRun(token[0])
    const end = at + token.length
    const right = end === hay.length || !extendsRun(hay[end]) || !extendsRun(token.at(-1))
    if (left && right) return true
  }
  return false
}

/** `token` occurs in `hay` with no unreserved character extending it on either side. */
const occursBounded = (token: string, hay: string): boolean => occursEdged(token, hay, isUnreserved)

/** W1.7 `occursHandle`: {@link occursBounded}, or a handle-shaped token bounded where `.` / `-` also count as edges
 * (a build hash inside `app.<hash>.js`, a code inside `p-<code>-x`). */
export const occursHandle = (token: string, hay: string): boolean =>
  occursBounded(token, hay) ||
  (isHandleShaped(token) && occursEdged(token, hay, c => isUnreserved(c) && c !== '.' && c !== '-'))

/** W1.8: a 1-3 digit ASCII decimal (at most 1000 values: never a bearer capability on a request-target plane). */
const isShortDecimal = (t: string): boolean =>
  t.length <= 3 && t.length > 0 && [...t].every(isDigit)

/** R2: the request-target planes (never a credential plane). */
export const SUBJECT_PLANES: ReadonlySet<WirePlane> = new Set(['path', 'query', 'request_body'])
/** W1.7: the planes a redeemer hop presents a handle on (its request target and its cookie jar). */
const isRedeemPlane = (p: WirePlane): boolean => SUBJECT_PLANES.has(p) || p === 'cookie'

/** One reading of a presented value; `asKey` when it reads as a field / schema name. */
interface TokenReading {
  readonly token: string
  readonly asKey: boolean
}

/** The JSON pointer of a GraphQL-over-HTTP request document (GraphQL over HTTP §5.1 `query`). */
const GRAPHQL_DOCUMENT_KEY = 'json:/query'

/** GraphQL spec §2.1 ignored characters other than comments: BOM, white space, line terminators, comma. */
const isIgnored = (c: string): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === ',' || c === '\uFEFF'

/**
 * W1.8: the readings of one GraphQL executable document, or `null` to keep the plain readings: not the request body's
 * `json:/query` value, not one executable document, or any source text outside the significant tokens beyond spec
 * ignored characters (a `#` comment could carry a value the token stream drops).
 */
function graphqlDocumentReadings(v: WirePlaneValue): readonly TokenReading[] | null {
  if (v.plane !== 'request_body' || v.key !== GRAPHQL_DOCUMENT_KEY || v.role !== 'value')
    return null
  const doc = parseGraphqlExecutableDocument(v.value, null)
  if (!doc.ok) return null
  let at = 0
  const out: TokenReading[] = [{ token: v.value, asKey: false }]
  for (const t of doc.tokens) {
    for (const c of v.value.slice(at, t.start)) if (!isIgnored(c)) return null
    at = t.end
    const lexeme = v.value.slice(t.start, t.end)
    switch (t.kind) {
      case 'name':
        out.push({ token: t.value, asKey: true })
        break
      case 'string':
        for (const token of new Set([...tokenReadings(t.value), ...tokenReadings(lexeme)]))
          out.push({ token, asKey: false })
        break
      case 'int':
      case 'float':
        out.push({ token: lexeme, asKey: false })
        break
      case 'punct':
        break
      default: {
        const unhandled: never = t.kind
        throw new TypeError(`unhandled GraphQL token kind ${JSON.stringify(unhandled)}`)
      }
    }
  }
  for (const c of v.value.slice(at)) if (!isIgnored(c)) return null
  return out
}

/**
 * The readings a non-credential request value presents: W1.8 GraphQL document `Name`s read as schema keys, and a short
 * decimal on a request-target plane leaves.
 */
export function valueReadings(v: WirePlaneValue): readonly TokenReading[] {
  const all =
    graphqlDocumentReadings(v) ??
    tokenReadings(v.value).map(token => ({ token, asKey: v.role === 'key' }))
  return SUBJECT_PLANES.has(v.plane) ? all.filter(r => !isShortDecimal(r.token)) : all
}

/** The run-wide reads the cone membership needs (the cone's own `FlowRun` reads). */
export interface ConeReads {
  readonly probe: FactExchange
  readonly victimTenant: string
  /** The prober's principal-state exchanges other than the probe (refused ones included). */
  readonly proberHops: readonly FactExchange[]
  /** Every exchange outside the prober's principal state. */
  readonly issuers: readonly FactExchange[]
  readonly credentialLess: (f: FactExchange) => boolean
  /** Refused under either clean refusal scope, or provably sent after the probe completed. */
  readonly outsideCone: (f: FactExchange) => boolean
  /** Handle-shaped request-target tokens of `f` minus host mints and probed ids (`null`: the request is not whole). */
  readonly tieTokens: (f: FactExchange) => ReadonlySet<string> | null
}

export interface RedeemerCone {
  /** Hops beyond the principal state that ride the cone (each presents only the tokens {@link presents} keeps). */
  readonly redeemers: readonly FactExchange[]
  /** Third tenants tied to the prober (never third-tenant controls). */
  readonly tiedTenants: ReadonlySet<string>
  /** A redeemer presents only handle-shaped values on its request-target and cookie planes. */
  readonly presents: (t: PresentedToken) => boolean
}

/** W1.8: the tied third tenants of the run, closed to a fixed point. */
function tiedThirdTenants(reads: ConeReads): ReadonlySet<string> {
  const { probe, victimTenant } = reads
  const byTenant = new Map<string, FactExchange[]>()
  for (const f of reads.issuers)
    if (f.tenant !== null && f.tenant !== victimTenant && f.tenant !== probe.tenant)
      byTenant.set(f.tenant, [...(byTenant.get(f.tenant) ?? []), f])
  const pool = new Set<string>()
  let blind = false
  const absorb = (fs: readonly FactExchange[]): void => {
    for (const f of fs) {
      const tokens = reads.tieTokens(f)
      if (tokens === null) blind = true
      else for (const t of tokens) pool.add(t)
    }
  }
  absorb([probe, ...reads.proberHops])
  const tied = new Set<string>()
  for (let grew = true; grew;) {
    grew = false
    for (const [tenant, fs] of byTenant) {
      if (tied.has(tenant)) continue
      const ties = fs.some(f => {
        const tokens = reads.tieTokens(f)
        return blind || tokens === null || [...tokens].some(t => pool.has(t))
      })
      if (!ties) continue
      tied.add(tenant)
      absorb(fs)
      grew = true
    }
  }
  return tied
}

/** The redeemers of an evaluation: credential-less hops (authenticated probe only) and every tied third tenant's hops. */
export function redeemerCone(reads: ConeReads): RedeemerCone {
  const tiedTenants = tiedThirdTenants(reads)
  const redeemers = reads.issuers.filter(
    f =>
      ((!reads.probe.isAnonymous && reads.credentialLess(f)) ||
        (f.tenant !== null && tiedTenants.has(f.tenant))) &&
      !reads.outsideCone(f),
  )
  return {
    redeemers,
    tiedTenants,
    presents: t => isRedeemPlane(t.plane) && isHandleShaped(t.token),
  }
}

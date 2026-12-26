/**
 * R3-05 P0 956001b7294b: the off-wire handle hop of the cross-tenant run-wide provenance (`layer: kernel` k2; pure,
 * sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist), extracted from `authz-causal-bridge-cross-tenant.ts`. A prober
 * hop that presents a value the sealed run never issued may have redeemed an off-wire grant (an emailed invite code, a
 * share link); `offWireHandleHop` names the first such hop.
 */
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import {
  credentialHeaderEntries,
  isVolatileTransportHeader,
} from '../../support/request-credentials.ts'
import { decodeOnce } from '../../support/compute-expr-wire.ts'
import { isHighEntropyTenancyCanary } from '../../support/value-provenance.ts'
import { isWireIdentityValue } from '../../support/wire-identity-floor.ts'
import { type ProvenanceExchange } from '../../support/tenancy-grant-provenance.ts'
import { boundedContains } from '../../support/bounded-contains.ts'
import { bodyText, poisons, type Arms } from './authz-causal-bridge-helpers.ts'

/** R3-05 review: raw wire texts plus their single-pass form / percent decode (an encoded value still matches). */
export const withDecoded = (texts: readonly string[]): readonly string[] =>
  texts.flatMap(t => [t, decodeOnce(t)])

/**
 * The round the hops are judged against: the principal_b entity's create and every exchange id the request cites (a
 * cited arm is the proof's own, never an off-wire hop).
 */
export interface OffWireRound {
  readonly create: CustodyArm
  readonly cited: ReadonlySet<string>
}

/** A char that may sit inside a wire identity value (ASCII alnum, `_ - . : @ +`): every other char splits (char scan). */
const isValueChar = (c: number): boolean =>
  (c >= 48 && c <= 57) ||
  (c >= 65 && c <= 90) ||
  (c >= 97 && c <= 122) ||
  c === 95 ||
  c === 45 ||
  c === 46 ||
  c === 58 ||
  c === 64 ||
  c === 43
const isEdgePunct = (ch: string | undefined): boolean => ch === '.' || ch === ':'
const hasDigit = (v: string): boolean => [...v].some(ch => ch >= '0' && ch <= '9')
/** A host-format canary (plain boolean: the leaf's `token is string` guard would narrow a string to `never`). */
const isHostFormatCanary = (v: string): boolean => isHighEntropyTenancyCanary(v)

/**
 * The case-folded identity values a request presents: every maximal value-char run of `texts` (raw and single-pass
 * decoded) on the shared wire identity floor that carries a digit or is a mailbox. A digit-free letters-only run is a
 * route word / JSON key / enum on the wire (`/notifications`, `organizationId`) and never counts; a host-format canary
 * is host-issued by construction.
 */
function presentedValues(texts: readonly string[]): ReadonlySet<string> {
  const out = new Set<string>()
  for (const t of withDecoded(texts)) {
    let start = 0
    for (let i = 0; i <= t.length; i += 1) {
      if (i < t.length && isValueChar(t.charCodeAt(i))) continue
      let [a, b] = [start, i]
      while (a < b && isEdgePunct(t[a])) a += 1
      while (b > a && isEdgePunct(t[b - 1])) b -= 1
      const v = t.slice(a, b)
      start = i + 1
      if (v.length === 0 || isHostFormatCanary(v) || !isWireIdentityValue(v)) continue
      if (hasDigit(v) || v.includes('@')) out.add(v.toLowerCase())
    }
  }
  return out
}

/**
 * R3-05 P0 956001b7294b: the first non-refused prior-run prober hop that presents a value the sealed run never issued.
 * An off-wire grant (an emailed invite code / share link the prober redeems in a prior run) leaves exactly one wire
 * trace: the prober's request carries a handle no earlier sealed response showed and the host did not mint. No value
 * link names it (it was never issued on the wire), so every in-run provenance rule is blind to it and an entitled read
 * would confirm. Fail closed: such a hop may have granted the prober access. The request target, a body (an unreadable
 * one may present any value) and every non-credential, non-volatile request header value are read; a value is born
 * when the host minted it, or a readable response (headers included) carries it from an arm surely before the hop AND
 * surely before every request presenting it up to the hop (independent R3-05 review: a refused / anonymous attempt
 * whose error body echoes the presented handle, or a later read reflecting it, is a reflection, never an issuance).
 * R3-05 (`causal-in-round-off-wire-handle`): an in-round hop is judged too when it is uncited, poisons (`poisons()`: an
 * unsafe, redirect-answered, cookie-setting or unsealed exchange) and is not surely after `round.create`. A single-worker
 * round, or an invite redeemed inside the round, records that pre-create hop in proof scope, never in a prior run.
 */
export function offWireHandleHop(
  p: FactEvidenceProjection,
  arms: Arms,
  ports: readonly ProvenanceExchange[],
  before: (a: ProvenanceExchange, b: ProvenanceExchange) => boolean,
  hostMinted: ReadonlySet<string>,
  round: OffWireRound,
): string | null {
  const minted = new Set([...hostMinted].map(v => v.toLowerCase()))
  const responses = new Map(
    ports.map(y => [
      y,
      y.responseText === null ? [] : withDecoded([y.responseText]).map(t => t.toLowerCase()),
    ]),
  )
  /**
   * The app's own authority tokens: those of the sealed origins the round's create and its cited arms (the probe among
   * them) were served on. R3-05 P0 c8f1f8f62c30: a hop's own origin alone is the hop's request target, never the app's
   * (a per-grant authority `<handle>.app` a header echoes is a handle like any other).
   */
  const roundOrigins = [round.create, ...[...round.cited].flatMap(id => arms.get(id) ?? [])]
  const appAuthority = presentedValues(roundOrigins.map(a => a.fact.origin))
  /** The values a request presents (`null`: an unreadable body may present any value). */
  const requestValues = (y: ProvenanceExchange): ReadonlySet<string> | null => {
    const arm = arms.get(y.id)!
    const body = bodyText(p, arm, 'request')
    if (body === null) return null
    const credentials = new Set(credentialHeaderEntries(arm.fact).map(([h]) => h))
    const headers = Object.entries(arm.fact.requestHeaders).flatMap(([h, v]) =>
      credentials.has(h) || isVolatileTransportHeader(h.toLowerCase()) ? [] : [v],
    )
    // The hop's own sealed origin authority (its request target, or an `Origin` / `Referer` header's) is the host's only
    // when the round itself was served on that authority; otherwise it presents like any other value (a per-grant
    // `<handle>.app` hop presents the handle with no header echoing it).
    const own = presentedValues([arm.fact.origin])
    const values = presentedValues([arm.fact.origin, arm.fact.pathAndQuery, body, ...headers])
    return new Set([...values].filter(v => !(own.has(v) && appAuthority.has(v))))
  }
  const presented = new Map(ports.map(y => [y, requestValues(y)]))
  const presents = (x: ProvenanceExchange, v: string): boolean => {
    const values = presented.get(x)!
    return values === null || values.has(v)
  }
  const born = (v: string, hop: ProvenanceExchange): boolean =>
    minted.has(v) ||
    ports.some(
      y =>
        before(y, hop) &&
        responses.get(y)!.some(t => boundedContains(t, v)) &&
        ports.every(x => !(x === hop || before(x, hop)) || !presents(x, v) || before(y, x)),
    )
  /** A proof-scope hop the round's own create does not surely precede, uncited and poisoning. */
  const preCreate = (hop: ProvenanceExchange): boolean => {
    const arm = arms.get(hop.id)!
    return (
      !round.cited.has(hop.id) &&
      poisons(p, arm) &&
      p.view.order(round.create.ref, arm.ref) !== 'before'
    )
  }
  for (const hop of ports) {
    if (hop.principal !== 'prober' || hop.refused) continue
    if (hop.scope !== 'run' && !preCreate(hop)) continue
    const values = presented.get(hop)!
    if (values === null || [...values].some(v => !born(v, hop))) return hop.id
  }
  return null
}

/**
 * GEN10-W1 state-based anonymous write / delete refusal (pure, sync, fail-closed).
 *
 * An anonymous same-object replay of a write / delete probe that the server answers with something other than a bare
 * `401` / `403` (a login page, a `200` envelope, a redirect) is still a refusal when the principal_b object's STATE proves
 * the anonymous request changed nothing, read back by the owner's exact repeat of the kernel's own anchor read (the
 * read the kernel's after-readback must also repeat, so it is the very plane that shows the probe's effect):
 *   - delete: the owner readback, sent after the anon replay completed and completed before the probe was sent, still
 *     serves the principal_b canary, and no request carrying the canary may lie between the anon replay and the readback
 *     (no re-creation);
 *   - write: the anon body differs from the probe's at exactly one aligned JSON leaf `P` holding high-entropy minted
 *     tokens (probe `M`, anon `V`). `M` is sent once, at `P`, by the probe only (every other `M` carrier, the anon replay
 *     included, is provably before the anon replay); the owner readback, sent after the anon replay completed, still
 *     serves `M` and may not serve `V`: the field reflects writes, and the anon write never landed.
 * In both modes the anon replay's response may not serve the principal_b canary. The credential-free identity, method-override
 * bar and `5xx` bound are the caller's: `anonReplayRefusal` (`anon-replay-refusal.ts`) is the only caller. Zero
 * error-body or status vocabulary: only host order, the sealed request planes and served canaries decide.
 */
import { canonicalBodyText } from '../fact-graph/oracle-fact-adapter.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { collectJsonLeavesBounded } from './bounded-json-walk.ts'
import { isHighEntropyTenancyCanary } from './value-provenance.ts'
import {
  isMethodOverridden,
  requestContainsLiteral,
  sameConcreteTarget,
  sameExactBodyReading,
  sameQueryReading,
  sealedRequestOf,
} from './tenancy-visibility-helpers.ts'
import type { TenancyCanaryExchange } from './tenancy-types.ts'
import { isAnonExchange, normStr } from './tenant-identity.ts'

type Ex = TenancyCanaryExchange

export interface AnonStateRefusalInput {
  readonly mode: 'write' | 'delete'
  readonly victimCanary: string
  readonly anchor: Ex
  readonly anchorFact: FactExchange
  readonly probeFact: FactExchange
  readonly anon: Ex
  readonly anonFact: FactExchange
  readonly exchanges: readonly Ex[]
  /** The graph's sequenced fact of `ex` (`null`: unsequenced, never ordered). */
  readonly factOf: (ex: Ex) => FactExchange | null
  /** Sealed host order: `a` completed before `b` was sent (unsealed / concurrent / straddling: `false`). */
  readonly before: (a: FactExchange, b: FactExchange) => boolean
  /** Veto polarity: `ex`'s response may serve `token` (an unobservable response may). */
  readonly mayServe: (ex: Ex, token: string) => boolean
  /** Credit polarity: `ex`'s data body provably serves `token`. */
  readonly serves: (ex: Ex, f: FactExchange, token: string) => boolean
}

/** The owner's exact, successful repeat of the anchor read (`a` / `af`). */
function isOwnerAnchorRepeat(x: Ex, xf: FactExchange, a: Ex, af: FactExchange): boolean {
  return (
    xf.exchangeId !== af.exchangeId &&
    !isAnonExchange(x) &&
    normStr(x.actorPersona) !== '' &&
    normStr(x.actorPersona) === normStr(a.actorPersona) &&
    normStr(x.actorTenant) === normStr(a.actorTenant) &&
    af.isReadOperation &&
    xf.isReadOperation &&
    xf.method === af.method &&
    normStr(xf.origin) === normStr(af.origin) &&
    !isMethodOverridden(xf) &&
    !isMethodOverridden(af) &&
    sameConcreteTarget(xf, af) &&
    sameQueryReading(xf.pathAndQuery, af.pathAndQuery) &&
    sameExactBodyReading(xf, af) &&
    isHttp2xx(xf.status) &&
    xf.semanticOutcome === 'ok' &&
    !xf.hasTypedDenialError
  )
}

/** Exact one-way JSON request leaves (`path` -> string value); `null` when the body is not one canonical JSON reading. */
function requestLeaves(f: FactExchange): ReadonlyMap<string, string> | null {
  const r = sealedRequestOf(f),
    text = r?.text?.trim()
  if (!r || !text || r.json === undefined || canonicalBodyText(r.json) !== canonicalBodyText(text))
    return null
  const walk = collectJsonLeavesBounded(r.json)
  if (walk.kind !== 'ok') return null
  const out = new Map<string, string>()
  for (const l of walk.value) if (typeof l.value === 'string') out.set(l.path, l.value)
  return out
}

/** Write: the one aligned minted leaf pair (probe `M`, anon `V`) at which the two request bodies differ. */
function alignedMintPair(
  pf: FactExchange,
  af: FactExchange,
  canary: string,
): { readonly m: string; readonly v: string } | null {
  const [p, a] = [requestLeaves(pf), requestLeaves(af)]
  if (!p || !a || p.size !== a.size || ![...p.keys()].every(k => a.has(k))) return null
  const diff = [...p].filter(([k, m]) => a.get(k) !== m)
  if (diff.length !== 1) return null
  const [path, m] = diff[0]!,
    v = a.get(path)!
  const minted = (t: string) => isHighEntropyTenancyCanary(t) && t !== canary
  if (!minted(m) || !minted(v) || m === v || pf.pathAndQuery.includes(m)) return null
  return [...p.values()].filter(x => x.includes(m)).length === 1 ? { m, v } : null
}

/** State-based refusal of the anon write / delete replay (see module doc); `false` keeps the control unrefused. */
export function anonStateRefused(w: AnonStateRefusalInput): boolean {
  const { anon, anonFact: af, probeFact: pf, victimCanary: canary } = w
  if (
    !isHighEntropyTenancyCanary(canary) ||
    !sameQueryReading(af.pathAndQuery, pf.pathAndQuery) ||
    w.mayServe(anon, canary)
  )
    return false
  const pair = w.mode === 'write' ? alignedMintPair(pf, af, canary) : null
  if (w.mode === 'write' ? pair === null : !sameExactBodyReading(af, pf)) return false
  const facts = w.exchanges.flatMap(x => {
    const f = w.factOf(x)
    return f ? [[x, f] as const] : []
  })
  if (facts.length !== w.exchanges.length) return false
  // Write: every other `M` carrier (the anon replay included) is provably before the anon replay.
  if (
    pair &&
    (requestContainsLiteral(af, pair.m) ||
      facts.some(
        ([, f]) =>
          f.exchangeId !== pf.exchangeId &&
          f.exchangeId !== af.exchangeId &&
          requestContainsLiteral(f, pair.m) &&
          !w.before(f, af),
      ))
  )
    return false
  return facts.some(([x, xf]) => {
    if (!isOwnerAnchorRepeat(x, xf, w.anchor, w.anchorFact) || !w.before(af, xf)) return false
    if (pair) return w.serves(x, xf, pair.m) && !w.mayServe(x, pair.v)
    return (
      w.before(xf, pf) &&
      w.serves(x, xf, canary) &&
      // No re-creation: every canary-carrying request is provably outside (anon, readback).
      facts.every(
        ([, m]) =>
          m.exchangeId === xf.exchangeId ||
          !requestContainsLiteral(m, canary) ||
          w.before(m, af) ||
          w.before(xf, m),
      )
    )
  })
}

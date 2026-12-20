/**
 * EP-PROBE-ISO P0-3: an undeclared bare `GET` / `HEAD` action on the proof object (pure kernel leaf, zero regexes, zero
 * wordlists; fail closed).
 *
 * RFC 9110 calls `GET` safe, but an app may still flip access on one (`GET /docs/9/addmember`, `GET /docs/9/setpublic`).
 * The grant vocabulary matches whole route tokens only, so a fused action segment slips past it, and an undeclared
 * request carries no `isShareOrGrantMutation` flag. Route words cannot tell an action from a sub-collection read
 * (`/docs/9/addmember` and `/docs/9/comments` share one shape), so the side-effect evidence is the response: an action
 * acknowledges (`acknowledgement`: a redirect, an upgrade, no body, a lost or `5xx` response, or JSON whose every leaf
 * is a boolean / null such as `{"ok":true}`, `{}`, `[]` or `{"errors":[]}`), while a read returns a representation (an
 * HTML page or a JSON body carrying entity data), so `GET /orgs/7/members -> [...]` or a PRG `GET /articles/42/edit` form page stays a read.
 * A candidate's target is a prefix of the probe route ending at an id segment (`idSeg`: never an API version such as
 * `v1`; the probed object or an ancestor it lives under: `/orgs/7/addmember` flips access to `/orgs/7/docs/9` too)
 * followed by ONE digit-free segment that is not the probe route's own next segment; a `4xx` refusal committed nothing.
 */
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { isEffectiveGrant } from '../oracles/tenancy-visibility.ts'
import { idSeg, segsOf } from './tenancy-grant-scope-helpers.ts'
import { foldStatus, outcomeIsClientRejection, outcomeIsOk } from './typed-outcome.ts'

const hasDigit = (s: string): boolean => [...s].some(c => c >= '0' && c <= '9')

/**
 * Every JSON leaf is a boolean or null (`{"ok":true}`, `[true]`, `{}`, `[]`, `{"errors":[]}`): content-free, so fail
 * closed as an acknowledgement. An empty collection carries no entity data, and on the wire `{"errors":[]}` (an action
 * ack) and `{"items":[]}` (an empty listing) are indistinguishable without a wordlist.
 */
function flagOnlyJson(root: unknown): boolean {
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const n = stack.pop()
    if (n !== null && typeof n === 'object') stack.push(...Object.values(n))
    else if (n !== null && typeof n !== 'boolean') return false
  }
  return true
}

/**
 * The response acknowledges an action rather than representing a resource. `sealedResponse` is the caller's sealed
 * custody read (`ScopeCustody.response`: `''` no body, `null` cut / unobservable, both fail closed as acknowledgements).
 */
function acknowledgement(f: FactExchange, sealedResponse: () => string | null): boolean {
  if (!outcomeIsOk(foldStatus(f.status))) return true
  if (f.responseJson !== undefined) return flagOnlyJson(f.responseJson)
  const text = sealedResponse()
  return text === null || text.trim().length === 0
}

/** `GET <probe route prefix ending at an id>/<one digit-free action segment>` acknowledged, never refused with a `4xx`. */
export function bareObjectActionGet(
  ex: OracleExchangeLike,
  f: FactExchange,
  probePath: string,
  sealedResponse: () => string | null,
): boolean {
  const method = f.method.toUpperCase()
  if (f.transport !== 'rest' || (method !== 'GET' && method !== 'HEAD')) return false
  if (outcomeIsClientRejection(foldStatus(f.status))) return false
  const probe = segsOf(probePath)
  const onProofRoute = [ex.path, f.pathAndQuery].some(p => {
    const segs = segsOf(p),
      k = segs.length - 1,
      action = segs[k] ?? ''
    return (
      k >= 1 &&
      k <= probe.length &&
      idSeg(segs[k - 1] ?? '') &&
      action.length > 0 &&
      !hasDigit(action) &&
      action !== probe[k] &&
      segs.slice(0, k).every((s, i) => s === probe[i])
    )
  })
  return onProofRoute && acknowledgement(f, sealedResponse)
}

/**
 * The shared in-window grant veto every oracle window scan calls (never `isEffectiveGrant` alone): an effective share /
 * grant, or an undeclared bare `GET` / `HEAD` action on the proof route whose response is read through `f`'s own custody
 * seal (a statusless fact seals as `0`; an unsealable or cut response is `null`, which fails closed as an action).
 */
export function inWindowGrantVetoes(ex: OracleExchangeLike, f: FactExchange, probePath: string): boolean {
  if (isEffectiveGrant(f, ex.isShareOrGrantMutation)) return true
  const sealedResponse = (): string | null =>
    sealFactCustodyView([{ ...f, status: f.status ?? 0 }])?.responseText(f) ?? null
  return bareObjectActionGet(ex, f, probePath, sealedResponse)
}

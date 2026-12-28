/**
 * Whether a recorded `302` withheld from one persona the object the identical request served another: the refusal of an
 * application that sends a reader without access back to a page of its own instead of answering `403`. A redirect states
 * no reason, so all of this must hold on the wire (any doubt is no refusal):
 *   - a REST read naming an object, answered `2xx` to the other persona for the very same path and query;
 *   - the `Location` stays on the origin and is neither a login page nor the object: not its own path, nothing under that
 *     path, and no path segment or query value equal to an id the request names (a canonical move, a return-to link);
 *   - the redirect's own body is whole and shows nothing of what the other persona was served (a handler that redirects
 *     and still renders the page withheld nothing).
 * A write is never read here: a redirect is how a form post succeeds.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { boundedContains } from '../../kernel/support/bounded-contains.ts'
import {
  authDenialOf,
  foldOutcome,
  foldStatus,
  methodRewritingRedirectStatus,
  outcomeIsOk,
} from '../../protocol/wire-outcome.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'
import { kisLosslessPathOf } from '../replay/kis-capsule-arms.ts'
import { requestObjectOf } from './denial-object-binding.ts'
import { decodedRequestOf, outcomeExchangeOf, responseLeavesOf } from './wire-facts.ts'

/** A bare status that may be such a refusal (`redirectRefusalOf` decides on the whole exchange). */
export const isRefusingRedirectStatus = (status: number): boolean =>
  methodRewritingRedirectStatus(foldStatus(status)) === 302

export interface RedirectRefusal {
  /** Where it sent the reader, as recorded. */
  readonly location: string
  /** Its own body (`''`: none), for the reader that knows a claim's canaries. */
  readonly answer: string
}

const decoded = (text: string): string => {
  try {
    return decodeURIComponent(text)
  } catch (error) {
    if (error instanceof URIError) return text
    throw error
  }
}

const segmentsOf = (path: string): string[] =>
  path
    .split('/')
    .filter(Boolean)
    .map(s => decoded(s).toLowerCase())

/** `target` is the requested object, lies under it, or names one of its ids. */
function pointsAtObject(target: URL, template: string, refused: KisFact): boolean {
  const [to, from] = [target.pathname, refused.path].map(segmentsOf) as [string[], string[]]
  if (from.every((segment, i) => to[i] === segment)) return true
  const { bindings, objectKeys } = requestObjectOf(template, kisLosslessPathOf(refused))
  const ids = new Set(
    objectKeys.flatMap(key => [...(bindings.get(key) ?? [])]).map(id => id.toLowerCase()),
  )
  const values = [...target.searchParams.values()].flatMap(v => [v.toLowerCase(), ...segmentsOf(v)])
  return [...to, ...values, ...segmentsOf(target.hash.slice(1))].some(value => ids.has(value))
}

const hasLetter = (text: string): boolean => text.toLowerCase() !== text.toUpperCase()

/** The redirect's body states a value the served answer holds, its own `Location` left out, or cannot be compared. */
function disclosesServed(refused: KisFact, served: KisFact, targets: readonly string[]): boolean {
  if (carriesBrokerCutMark(refused.responseHeaders) || refused.responseBinary !== undefined)
    return true
  if (answerOf(refused).trim() === '') return false
  const [own, theirs] = [responseLeavesOf(refused), responseLeavesOf(served)]
  if (own.kind !== 'json' && own.kind !== 'markup') return true
  if (theirs.kind !== 'json' && theirs.kind !== 'markup') return true
  const stated = [...own.leaves.values()].map(leaf =>
    targets.reduce((text, target) => text.replaceAll(target.toLowerCase(), ' '), leaf).trim(),
  )
  const values = new Set(theirs.leaves.values())
  return stated.some(
    text =>
      text !== '' &&
      (values.has(text) || [...values].some(v => hasLetter(v) && boundedContains(text, v))),
  )
}

const answerOf = ({ responseBody, responseJson }: KisFact): string =>
  responseBody ?? (responseJson === undefined ? '' : JSON.stringify(responseJson))

/** The refusal `refused` states beside `served` (two personas' answers to one request), or `null`. */
export function redirectRefusalOf(
  routeTemplate: string,
  refused: KisFact,
  served: KisFact,
): RedirectRefusal | null {
  const request = decodedRequestOf(refused)
  if (request.transport !== 'rest' || !request.isReadOperation) return null
  if (refused.method !== served.method) return null
  if (!isRefusingRedirectStatus(refused.status) || !outcomeIsOk(foldStatus(served.status)))
    return null
  if (kisLosslessPathOf(refused) !== kisLosslessPathOf(served)) return null
  if (requestObjectOf(routeTemplate, kisLosslessPathOf(refused)).objectKeys.length === 0)
    return null
  if (authDenialOf(foldOutcome(outcomeExchangeOf(refused))).kind === 'denied') return null
  const location = headerCI(refused.responseHeaders, 'location') ?? ''
  const target = location === '' ? null : URL.parse(location, `${refused.origin}${refused.path}`)
  if (target === null || target.origin !== new URL(refused.origin).origin) return null
  if (pointsAtObject(target, routeTemplate, refused)) return null
  // The longest spelling first, so none leaves a remnant of another; the root path is no text to look for.
  const spellings = [target.href, location, `${target.pathname}${target.search}`, target.pathname]
  const targets = spellings.filter(s => s !== '/').toSorted((a, b) => b.length - a.length)
  if (disclosesServed(refused, served, targets)) return null
  return { location, answer: answerOf(refused) }
}

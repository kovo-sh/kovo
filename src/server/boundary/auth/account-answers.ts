/**
 * The requests of a signed-in page whose answer named the account: when a check cannot tell whether the sign-in worked, the
 * next one to name is one of those. Kovo reads only what it knows of the account, its sign-in name and the `sub` of a token
 * the page sent, and no field name. A hint for a reader, never evidence: the check that names the request decides.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import { readRecord } from '../transport/persona-self-principal.ts'
import { bearerOf, decodeJwtPayload } from './auth-credential-codec.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { requestBodySlots } from './observed-sign-in-operation.ts'
import { carriesTyped, isPageOrData, signInIndex, witnessPathsOn } from './signed-in-page-gets.ts'

/** A request of the page that the app answered `2xx` with the account's sign-in name or user id. */
export interface AccountAnswer {
  readonly method: string
  readonly url: string
}

/** What a reader can name next: a page of the app for `--verify-path`, or only where the page asked (`origin + pathname`). */
export type AccountRead =
  | { readonly kind: 'page'; readonly path: string }
  | { readonly kind: 'address'; readonly method: string; readonly url: string }

/** The user ids in the tokens a request carried. */
function tokenSubjects(exchange: CapturedExchange): string[] {
  const bearer = bearerOf(headerCI(exchange.requestHeaders, 'authorization'))
  const sent = [
    ...(bearer === null ? [] : [bearer]),
    ...requestBodySlots(exchange).map(([, value]) => value),
  ]
  return sent.flatMap(value => decodeJwtPayload(value)?.sub ?? [])
}

/** Every plain value of a JSON answer outside its lists, as text: an entry of a list may be anybody. */
function plainValues(json: unknown): string[] {
  if (json === null || Array.isArray(json)) return []
  return typeof json === 'object' ? Object.values(json).flatMap(plainValues) : [String(json)]
}

function jsonOf(body: string): unknown {
  try {
    return JSON.parse(body)
  } catch {
    return null // a page, or no complete answer: it names nobody here
  }
}

/** A whole number is the id of a row in every table, so it names the user only as the id of the answer's own record. */
const isRowNumber = (id: string): boolean => Number.isInteger(Number(id))

/**
 * The requests after the sign-in whose answer names the account, in page order. `typed`: what Kovo entered into the sign-in
 * form; a request that carries it is a sign-in and never one to send again. `isApp`: whether an origin is the app's own.
 */
export function accountAnswers(
  exchanges: readonly CapturedExchange[],
  typed: readonly string[],
  signInName: string,
  isApp: (origin: string) => boolean,
): AccountAnswer[] {
  const ids = new Set(exchanges.flatMap(tokenSubjects))
  const name = signInName.toLowerCase()
  const names = (body: string, mediaType: string): boolean =>
    plainValues(jsonOf(body)).some(
      text => text.toLowerCase() === name || (ids.has(text) && !isRowNumber(text)),
    ) || ids.has(readRecord(body, mediaType)?.id ?? '')
  const signIn = signInIndex(exchanges, typed)
  if (signIn === -1) return []
  return exchanges.slice(signIn + 1).flatMap(exchange => {
    const { method, url, status, resourceType, responseBody, responseHeaders } = exchange
    const type = Object.entries(responseHeaders).find(
      ([key]) => key.toLowerCase() === 'content-type',
    )
    const asked = isHttp2xxStatus(status ?? null) && isPageOrData(resourceType)
    if (!asked || responseBody === undefined || !isApp(URL.parse(url)?.origin ?? '')) return []
    if (carriesTyped(exchange, typed) || !names(responseBody, String(type?.[1] ?? ''))) return []
    return [{ method: method.toUpperCase(), url }]
  })
}

/**
 * The best of `answers` to name after an undecided check of `checkedPath` on `origin`: a `GET` there, else an address. Null when
 * there is none, or when the check asked the page's own `GET`s itself (`triedGets`) and no other request named the account.
 */
export function accountReadOf(
  answers: readonly AccountAnswer[],
  origin: CanonicalOrigin,
  { checkedPath, triedGets }: { readonly checkedPath: string; readonly triedGets: boolean },
  isSecretFree: (text: string) => boolean,
): AccountRead | null {
  const onApp = (url: string) => URL.parse(url)?.origin === origin
  const gets = answers.filter(({ method, url }) => method === 'GET' && onApp(url))
  const urls = triedGets ? [] : gets.map(({ url }) => url)
  const [path] = witnessPathsOn(urls, origin, checkedPath, isSecretFree)
  if (path !== undefined) return { kind: 'page', path }
  for (const answer of answers) {
    const url = URL.parse(answer.url)
    if (gets.includes(answer) || url === null) continue
    const address = `${url.origin}${url.pathname}`
    const isChecked = address === `${origin}${checkedPath}`
    if (!isChecked && isSecretFree(address))
      return { kind: 'address', method: answer.method, url: address }
  }
  return null
}

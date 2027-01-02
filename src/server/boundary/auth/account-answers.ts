/**
 * The requests of a signed-in page whose answer named the account: when a check cannot tell whether the sign-in worked, the
 * next one to name is one of those. Kovo reads only what it knows of the account, its sign-in name and the `sub` of a token
 * the page sent, and no field name. An app without a server answers nothing of the kind; then it is a record of the user's own,
 * where the lab's gateway holds the app's data. A hint for a reader, never evidence: the check that names the request decides.
 */
import type { LabGateway } from '../../../domain.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import { readRecord } from '../transport/persona-self-principal.ts'
import type { AccountRead } from './account-read.ts'
import { bearerOf, decodeJwtPayload } from './auth-credential-codec.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { requestBodySlots } from './observed-sign-in-operation.ts'
import { carriesTyped, isPageOrData, signInIndex, witnessPagesOn } from './signed-in-page-gets.ts'
import type { AppPage } from './signed-in-page-gets.ts'

/**
 * `answered`: a request of the page that the app answered `2xx` with the account's sign-in name or user id. `record`: the read, at
 * the lab's gateway, of a record that the page asked for under the address it knows.
 */
export interface AccountAnswer {
  readonly kind: 'answered' | 'record'
  readonly method: string
  readonly url: string
}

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

/** The strings that stand in a list, at any depth: a call names the records it wants in one, and what it filters by elsewhere. */
function listed(json: unknown): string[] {
  if (json === null || typeof json !== 'object') return []
  const own = Array.isArray(json) ? json.filter(entry => typeof entry === 'string') : []
  return [...own, ...Object.values(json).flatMap(listed)]
}

/**
 * The records with one of `ids` in their path that `exchange` asked for, as reads at the gateway. The page knows the gateway under
 * another address: there a record is read at its path, or named in a list, in JSON alone or in a form field, by that path without
 * the version in front.
 */
function recordsOf(
  exchange: CapturedExchange,
  gateway: LabGateway,
  ids: ReadonlySet<string>,
): AccountAnswer[] {
  if (gateway.kind === 'none' || gateway.calledAs.kind === 'itself') return []
  const { origin, dataPath } = gateway.calledAs
  const url = URL.parse(exchange.url)
  if (url?.origin !== origin) return []
  const { requestBody: body } = exchange
  const sent =
    body.kind === 'text'
      ? [body.text, ...requestBodySlots(exchange).map(([, value]) => value)].map(jsonOf)
      : []
  const below = `${dataPath.slice(dataPath.indexOf('/', 1) + 1)}/`
  const named = sent.flatMap(listed).filter(name => name.startsWith(below))
  const paths = [
    ...named.map(name => name.slice(below.length).split('/').map(encodeURIComponent)),
    ...(exchange.method.toUpperCase() === 'GET' && url.pathname.startsWith(`${dataPath}/`)
      ? [url.pathname.slice(dataPath.length + 1).split('/')]
      : []),
  ]
  const own = [...ids].filter(id => !isRowNumber(id)).map(encodeURIComponent)
  return paths
    .filter(path => path.some(part => own.includes(part)))
    .map(path => ({
      kind: 'record',
      method: 'GET',
      url: `${gateway.origin}${dataPath}/${path.join('/')}`,
    }))
}

/**
 * The requests after the sign-in whose answer names the account, in page order, and after them the records of `recordsOf`.
 * `typed`: what Kovo entered into the sign-in form; a request that carries it is a sign-in and never one to send again.
 * `isApp`: whether an origin is the app's own.
 */
export function accountAnswers(
  exchanges: readonly CapturedExchange[],
  account: {
    readonly typed: readonly string[]
    readonly signInName: string
    readonly isApp: (origin: string) => boolean
    readonly gateway: LabGateway
  },
): AccountAnswer[] {
  const { typed, signInName, isApp, gateway } = account
  const ids = new Set(exchanges.flatMap(tokenSubjects))
  const name = signInName.toLowerCase()
  const names = (body: string, mediaType: string): boolean =>
    plainValues(jsonOf(body)).some(
      text => text.toLowerCase() === name || (ids.has(text) && !isRowNumber(text)),
    ) || ids.has(readRecord(body, mediaType)?.id ?? '')
  const signIn = signInIndex(exchanges, typed)
  if (signIn === -1) return []
  const after = exchanges.slice(signIn + 1)
  const answered = after.flatMap((exchange): AccountAnswer[] => {
    const { method, url, status, resourceType, responseBody, responseHeaders } = exchange
    const type = Object.entries(responseHeaders).find(
      ([key]) => key.toLowerCase() === 'content-type',
    )
    const asked = isHttp2xxStatus(status ?? null) && isPageOrData(resourceType)
    if (!asked || responseBody === undefined || !isApp(URL.parse(url)?.origin ?? '')) return []
    if (carriesTyped(exchange, typed) || !names(responseBody, String(type?.[1] ?? ''))) return []
    return [{ kind: 'answered', method: method.toUpperCase(), url }]
  })
  return [...answered, ...after.flatMap(exchange => recordsOf(exchange, gateway, ids))]
}

/**
 * The best of `answers` to name after an undecided check of `checked`: a `GET` at one of `origins` (the account's first
 * address comes first), else an address, else a record. Null when there is none, or when the check asked the page's own `GET`s there
 * itself (`triedGets`) and no other request named the account.
 */
export function accountReadOf(
  answers: readonly AccountAnswer[],
  origins: readonly CanonicalOrigin[],
  { checked, triedGets }: { readonly checked: AppPage; readonly triedGets: boolean },
  isSecretFree: (text: string) => boolean,
): AccountRead | null {
  const onApp = (url: string) => origins.some(origin => origin === URL.parse(url)?.origin)
  const gets = answers.filter(
    ({ kind, method, url }) => kind === 'answered' && method === 'GET' && onApp(url),
  )
  const urls = triedGets ? [] : gets.map(({ url }) => url)
  const [page] = witnessPagesOn(urls, origins, checked, isSecretFree)
  if (page !== undefined) {
    const { origin, path } = page
    return { kind: 'page', path, ...(origin === origins[0] ? {} : { origin }) }
  }
  for (const answer of answers) {
    const url = URL.parse(answer.url)
    if (answer.kind === 'record' || gets.includes(answer) || url === null) continue
    const address = `${url.origin}${url.pathname}`
    const isChecked = address === `${checked.origin}${checked.path}`
    if (!isChecked && isSecretFree(address))
      return { kind: 'address', method: answer.method, url: address }
  }
  const records = answers.flatMap(({ kind, url }) => (kind === 'record' ? [url] : []))
  const [record] = witnessPagesOn(records, origins, checked, isSecretFree)
  return record === undefined ? null : { kind: 'record', ...record }
}

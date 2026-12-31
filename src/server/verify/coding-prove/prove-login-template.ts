/**
 * A recorded `kovo.jar()` sign-in as the host may send it again on a jar of its own (`layer: verify`).
 *
 * A login form often carries an anti-forgery token the target issued to that jar alone, so two sign-ins that are otherwise
 * the same request differ in it, and a verbatim replay is refused whatever its password. The template names the one body
 * field that holds such a token and the page that issued it. Two sign-ins are the same when nothing but that token differs;
 * a replay reads the page on its own jar first and sends the token it finds there. No field is known by its name: the value
 * must be the one an earlier page of the same jar serves in a form field of that name, issued to that jar and nobody else.
 */
import { attestedCsrfDigestOf } from '../../boundary/transport/broker-csrf-attestation.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import {
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlTokens,
} from '../../core/http/html-wire-codec.ts'
import { roundAuthJarIdOf } from './prove-auth-jar-transition.ts'
import type { HandleSwap } from './prove-control-replay.ts'
import { pageResolution, resolveCsrfBinding } from './prove-csrf-binding.ts'
import { jsonStringSpelling } from './prove-handle-subst.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import { sameAddress } from './prove-takeover-secrets.ts'
import { isPlainRecord } from './prove-csrf-request-view.ts'
import { tryParseJson } from './support/json-leaves.ts'
import { isWireOk } from './support/wire-reading.ts'

/** The per-jar token of a sign-in: where the target issues it, and the field that carries it. */
type LoginCsrf =
  | { readonly kind: 'none' }
  | { readonly kind: 'bound'; readonly sourcePath: string; readonly field: string }

/** A sign-in with its token, if any, cut out of the body. */
interface DecodedLogin {
  readonly exchange: RecordedProveExchange
  /** The recorded body, {@link TOKEN_SLOT} where the token stood. */
  readonly body: string
  /** The token in that slot and how the body spells one; `null`: it holds none (the broker may have added it itself). */
  readonly token: { readonly value: string; readonly spell: (value: string) => string } | null
}

export interface LoginTemplate {
  readonly request: DecodedLogin
  readonly csrf: LoginCsrf
}

/** No url-encoded or JSON text holds a raw NUL. */
const TOKEN_SLOT = '\0'

const formSpelling = (value: string): string =>
  new URLSearchParams([['', value]]).toString().slice(1)

/** How the body of `login` may spell a field value; none for a body that is neither a form nor JSON. */
function spellingsOf(login: RecordedProveExchange): readonly ((value: string) => string)[] {
  if (login.wireRequestBody !== undefined) return []
  if (hasMediaType(login.rawRequestHeaders, 'application/x-www-form-urlencoded'))
    return [formSpelling, encodeURIComponent]
  return tryParseJson(login.rawRequestBody) === undefined ? [] : [jsonStringSpelling]
}

/** The spelling that stands exactly once in the body of `login` for `value`. */
const spellingOf = (login: RecordedProveExchange, value: string) =>
  spellingsOf(login).find(spell => (login.rawRequestBody ?? '').split(spell(value)).length === 2)

/** What the body of `login` sends as `field`; `undefined`: nothing, or no one text value. */
function sentFieldOf(login: RecordedProveExchange, field: string): string | undefined {
  const body = login.rawRequestBody ?? ''
  if (hasMediaType(login.rawRequestHeaders, 'application/x-www-form-urlencoded')) {
    const sent = new URLSearchParams(body).getAll(field)
    return sent.length === 1 ? sent[0] : undefined
  }
  const json = tryParseJson(body)
  if (!isPlainRecord(json) || !Object.hasOwn(json, field)) return undefined
  const value = json[field]
  return typeof value === 'string' ? value : undefined
}

/**
 * The target issued `value` on `page` to that jar alone: the broker took it for a token, or no exchange off the jar shows
 * it and no request sent before the page answered names it. A constant field and a name the page repeats are neither.
 */
function isIssuedToJar(
  state: RoundState,
  jarId: string,
  page: RecordedProveExchange,
  value: string,
): boolean {
  if (attestedCsrfDigestOf(value) !== null) return true
  const spellings = [
    value,
    formSpelling(value),
    encodeURIComponent(value),
    jsonStringSpelling(value),
  ]
  const holds = (text: string): boolean => spellings.some(s => text.includes(s))
  return !state.exchanges.some(e => {
    const isOnJar = roundAuthJarIdOf(state, e.exchangeId) === jarId
    if (isOnJar && e.seq > page.seq) return false
    const sent = [e.pathAndQuery, e.rawRequestBody ?? '', ...Object.values(e.rawRequestHeaders)]
    if (sent.some(holds)) return true
    return !isOnJar && (holds(e.responseBody) || holds(decodeHtmlWireCharRefs(e.responseBody)))
  })
}

/** The names of the page's form fields and `<meta>` tags. */
const fieldNamesOf = (page: RecordedProveExchange): ReadonlySet<string> =>
  new Set(
    htmlTokens(page.responseBody).flatMap(tag => {
      const name =
        tag.name === 'input' || tag.name === 'meta' ? htmlAttributeOf(tag, 'name') : undefined
      return name === undefined ? [] : [decodeHtmlWireCharRefs(name)]
    }),
  )

/** The template of the sign-in `login`, a hop of a `kovo.jar()`. */
export function loginTemplateOf(state: RoundState, login: RecordedProveExchange): LoginTemplate {
  const body = login.rawRequestBody ?? ''
  const plain: LoginTemplate = {
    request: { exchange: login, body, token: null },
    csrf: { kind: 'none' },
  }
  const jarId = roundAuthJarIdOf(state, login.exchangeId)
  if (jarId === null) return plain
  // A page read again replaces the token of its earlier answer.
  const pages = new Map<string, RecordedProveExchange>()
  for (const e of state.exchanges)
    if (
      roundAuthJarIdOf(state, e.exchangeId) === jarId &&
      e.seq < login.seq &&
      e.method === 'GET' &&
      e.origin === login.origin &&
      isWireOk(e)
    )
      pages.set(e.pathAndQuery, e)
  const issued = [...pages].flatMap(([sourcePath, page]) =>
    [...fieldNamesOf(page)].flatMap(field => {
      const found = pageResolution({ kind: 'form_field', name: field, fromPath: sourcePath }, page)
      return found.kind === 'resolved' && isIssuedToJar(state, jarId, page, found.value)
        ? [{ csrf: { kind: 'bound' as const, sourcePath, field }, value: found.value }]
        : []
    }),
  )
  const sent = issued.filter(({ csrf, value }) => sentFieldOf(login, csrf.field) === value)
  const [token] = sent
  if (token !== undefined) {
    const spell = spellingOf(login, token.value)
    // Two tokens, or two pages that issued the one: picking either would be a guess.
    if (sent.length > 1 || spell === undefined) return plain
    const { csrf, value } = token
    const cut = body.split(spell(value)).join(TOKEN_SLOT)
    return { request: { exchange: login, body: cut, token: { value, spell } }, csrf }
  }
  // The script left the token to the broker, which had it from a page this jar read: reading that page is the whole refresh.
  const [added] = login.wireRequest?.csrf === 'host_bound' ? issued : []
  return added === undefined ? plain : { ...plain, csrf: added.csrf }
}

/** Both sign-ins go to one address and take their token, if any, from the same field of the same page. */
export const isSameForm = (a: LoginTemplate, b: LoginTemplate): boolean =>
  sameAddress(a.request.exchange, b.request.exchange) &&
  (a.csrf.kind === 'bound'
    ? b.csrf.kind === 'bound' &&
      a.csrf.sourcePath === b.csrf.sourcePath &&
      a.csrf.field === b.csrf.field
    : b.csrf.kind === 'none')

/** Both are the same request but for the token each one's own jar was issued. */
export const isSameLogin = (a: LoginTemplate, b: LoginTemplate): boolean =>
  isSameForm(a, b) && a.request.body === b.request.body

/**
 * Read the token of `template` on the jar `send` rides: the swap that puts it in the sign-in's place (none for a template
 * without one). `null`: the page served this jar no such token.
 */
export async function refreshLoginToken(
  { request, csrf }: LoginTemplate,
  send: (req: ProveHttpRequest) => Promise<RecordedProveExchange>,
): Promise<readonly HandleSwap[] | null> {
  if (csrf.kind === 'none') return []
  const { exchange, token } = request
  const found = await resolveCsrfBinding(
    { kind: 'form_field', name: csrf.field, fromPath: csrf.sourcePath },
    {
      read: path => send({ method: 'GET', url: new URL(path, exchange.origin).href }),
      issued: () => [],
    },
  )
  if (found.kind !== 'resolved') return null
  return token === null ? [] : [[token.spell(token.value), token.spell(found.value)]]
}

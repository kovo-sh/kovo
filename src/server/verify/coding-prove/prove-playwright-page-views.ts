/**
 * Script views of what a live page hands out (`layer: verify`): responses, requests, routes, dialogs, console messages
 * and errors. Every string is masked (`PageIo`), and no view holds a live Playwright object.
 */
import {
  ROUTE_FULFILL_FORBIDDEN,
  RouteFulfillForbiddenError,
} from '../../boundary/browser/scoped-browser-live-locator.ts'
import type {
  LivePageEvents,
  ScopedLiveRequest,
  ScopedLiveResponse,
  ScopedLiveRoute,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { liveResponseRoundExchange } from '../../boundary/browser/scoped-browser-live-page.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { bindDiffPageResponse } from './prove-diff.ts'
import {
  deniedPageMethodMessage,
  KOVO_PAGE_POLICY,
  type KovoRequestMethod,
  type KovoResponseMethod,
  type KovoRouteMethod,
} from './prove-page-policy.ts'
import { registerPageRequestHandle } from './prove-page-request-replay.ts'
import {
  misuse,
  optionsOf,
  recordArmActionTranscript,
  type ActionSite,
} from './prove-playwright-page-call.ts'
import { stringArg, type PageIo } from './prove-playwright-page-io.ts'
import type { KovoPageRequest, KovoPageResponse } from './prove-playwright-page-wrap.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

export const ROUTE_USAGE =
  "await page.route('**/api/**', route => route.continue({ headers })) (glob string; continue or abort, never fulfill)"

export type Members = Record<string, unknown>

/** The refusals of `receiver`'s denied methods (`''` = the page): each names what to run instead. */
export function deniedMembers(receiver: string): Members {
  const prefix = receiver === '' ? '' : `${receiver}.`
  const refusals = Object.entries(KOVO_PAGE_POLICY).flatMap(([key, policy]) => {
    const name = key.slice(prefix.length)
    if (policy.deny === undefined || !key.startsWith(prefix) || name.includes('.')) return []
    const refuse = (): never => misuse(deniedPageMethodMessage(key) ?? key)
    return [[name, policy.sync === true ? refuse : async (): Promise<never> => refuse()]]
  })
  return Object.fromEntries(refusals)
}

export function responseOf(r: ScopedLiveResponse, io: PageIo): KovoPageResponse {
  const text = async () => io.mask(await r.text())
  const response: KovoPageResponse = Object.freeze({
    status: () => r.status,
    ok: () => r.ok,
    url: () => io.mask(r.url),
    headers: () => io.headers(r.headers()),
    text,
    json: async () => wireJsonValue(await text(), 'response.json()'),
    body: async () => maskBytes(await r.body(), io),
    request: () => requestOf(r.request(), io),
  } satisfies Record<KovoResponseMethod, unknown>)
  bindDiffPageResponse(response, liveResponseRoundExchange(r))
  return response
}

function wireJsonValue(body: string, what: string): unknown {
  const wj = parseWireJsonText(body)
  switch (wj.kind) {
    case 'unique':
      return wj.value
    case 'duplicate_key':
      throw new SyntaxError(
        `${what}: repeated JSON key at ${wj.duplicatePaths.join(', ')}; read the raw text instead`,
      )
    case 'invalid_or_truncated':
      throw new SyntaxError(`${what}: body is not a complete JSON document (${wj.reason})`)
    default:
      return assertNever(wj)
  }
}

export const maybeResponseOf = (
  r: ScopedLiveResponse | null,
  io: PageIo,
): KovoPageResponse | null => (r === null ? null : responseOf(r, io))

/** Body bytes masked like `postData`: a UTF-8 body as text, any other byte for byte through its latin1 view. */
function maskBytes(bytes: Uint8Array, io: PageIo): Uint8Array {
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const utf8 = buf.toString('utf8')
  if (Buffer.from(utf8, 'utf8').equals(buf)) return Buffer.from(io.mask(utf8), 'utf8')
  return Buffer.from(io.mask(buf.toString('latin1')), 'latin1')
}

/** Playwright `request.postDataJSON()` over the masked body: a url-encoded form as a record, anything else as JSON. */
function postDataJsonOf(r: ScopedLiveRequest, io: PageIo): unknown {
  const body = io.maskOrNull(r.postData())
  if (body === null) return null
  if (!hasMediaType(r.headers(), 'application/x-www-form-urlencoded'))
    return wireJsonValue(body, 'request.postDataJSON()')
  const form = parseDecodedFormUrlEncodedPlane(body)
  if (form.kind === 'malformed_percent_encoding')
    throw new SyntaxError('request.postDataJSON(): malformed url-encoded body; read postData()')
  return Object.fromEntries(form.entries)
}

/** The frozen script view of `r`, registered for `user.fetch(req)` replay under the page's round. */
export function requestOf(r: ScopedLiveRequest, io: PageIo): KovoPageRequest {
  const view: KovoPageRequest = Object.freeze({
    url: () => io.mask(r.url()),
    method: () => r.method(),
    headers: () => io.headers(r.headers()),
    postData: () => io.maskOrNull(r.postData()),
    postDataJSON: () => postDataJsonOf(r, io),
    postDataBuffer: () => {
      const bytes = r.postDataBuffer()
      return bytes === null ? null : maskBytes(bytes, io)
    },
    resourceType: () => r.resourceType(),
  } satisfies Record<KovoRequestMethod, unknown>)
  registerPageRequestHandle(view, r, io.roundId)
  return view
}

function continueOverridesOf(raw: unknown, io: PageIo) {
  const o = optionsOf(raw, ['url', 'method', 'headers', 'postData'], 'route.continue')
  const headers =
    o.headers === undefined
      ? undefined
      : Object.fromEntries(
          [...new Headers(o.headers as ConstructorParameters<typeof Headers>[0])].map(([k, v]) => [
            k,
            io.text(v, `route.continue header ${k}`),
          ]),
        )
  return {
    ...(o.url !== undefined ? { url: io.url(o.url, ROUTE_USAGE) } : {}),
    ...(o.method !== undefined ? { method: stringArg(o.method, 'route.continue method') } : {}),
    ...(headers !== undefined ? { headers } : {}),
    ...(o.postData !== undefined
      ? { postData: io.text(o.postData, 'route.continue postData') }
      : {}),
  }
}

export function routeOf(route: ScopedLiveRoute, io: PageIo, site: ActionSite) {
  const request = requestOf(route.request(), io)
  const target = [route.request().method(), route.request().url()]
  return Object.freeze({
    ...deniedMembers('route'),
    request: () => request,
    continue: async (overrides?: unknown) => {
      const resolved = continueOverridesOf(overrides, io)
      recordArmActionTranscript(site, 'route.continue', [...target, resolved])
      return route.continue(resolved)
    },
    abort: async (errorCode?: unknown) => {
      const code =
        errorCode === undefined ? undefined : stringArg(errorCode, 'route.abort errorCode')
      recordArmActionTranscript(site, 'route.abort', [...target, code ?? null])
      return route.abort(code)
    },
    fulfill: async (): Promise<never> => {
      try {
        return await route.fulfill()
      } catch (err) {
        if (!(err instanceof RouteFulfillForbiddenError)) throw err
        throw new ProveSandboxApiMisuseError(
          `live page: ${err.message}`,
          ROUTE_USAGE,
          ROUTE_FULFILL_FORBIDDEN,
        )
      }
    },
  } satisfies Record<KovoRouteMethod | 'fulfill', unknown>)
}

export function dialogOf(d: LivePageEvents['dialog'], io: PageIo, site: ActionSite) {
  return Object.freeze({
    type: () => d.type(),
    message: () => io.mask(d.message()),
    defaultValue: () => io.mask(d.defaultValue()),
    accept: async (promptText?: unknown) => {
      const text =
        promptText === undefined ? undefined : io.text(promptText, 'dialog.accept promptText')
      recordArmActionTranscript(site, 'dialog.accept', [d.type(), text ?? null])
      return d.accept(text)
    },
    dismiss: () => {
      recordArmActionTranscript(site, 'dialog.dismiss', [d.type()])
      return d.dismiss()
    },
  })
}

export const consoleMessageOf = (m: LivePageEvents['console'], io: PageIo) => {
  const { url, lineNumber, columnNumber } = m.location()
  return Object.freeze({
    type: () => m.type(),
    text: () => io.mask(m.text()),
    location: () => Object.freeze({ url: io.mask(url), lineNumber, columnNumber }),
  })
}

export const pageErrorOf = (e: LivePageEvents['pageerror'], io: PageIo) =>
  Object.freeze({
    name: io.mask(e.name),
    message: io.mask(e.message),
    stack: io.maskOrNull(e.stack),
  })

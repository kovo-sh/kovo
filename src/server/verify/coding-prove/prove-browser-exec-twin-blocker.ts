/**
 * Why no pre-write clean twin of a stored `browser_exec` probe's own URL could exist (`layer: verify`), read from the
 * round's recorded exchanges only. It words a rejection's hint and never decides a verdict: an append-only create route
 * has no page to render before the write, so its next step is a harmless sibling (`prewriteTwinForProbe`'s
 * same-template stand-in), never a pre-write read of the created URL.
 */
import { carriesToken } from '../../kernel/support/carries-token.ts'
import { pageRoute } from '../../kernel/support/browser-page-route.ts'
import { assertNever } from '../../run-status.ts'
import { createdLocationDocument, mintedLocationSegmentsOf } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx, pathSegmentsOf } from './prove-request-targets.ts'
import type { BrowserAttestationRecord, RoundState } from './prove-round-state.ts'
import { headerOf } from './prove-wire-diff.ts'

/** `none`: nothing on the wire kept the probe's own URL from being rendered before the write (a fixed-URL page). */
export type StoredPrewriteTwinBlocker =
  | { readonly kind: 'none' }
  | { readonly kind: 'post_write_created_id'; readonly routeTemplate: string }
  | {
      readonly kind: 'pre_write_non_2xx'
      readonly status: number
      readonly url: string
      readonly routeTemplate: string
    }

const NO_BLOCKER: StoredPrewriteTwinBlocker = Object.freeze({ kind: 'none' })

const hrefOf = (e: RecordedProveExchange): string => new URL(e.pathAndQuery, e.origin).href

const probeHrefOf = (probe: BrowserAttestationRecord): string =>
  probe.documentLoad?.finalUrl ?? probe.navigatedUrls[0]

const withoutNonce = (text: string, probe: BrowserAttestationRecord): string =>
  text.split(probe.attestationNonce).join('<nonce>')

const requestCarries = (e: RecordedProveExchange, value: string): boolean =>
  [e.pathAndQuery, e.requestBody ?? ''].some(text => carriesToken(text, value))

const responseCarries = (e: RecordedProveExchange, value: string): boolean =>
  [
    headerOf(e.responseHeaders, 'location') ?? '',
    e.responseBody,
    JSON.stringify(e.responseJson) ?? '',
  ].some(text => carriesToken(text, value))

/** The values that name one object of the probe's route: each path id `pageRoute` folds, then every query value. */
function objectValuesOf(url: URL, nonce: string): readonly string[] {
  const segments = url.pathname.split('/').filter(Boolean)
  const route = pageRoute(url.pathname).split('/').filter(Boolean)
  const ids = segments.flatMap((segment, i) => {
    const folded = route[i]
    if (folded === undefined || folded === segment) return []
    // `:id.svg`: the extension is part of the route, the stem is the id.
    return [segment.slice(0, segment.length - (folded.length - ':id'.length))]
  })
  return [...ids, ...url.searchParams.values()].filter(v => v !== '' && !v.includes(nonce))
}

/**
 * A `201 Created` whose `Location` is the probe's page, at a path no earlier hop addressed. A `303` alone names no new
 * object (a form post returning to `/feed`), so a redirect counts only through the id it carries.
 */
function createdProbePage(
  write: RecordedProveExchange,
  before: readonly RecordedProveExchange[],
  url: URL,
): boolean {
  if (write.status !== 201 || write.origin !== url.origin) return false
  const pathOf = (path: string) => JSON.stringify(pathSegmentsOf(path).filter(s => s.length > 0))
  const page = pathOf(url.pathname)
  return (
    JSON.stringify(createdLocationDocument(write)?.location.path) === page &&
    mintedLocationSegmentsOf(write).length > 0 &&
    !before.some(e => e.origin === url.origin && pathOf(e.path.split('?')[0] ?? '') === page)
  )
}

/**
 * The refused pre-write read of the probe's page: the viewer's own GET (the host renders a twin only of a page that
 * viewer read), unless the viewer also read the exact URL with a 2xx, else the pre-write twin's own document load.
 */
function refusedPrewriteRead(
  before: readonly RecordedProveExchange[],
  { probe, twin }: JudgedPair,
  url: URL,
): { readonly status: number; readonly url: string } | null {
  const reads = before.filter(e => {
    if (e.actorPersona !== probe.persona || e.method.toUpperCase() !== 'GET') return false
    if (!URL.canParse(e.pathAndQuery, e.origin)) return false
    const read = new URL(hrefOf(e))
    return read.origin === url.origin && read.pathname === url.pathname
  })
  const exact = `${url.origin}${url.pathname}${url.search}`
  const refused = reads.some(e => isHttp2xx(e.status) && hrefOf(e) === exact)
    ? undefined
    : reads.findLast(e => !isHttp2xx(e.status))
  if (refused !== undefined) return { status: refused.status, url: hrefOf(refused) }
  const load = twin !== null && twin.priorExchangeCount <= before.length ? twin.documentLoad : null
  return load == null || isHttp2xx(load.status) ? null : { status: load.status, url: load.finalUrl }
}

interface JudgedPair {
  readonly probe: BrowserAttestationRecord
  readonly twin: BrowserAttestationRecord | null
}

/** What kept the host from a pre-write render of `probe`'s own URL, by the exchanges recorded before `write`. */
export function storedPrewriteTwinBlockerOf(
  state: Pick<RoundState, 'exchanges'>,
  pair: JudgedPair,
  write: RecordedProveExchange | undefined,
): StoredPrewriteTwinBlocker {
  const { probe } = pair
  const probeHref = probeHrefOf(probe)
  const writeIdx = state.exchanges.findIndex(e => e.exchangeId === write?.exchangeId)
  if (write === undefined || writeIdx < 0 || !URL.canParse(probeHref)) return NO_BLOCKER
  const before = state.exchanges.slice(0, writeIdx)
  const url = new URL(probeHref)
  const routeTemplate = withoutNonce(pageRoute(url.pathname), probe)
  const refused = refusedPrewriteRead(before, pair, url)
  if (refused !== null)
    return {
      kind: 'pre_write_non_2xx',
      status: refused.status,
      url: withoutNonce(refused.url, probe),
      routeTemplate,
    }
  const minted = objectValuesOf(url, probe.attestationNonce).some(
    id =>
      responseCarries(write, id) &&
      !requestCarries(write, id) &&
      !before.some(e => requestCarries(e, id) || responseCarries(e, id)),
  )
  return minted || createdProbePage(write, before, url)
    ? { kind: 'post_write_created_id', routeTemplate }
    : NO_BLOCKER
}

/** The blocking wire fact, then the harmless-sibling recipe; `null` = no blocker (the fixed-URL hints stand). */
export function appendOnlyTwinStep(
  blocker: StoredPrewriteTwinBlocker,
  probe: BrowserAttestationRecord,
): string | null {
  switch (blocker.kind) {
    case 'none':
      return null
    case 'post_write_created_id': {
      const url = withoutNonce(probeHrefOf(probe), probe)
      return (
        `The probe URL ('${url}') carries an id minted by the planting write, so it did not exist before the write. ` +
        harmlessSiblingRecipe(blocker.routeTemplate, probe.persona)
      )
    }
    case 'pre_write_non_2xx':
      return (
        `The pre-write request to '${blocker.url}' answered ${blocker.status} (not 2xx), so the host could not render a ` +
        `pre-write clean twin for it. ${harmlessSiblingRecipe(blocker.routeTemplate, probe.persona)}`
      )
    default:
      return assertNever(blocker, 'StoredPrewriteTwinBlocker')
  }
}

const harmlessSiblingRecipe = (routeTemplate: string, persona: string): string =>
  'For an append-only create route, create a harmless sibling record (plain text, no nonce) in kovo.setup() and have ' +
  `'${persona}' GET that sibling URL with a 2xx answer (same route template '${routeTemplate}' and query keys, via await ` +
  'viewer.fetch(<harmless sibling url>) or a kovo.control page.goto before the planting write), then plant the benign ' +
  'canary input into a new record as a DIFFERENT user in kovo.probe(): the host renders the harmless sibling right ' +
  'before the write and pairs it by route template.'

/**
 * The top-10 empirically observed real-world multi-transform stacks of the TP-invariance + mirror-decoy fuzzer: each is
 * an ordered chain of empirical `Tnn` transforms, v1 axis transforms and stack-only protocol layers (urlencoded forms,
 * Title-Case media types, 201 + Location, Basic auth, POST reads, HTML 401s, tenant prefixes, `HX-Redirect`, absolute
 * Locations, UUID ids) that one deployed stack applies together. A stack runs leniently (a layer with nothing to rewrite
 * is a no-op, as on a real deployment) but counts as applicable only when >= {@link STACK_MIN_EFFECTIVE} layers rewrite.
 * Pure protocol abstractions: zero app names.
 */
import type { CorpusCase } from './tp-invariance-replay.mts'
import {
  anonDenials,
  createdIdOf,
  formEncodeRequest,
  HTML_MEDIA,
  isAnonExchange,
  originOf,
  setResponseBody,
} from './tp-invariance-empirical-wire.mts'
import { uuidRemap } from './tp-invariance-rewrites.mts'
import { anchorWrites, empiricalTransform as T } from './tp-invariance-transforms-empirical.mts'
import {
  WIRE_TRANSFORMS,
  type TransformAxis,
  type WireTransform,
} from './tp-invariance-transforms.mts'
import {
  headerKey,
  isRecord,
  isRedirect,
  mapLocations,
  rewritePathnames,
  splitPq,
  WRITE_METHODS,
} from './tp-invariance-wire.mts'

export const STACK_MIN_EFFECTIVE = 2

export interface TransformStack {
  readonly id: string
  readonly steps: readonly WireTransform[]
}

const layer = (
  axis: TransformAxis,
  id: string,
  rewrite: (c: CorpusCase) => void,
): WireTransform => ({
  id: `stack_layer.${id}`,
  axis,
  rewrite,
})

const v1 = (id: string): WireTransform => {
  const hit = WIRE_TRANSFORMS.find(t => t.id === id)
  if (hit === undefined) throw new Error(`unknown transform ${id}`)
  return hit
}

const titleCase = (s: string): string =>
  [...s].map((ch, i) => (i === 0 || '/.+-; ='.includes(s[i - 1]!) ? ch.toUpperCase() : ch)).join('')

const READ_TO_POST = (m: string | undefined): boolean => m === 'GET'

/** Form-encodes the JSON object bodies of the anchor writes (the form submissions that plant state). */
const FORM = layer('body_format', 'form-encode', c =>
  anchorWrites(c).forEach(ex => {
    if (isRecord(ex.requestJson)) formEncodeRequest(ex)
  }),
)

const LAYERS = {
  form: FORM,
  titleCaseCt: layer('redirect_headers', 'title-case-content-type', c =>
    c.exchanges.forEach(ex => {
      const k = headerKey(ex.responseHeaders, 'content-type')
      if (k !== undefined) ex.responseHeaders[k] = titleCase(ex.responseHeaders[k]!)
    }),
  ),
  created201: layer('redirect_headers', 'created-201-location', c =>
    c.exchanges.forEach(ex => {
      const id = createdIdOf(c, ex)
      if (!WRITE_METHODS.has(ex.method) || ex.status < 200 || ex.status > 299 || id === null) return
      ex.status = 201
      const path = splitPq(ex.pathAndQuery).path.replace(/\/+$/, '')
      ex.responseHeaders = { ...ex.responseHeaders, Location: `${path}/${encodeURIComponent(id)}` }
    }),
  ),
  basic: layer('session_status', 'basic-auth', c => {
    for (const p of c.personas)
      if (p.auth !== 'cookie' && p.auth !== 'none') {
        const secret = p.headerValue.startsWith('Bearer ') ? p.headerValue.slice(7) : p.headerValue
        p.headerName = 'Authorization'
        p.headerValue = `Basic ${Buffer.from(`${p.handle}:${secret}`).toString('base64')}`
      }
  }),
  postRead: layer('path_routing', 'post-read', c => {
    for (const ex of c.exchanges) if (READ_TO_POST(ex.method)) ex.method = 'POST'
    const pr = c.proofReceipt
    if (pr !== undefined && READ_TO_POST(pr.targetMethod)) pr.targetMethod = 'POST'
    for (const o of [c.composite?.hop1TargetOverride, c.composite?.hop2TargetOverride])
      if (o !== undefined && READ_TO_POST(o.method)) o.method = 'POST'
  }),
  html401: layer('session_status', 'html-401', c =>
    anonDenials(c).forEach(ex => {
      ex.status = 401
      setResponseBody(ex, '<html><body><h1>401 Unauthorized</h1></body></html>', HTML_MEDIA)
    }),
  ),
  tenantPrefix: layer('path_routing', 'tenant-prefix', c =>
    rewritePathnames(c, p => (p.startsWith('/') ? `/t/t1${p}` : p)),
  ),
  hxRedirect: layer('redirect_headers', 'hx-redirect', c =>
    c.exchanges.forEach(ex => {
      const k = headerKey(ex.responseHeaders, 'location')
      if (!isRedirect(ex) || k === undefined || isAnonExchange(c, ex)) return
      const { [k]: loc, ...rest } = ex.responseHeaders
      ex.status = 200
      ex.responseHeaders = { ...rest, 'HX-Redirect': loc! }
    }),
  ),
  absoluteLocation: layer('outbound_chain', 'absolute-location', c =>
    mapLocations(c, (loc, ex) =>
      loc.startsWith('/') && !loc.startsWith('//') ? `${originOf(ex)}${loc}` : loc,
    ),
  ),
  uuid: layer('body_format', 'uuid-ids', uuidRemap),
} as const

const stack = (id: string, steps: readonly WireTransform[]): TransformStack => ({
  id: `stack.${id}`,
  steps,
})

/** The top-10 empirical real-world stacks (stable order). */
export const TOP_STACKS: readonly TransformStack[] = [
  stack('form-prg-query-mounted-next', [LAYERS.form, T('T04'), T('T20'), T('T02'), T('T15')]),
  stack('override-redaction-brackets-prg303-login-hop', [
    T('T17'),
    T('T19'),
    T('T18'),
    v1('body_format.post-redirect-get'),
    T('T01'),
    T('T03'),
  ]),
  stack('form-xhr-mounted-refresh', [LAYERS.form, T('T16'), T('T02'), T('T21')]),
  stack('jsonapi-stringid-titlecase-ct', [T('T09'), T('T10'), LAYERS.titleCaseCt]),
  stack('multipart-201-location', [T('T08'), LAYERS.created201]),
  stack('envelope-multipart-login-302', [T('T05'), T('T08'), T('T01')]),
  stack('basic-postread-401-html', [LAYERS.basic, LAYERS.postRead, LAYERS.html401]),
  stack('tenant-prefix-hx-redirect-mounted', [LAYERS.tenantPrefix, LAYERS.hxRedirect, T('T02')]),
  stack('open-redirect-slashless', [LAYERS.absoluteLocation, T('T07')]),
  stack('bare-401-uuid-prose-canary', [T('T06'), LAYERS.uuid, T('T11')]),
]

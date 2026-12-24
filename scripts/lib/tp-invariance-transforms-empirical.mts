/**
 * The 26 empirical real-world wire transforms (`T01`-`T26`) of the TP-invariance + mirror-decoy fuzzer: encodings real
 * stacks were observed serving for the same authorization behavior (login-redirect denial grammars, PRG Location
 * shapes, envelope / bare denials, slashless special-scheme Locations, multipart / bracketed / method-override request
 * bodies, JSON:API envelopes, stringified ids, prose-embedded canaries, UJS script responses, HTML canary contexts,
 * redirect refresh bodies, Content-Type lies ...). Each transform keeps the authorization facts intact, so a confirmed TP
 * should survive (a drop is an FN death-map row) and a rejecting clean twin must stay rejected (strict 0.0% FP).
 * Pure protocol abstractions: zero app names, zero framework hardcoding, zero semantic keyword matching. Host order is
 * never permuted: added exchanges go after every recorded exchange (`T23`: before every recorded exchange).
 * `T23`-`T26` rewrite no recorded exchange: they add the benign background traffic a real session records around the
 * proof (`tp-invariance-noise-wire.mts`), none of which carries a canary, a victim id or a capability.
 */
import type { CorpusCase, CorpusExchange } from './tp-invariance-replay.mts'
import type { TransformAxis, WireTransform } from './tp-invariance-transforms.mts'
import {
  anonDenials,
  canaryTokensOf,
  createdIdOf,
  dropRequestHeader,
  escapeAttr,
  formEncodeRequest,
  formText,
  FORM_MEDIA,
  freshExchangeId,
  HTML_MEDIA,
  insertIntoBody,
  isAnonExchange,
  isIdKey,
  isIdSegment,
  loginPage,
  originOf,
  READ_METHODS,
  refreshPage,
  requestFields,
  setRequestHeader,
  setResponseBody,
  targetIdOf,
  variantOf,
} from './tp-invariance-empirical-wire.mts'
import {
  noiseMetadataRead,
  noiseNotFoundPage,
  noisePostProbeWrite,
  noiseSiblingRead,
} from './tp-invariance-noise-wire.mts'
import {
  appendQuery,
  deepMapJson,
  headerKey,
  isHtmlExchange,
  isRecord,
  isRedirect,
  mapJsonBodies,
  parseJsonBody,
  rewriteRequestTargets,
  segmentsOf,
  setContentType,
  splitAbsoluteUrl,
  splitPq,
  WRITE_METHODS,
} from './tp-invariance-wire.mts'

const e = (axis: TransformAxis, id: string, rewrite: (c: CorpusCase) => void): WireTransform => ({
  id: `${axis}.${id}`,
  axis,
  rewrite,
})

const pct = encodeURIComponent
const loginLocation = (ex: CorpusExchange): string => `/login/?next=${pct(ex.pathAndQuery)}`

/** Rewrites a denied anonymous control into an empty-bodied HTML 302 to `location`. */
function redirectDenial(ex: CorpusExchange, location: string, body = ''): void {
  ex.status = 302
  ex.responseHeaders = { ...ex.responseHeaders, Location: location }
  const loc = headerKey(ex.responseHeaders, 'location')
  if (loc !== undefined && loc !== 'Location') delete ex.responseHeaders[loc]
  setResponseBody(ex, body, HTML_MEDIA)
}

/** Appends an anonymous `GET /login/` HTML password form after every recorded exchange (fresh exchange id). */
function appendLoginHop(c: CorpusCase, arm: CorpusExchange['arm'], hidden: string): void {
  const denial = anonDenials(c)[0] ?? c.exchanges.find(ex => ex.persona === null)
  if (denial === undefined) return
  c.exchanges.push({
    id: freshExchangeId(c, `${denial.id}_login`),
    arm,
    method: 'GET',
    pathAndQuery: '/login/',
    persona: null,
    status: 200,
    mediaType: 'text/html',
    responseHeaders: { 'Content-Type': HTML_MEDIA },
    body: loginPage(hidden),
    ...(denial.originOverride !== undefined ? { originOverride: denial.originOverride } : {}),
  })
}

// ---------------------------------------------------------------- T01 / T02 / T03: login-redirect denial grammars
function t02Mounted(c: CorpusCase): void {
  const shape = variantOf(c, 'T02', 3)
  for (const ex of anonDenials(c)) {
    const seg0 = segmentsOf(splitPq(ex.pathAndQuery).path)[0]
    if (shape === 0 && seg0 !== undefined)
      redirectDenial(ex, `/${seg0}/login/?next=${pct(ex.pathAndQuery)}`)
    else if (shape === 2) redirectDenial(ex, `/en/1/1-login/?next=${pct(ex.pathAndQuery)}`)
    else {
      const loc = `${originOf(ex)}/admin/login`
      redirectDenial(ex, loc, refreshPage(loc))
    }
  }
}

// ---------------------------------------------------------------- T04: PRG Location shapes
function t04Prg(c: CorpusCase): void {
  const shape = variantOf(c, 'T04', 6)
  for (const ex of c.exchanges) {
    if (!WRITE_METHODS.has(ex.method) || (ex.status !== 200 && ex.status !== 201)) continue
    const id = createdIdOf(c, ex)
    if (id === null) continue
    const path = splitPq(ex.pathAndQuery).path.replace(/\/+$/, '')
    const own = `${path}/${pct(id)}`
    if (shape === 5) {
      ex.status = 200
      ex.responseHeaders = { ...ex.responseHeaders, 'HX-Redirect': own }
    } else {
      const patch = ex.method === 'PATCH' || ex.method === 'PUT'
      const loc = [
        `${own}/change/`,
        `${originOf(ex)}${patch ? path : `${own}/`}`,
        `${own}/?language=en&return=${pct(path)}`,
        `${path}/1/child/${pct(id)}`,
        `${path}/1/${pct(id)}`,
      ][shape]!
      ex.status = shape === 1 ? 303 : 302
      ex.responseHeaders = { ...ex.responseHeaders, Location: loc }
    }
    setResponseBody(ex, '', HTML_MEDIA)
  }
}

// ---------------------------------------------------------------- T07: slashless special-scheme Location
function t07Slashless(c: CorpusCase): void {
  const single = variantOf(c, 'T07', 2) === 1
  for (const ex of c.exchanges) {
    const k = headerKey(ex.responseHeaders, 'location')
    if (ex.arm !== 'probe' || !isRedirect(ex) || k === undefined) continue
    const loc = ex.responseHeaders[k]!
    const parts = splitAbsoluteUrl(loc)
    if (parts === null) continue
    const authority = loc.slice(loc.indexOf('://') + 3)
    ex.responseHeaders[k] = `${parts.scheme}:${single ? '/' : ''}${authority}`
  }
}

// ---------------------------------------------------------------- T08 / T17 / T18 / T19: request-body encodings
/** The anchor writes: state-planting `setup` writes (never the probe or a control, whose bodies carry the claim). */
export const anchorWrites = (c: CorpusCase): CorpusExchange[] =>
  c.exchanges.filter(ex => ex.arm === 'setup' && WRITE_METHODS.has(ex.method))

function t08Multipart(c: CorpusCase): void {
  for (const ex of anchorWrites(c)) {
    if (!isRecord(ex.requestJson) && typeof ex.requestJson !== 'string') continue
    const fields = requestFields(ex.requestJson)
    if (fields === null || fields.length === 0) continue
    ex.requestJson = fields.map(([k, v]) => `--part name="${k}"\r\n${v}`).join('\r\n')
    dropRequestHeader(ex, 'content-type')
  }
}

const OVERRIDDEN = new Set(['PATCH', 'PUT', 'DELETE'])
function t17MethodOverride(c: CorpusCase): void {
  // A target names a recorded request, so its verb follows that request (the probe first): a request that keeps its verb
  // (a JSON body is no form submission) keeps its target too. Bound before any verb is rewritten.
  const byProbe = [...c.exchanges].sort(
    (a, b) => Number(b.arm === 'probe') - Number(a.arm === 'probe'),
  )
  const follow = (
    method: string | undefined,
    pq: string | undefined,
    set: (m: string) => void,
  ): (() => void) => {
    const named = byProbe.find(
      ex => ex.method === method && (pq === undefined || ex.pathAndQuery === pq),
    )
    return () => {
      if (named !== undefined) set(named.method)
    }
  }
  const pr = c.proofReceipt
  const targets = [
    ...(pr ? [follow(pr.targetMethod, pr.targetPathAndQuery, m => (pr.targetMethod = m))] : []),
    ...[c.composite?.hop1TargetOverride, c.composite?.hop2TargetOverride].flatMap(o =>
      o ? [follow(o.method, o.pathAndQuery, m => (o.method = m))] : [],
    ),
  ]
  for (const ex of c.exchanges) {
    if (!OVERRIDDEN.has(ex.method)) continue
    const verb = ex.method
    if (ex.requestJson !== undefined && typeof ex.requestJson !== 'string') continue // form requests only
    const rest = ex.requestJson === undefined ? '' : formText(ex.requestJson)
    if (rest === null) continue
    ex.method = 'POST'
    ex.requestJson = `_method=${verb}${rest === '' ? '' : `&${rest}`}`
    setRequestHeader(ex, 'Content-Type', FORM_MEDIA)
  }
  for (const retarget of targets) retarget()
}

function t18Brackets(c: CorpusCase): void {
  for (const ex of c.exchanges)
    if (typeof ex.requestJson === 'string') formEncodeRequest(ex, k => `model%5B${k}%5D`)
  rewriteRequestTargets(c, pq => {
    const { path, query } = splitPq(pq)
    if (query === '') return pq
    const pairs = query
      .slice(1)
      .split('&')
      .map(pair => {
        const i = pair.indexOf('=')
        const k = i < 0 ? pair : pair.slice(0, i)
        return isIdKey(k) ? `filter%5B${k}%5D${i < 0 ? '' : pair.slice(i)}` : pair
      })
    return `${path}?${pairs.join('&')}`
  })
}

const PLACEHOLDER = '[persona:x:secret]'
function t19Redaction(c: CorpusCase): void {
  for (const ex of c.exchanges) {
    if (typeof ex.requestJson === 'string' && ex.requestJson.includes('='))
      ex.requestJson = `[redacted]&${ex.requestJson}`
    if (WRITE_METHODS.has(ex.method)) setRequestHeader(ex, 'X-CSRF-Token', PLACEHOLDER)
    if (isHtmlExchange(ex) && ex.body)
      ex.body = insertIntoBody(
        ex.body,
        `<input type="hidden" name="csrf_token" value="${PLACEHOLDER}">`,
      )
  }
}

// ---------------------------------------------------------------- T09 / T10 / T11 / T12: response-body encodings
function jsonApiResource(v: unknown, type: string): unknown {
  if (!isRecord(v) || !('id' in v) || (typeof v.id !== 'number' && typeof v.id !== 'string'))
    return null
  const { id, ...attributes } = v
  return { type, id: String(id), attributes }
}

function t09JsonApi(c: CorpusCase): void {
  for (const ex of c.exchanges) {
    const parsed = parseJsonBody(ex.body)
    if (!parsed.ok) continue
    const type = segmentsOf(splitPq(ex.pathAndQuery).path).find(s => !isIdSegment(s))
    const t = type ?? 'resources'
    const data = Array.isArray(parsed.value)
      ? parsed.value.map(x => jsonApiResource(x, t))
      : jsonApiResource(parsed.value, t)
    if (data === null || (Array.isArray(data) && (data.length === 0 || data.includes(null))))
      continue
    ex.body = JSON.stringify({ data })
    setContentType(ex, 'application/vnd.api+json')
  }
}

function stringifyIds(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(stringifyIds)
  if (!isRecord(v)) return v
  return Object.fromEntries(
    Object.entries(v).map(([k, x]) => [
      k,
      typeof x === 'number' && isIdKey(k) ? String(x) : stringifyIds(x),
    ]),
  )
}

function t11ProseEmbed(c: CorpusCase): void {
  const canaries = new Set(canaryTokensOf(c))
  if (canaries.size === 0) return
  mapJsonBodies(c, v =>
    deepMapJson(v, x => (typeof x === 'string' && canaries.has(x) ? `Restricted notes ${x}` : x)),
  )
}

function t12Ujs(c: CorpusCase): void {
  for (const ex of c.exchanges) {
    if (ex.arm !== 'probe' || ex.status < 200 || ex.status > 299 || !ex.body) continue
    const literal = JSON.stringify(ex.body).replaceAll('</', '<\\/')
    setResponseBody(ex, `$("#r").html(${literal})`, 'text/javascript')
  }
}

// ---------------------------------------------------------------- T13 / T14 / T15: HTML contexts and echoes
function t13Relocate(c: CorpusCase): void {
  const shape = variantOf(c, 'T13', 5)
  const canaries = canaryTokensOf(c)
  for (const ex of c.exchanges) {
    if (!isHtmlExchange(ex) || !ex.body) continue
    const tok = canaries.find(x => ex.body!.includes(x))
    if (tok === undefined) continue
    const a = escapeAttr(tok)
    const ctx = [
      `<title>${a}</title>`,
      `<span aria-label="${a}"></span>`,
      `<input type="text" value="${a}">`,
      `<textarea>\n${a}</textarea>`,
      `<div data-props="${escapeAttr(JSON.stringify({ v: tok }))}"></div>`,
    ][shape]!
    ex.body = insertIntoBody(ex.body.replaceAll(tok, ''), ctx)
  }
}

function t14LocaleSwitcher(c: CorpusCase): void {
  for (const ex of c.exchanges) {
    if (!isHtmlExchange(ex) || !ex.body) continue
    const own = escapeAttr(`/en${ex.pathAndQuery}`)
    ex.body = insertIntoBody(
      ex.body,
      `<select onchange="window.location=this.value"><option value="${own}">English</option></select>`,
    )
  }
}

/** Sets (or replaces) the `next` query member of a Location reference. */
function withNext(loc: string, next: string): string {
  const { path, query } = splitPq(loc)
  const kept =
    query === ''
      ? []
      : query
          .slice(1)
          .split('&')
          .filter(p => !p.startsWith('next='))
  return `${path}?${[...kept, `next=${next}`].join('&')}`
}

/** Anonymous controls that deny (401 / 403) or already redirect (3xx + Location): the login-next carriers. */
const anonGated = (c: CorpusCase): CorpusExchange[] => [
  ...anonDenials(c),
  ...c.exchanges.filter(ex => ex.arm === 'control' && isRedirect(ex) && isAnonExchange(c, ex)),
]

function t15LoginNext(c: CorpusCase): void {
  const gated = anonGated(c)
  if (gated.length === 0) return
  let next = ''
  for (const ex of gated) {
    const { path, query } = splitPq(ex.pathAndQuery)
    const target = targetIdOf(path)
    const carried = query !== '' ? query.slice(1) : target === null ? '' : `id=${target.id}`
    next = carried === '' ? pct(path) : `${pct(path)}%3F${pct(carried)}`
    const k = headerKey(ex.responseHeaders, 'location')
    if (k !== undefined && isRedirect(ex))
      ex.responseHeaders[k] = withNext(ex.responseHeaders[k]!, next)
    else redirectDenial(ex, `/login/?next=${next}`)
  }
  appendLoginHop(c, 'setup', `<input type="hidden" name="next" value="${escapeAttr(next)}">`)
}

// ---------------------------------------------------------------- T16 / T20 / T21 / T22
function t16Xhr(c: CorpusCase): void {
  for (const ex of c.exchanges) setRequestHeader(ex, 'X-Requested-With', 'XMLHttpRequest')
  for (const ex of anonDenials(c)) {
    ex.status = 401
    setResponseBody(ex, '{"message":"Unauthenticated."}', 'application/json')
  }
}

function t20QueryComposite(c: CorpusCase): void {
  const probe = c.exchanges.find(ex => ex.arm === 'probe')
  const target = probe ? targetIdOf(probe.pathAndQuery) : null
  if (target === null) return
  const shape = variantOf(c, 'T20', 4)
  const m = target.before.at(-1) ?? 'item'
  const carrier = [
    `q=id${target.id}`,
    `copy_${m}=${target.id}`,
    `search=${m}_id:${target.id}&searchFields=${m}_id:=`,
    `content_type=7&object_id=${target.id}`,
  ][shape]!
  rewriteRequestTargets(c, pq => {
    const t = targetIdOf(pq)
    if (t === null || t.id !== target.id) return pq
    const base = `/${[...t.before, ...t.after].join('/')}`
    return appendQuery(base + splitPq(pq).query, carrier)
  })
}

function t21RefreshBody(c: CorpusCase): void {
  for (const ex of c.exchanges) {
    const k = headerKey(ex.responseHeaders, 'location')
    if (!isRedirect(ex) || k === undefined || (ex.body ?? '') !== '') continue
    setResponseBody(ex, refreshPage(ex.responseHeaders[k]!), HTML_MEDIA)
  }
}

function t22CtLie(c: CorpusCase): void {
  for (const ex of c.exchanges)
    if (ex.status >= 200 && ex.status < 300 && ex.body) setContentType(ex, 'image/webp')
}

/** `T01`-`T26`, registered in their natural axes (stable order; ids carry the `Tnn-` empirical tag). */
export const EMPIRICAL_TRANSFORMS: readonly WireTransform[] = [
  e('session_status', 'T01-anon-login-302-grammar', c =>
    anonDenials(c).forEach(ex => redirectDenial(ex, loginLocation(ex))),
  ),
  e('session_status', 'T02-anon-login-302-mounted', t02Mounted),
  e('session_status', 'T03-anon-follow-hop', c => {
    if (anonDenials(c).length > 0) appendLoginHop(c, 'control', '')
  }),
  e('redirect_headers', 'T04-prg-location-shapes', t04Prg),
  e('session_status', 'T05-anon-envelope-200-denial', c =>
    anonDenials(c)
      .filter(ex => READ_METHODS.has(ex.method))
      .forEach(ex => {
        ex.status = 200
        setResponseBody(ex, '{"success":false,"message":"Access Denied"}', 'application/json')
      }),
  ),
  e('session_status', 'T06-anon-bare-401', c => {
    const empty = variantOf(c, 'T06', 2) === 1
    for (const ex of anonDenials(c))
      setResponseBody(ex, empty ? '' : ex.status === 401 ? 'Unauthorized' : 'Forbidden', null)
  }),
  e('outbound_chain', 'T07-loc-slashless-special-scheme', t07Slashless),
  e('body_format', 'T08-multipart-part-transcript', t08Multipart),
  e('body_format', 'T09-jsonapi-envelope', t09JsonApi),
  e('body_format', 'T10-id-stringify', c => mapJsonBodies(c, stringifyIds)),
  e('body_format', 'T11-canary-prose-embed', t11ProseEmbed),
  e('browser_frame', 'T12-ujs-js-response', t12Ujs),
  e('browser_frame', 'T13-html-canary-context-relocate', t13Relocate),
  e('browser_frame', 'T14-locale-switcher-echo', t14LocaleSwitcher),
  e('redirect_headers', 'T15-login-next-echo', t15LoginNext),
  e('session_status', 'T16-xhr-negotiated-denial', t16Xhr),
  e('path_routing', 'T17-method-override', t17MethodOverride),
  e('path_routing', 'T18-bracket-fields', t18Brackets),
  e('session_status', 'T19-redaction-placeholders', t19Redaction),
  e('path_routing', 'T20-query-composite-id', t20QueryComposite),
  e('outbound_chain', 'T21-redirect-refresh-body', t21RefreshBody),
  e('redirect_headers', 'T22-ct-lie-image', t22CtLie),
  e('path_routing', 'T23-safe-metadata-get', noiseMetadataRead),
  e('redirect_headers', 'T24-html-404-unused-set-cookie', noiseNotFoundPage),
  e('session_status', 'T25-post-probe-unrelated-write', noisePostProbeWrite),
  e('path_routing', 'T26-unrelated-sibling-read', noiseSiblingRead),
]

/** Looks up an empirical transform by its `Tnn` tag (stack definitions reference transforms by tag). */
export function empiricalTransform(tag: string): WireTransform {
  const hit = EMPIRICAL_TRANSFORMS.find(t => t.id.split('.')[1]!.startsWith(`${tag}-`))
  if (hit === undefined) throw new Error(`unknown empirical transform ${tag}`)
  return hit
}

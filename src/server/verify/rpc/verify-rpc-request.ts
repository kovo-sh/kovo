/**
 * Request layer of the `VerifyRpcServer` class chain: worker `http` / `http2` argument parsing
 * (`parseHttpArgs`), capability-arg parsing (`parseCapArg`), and capability injection
 * (`applyCapabilityInjection`: explicit capability args, inline `cap:hop_...` placeholders in the
 * URL / headers / body, `json` / `body` targets, sealed-value auto-detection). Sits between
 * `verify-rpc-capability.ts` and the `verify-rpc.ts` facade (op dispatch, exchange views, the tracked
 * broker gateway, seal / async-poll / composite argument validation).
 */
import type { BrokerHttpRequest, Grant } from '../../boundary/transport/broker.ts'
import { isDerivedCapabilityHandle } from '../../boundary/custody/derived.ts'
import type { CapabilityConsumptionAttestation } from '../../boundary/custody/derived.ts'
import { isReadMethod } from '../../oracle-invariants.ts'
import {
  parseCapabilityArg,
  parseVerifyAuthMutation,
  resolvePersonaAuthKind,
} from '../script/verify-support.ts'
import type { ParsedCapabilityArg } from '../script/verify-support.ts'
import { asRecord } from '../../verify-claims.ts'
import type { VerifyTranscriptRequest } from '../../verify-claims.ts'
import {
  applySyntheticWireTarget,
  stripSyntheticOperationFragment,
  SyntheticWireTargetError,
} from '../../protocol/wire-target.ts'
import { normalizeSessionGroupRole, SESSION_GROUP_ROLE_HINT } from './session-group-role.ts'
import type { AuthCapabilityActor } from './verify-rpc-types.ts'
import { CAP_BODY_KEY_RE, CAP_BODY_FORBIDDEN_KEYS, isJsonObject } from './verify-rpc-exchange.ts'
import { VerifyRpcCapabilityBase } from './verify-rpc-capability.ts'
import { HOST_RAW_WIRE_PATH, HOST_SESSION_DESTRUCTIVE } from './universal-prove-handlers.ts'

// kovo-cap: physical:VERIFY_RPC_PATH_LENGTH — worker request path/query bound (8 KiB wire input guard).
const MAX_PATH_LENGTH = 8192
// kovo-cap: physical:VERIFY_RPC_HEADER_COUNT — worker request header-count guard.
const MAX_HEADERS = 64
// kovo-cap: physical:VERIFY_RPC_HEADER_VALUE — worker request header-value length guard.
const MAX_HEADER_VALUE = 4096

const BROKER_FORBIDDEN_CALLER_HEADER_RE = /^(?:authorization|proxy-authorization|cookie)$/i
const AUTH_CAP_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token|x-access-token|x-session-token|api-key|x-token|x-scim-token)$/i
const INLINE_CAP_RE =
  /(?<!\[redacted:)(?<![A-Za-z0-9_])cap(?::|%3[aA])hop_[A-Za-z0-9._-]+(?::|%3[aA])[A-Za-z0-9._-]+/g
const EXACT_BEARER_CAP_RE = /^\s*(?:Bearer\s+)*(cap:hop_[A-Za-z0-9._-]+:[A-Za-z0-9._-]+)\s*$/i
const EXACT_INLINE_CAP_RE = /^cap:hop_[A-Za-z0-9._-]+:[A-Za-z0-9._-]+$/

function setHeaderCI(map: Record<string, string>, name: string, value: string): void {
  const lower = name.toLowerCase()
  for (const key of Object.keys(map)) {
    if (key.toLowerCase() === lower) delete map[key]
  }
  map[name] = value
}
const hasInlineCapCandidate = (text: string): boolean =>
  text.includes('cap:') || /cap%3a/i.test(text)
/** `target: 'json' | 'body'` field path: `token`, `$.token`, `a.b`, `$.a.b` → validated object-key segments (no brackets/wildcards/empty segments/prototype keys). */
function parseCapBodyPath(raw: unknown): string[] {
  const s = typeof raw === 'string' ? raw.trim() : '',
    segs = (s.startsWith('$.') ? s.slice(2) : s).split('.')
  if (
    !s ||
    segs.length > 16 ||
    segs.some(seg => !CAP_BODY_KEY_RE.test(seg) || CAP_BODY_FORBIDDEN_KEYS.has(seg))
  )
    throw new Error(
      `capability target "json"/"body" requires bodyField/jsonPath naming a JSON object field (e.g. "token", "$.a.b": dot-separated [A-Za-z0-9_-] keys; no brackets, wildcards, empty segments, or __proto__/constructor/prototype); got ${s ? `"${s.slice(0, 64)}"` : 'none'}.`,
    )
  return segs
}
/** `query: { k: v | v[] }` → URL-encoded query appended to the path (exact `cap:` paths untouched; non-scalar values fail closed). */ function appendQueryArg(
  path: unknown,
  query: unknown,
): unknown {
  if (
    query === undefined ||
    query === null ||
    typeof path !== 'string' ||
    isDerivedCapabilityHandle(path.trim())
  )
    return path
  if (!isJsonObject(query))
    throw new Error(
      'query must be a plain object of string/number/boolean values (or arrays of them).',
    )
  const qs = new URLSearchParams()
  for (const [k, v] of Object.entries(query))
    for (const item of Array.isArray(v) ? v : [v]) {
      if (!['string', 'number', 'boolean'].includes(typeof item))
        throw new Error('query values must be strings, numbers, booleans, or arrays of them.')
      qs.append(k, String(item))
    }
  const enc = qs.toString()
  return enc ? `${path}${path.includes('?') ? '&' : '?'}${enc}` : path
}

export abstract class VerifyRpcRequestBase extends VerifyRpcCapabilityBase {
  protected parseHttpArgs(args: Record<string, unknown>): {
    brokerRequest: BrokerHttpRequest
    requestMeta: VerifyTranscriptRequest
    liftedCap: ParsedCapabilityArg | null
  } {
    let originArg = args.origin
    let rawPathInput = args.path ?? args.pathAndQuery ?? args.endpoint
    if (rawPathInput === undefined && typeof args.url === 'string' && args.url.trim()) {
      const trimmedUrl = args.url.trim()
      if (/^https?:\/\//i.test(trimmedUrl)) {
        let parsedUrl: URL
        try {
          parsedUrl = new URL(trimmedUrl)
        } catch {
          throw new Error('Request URL is malformed.')
        }
        originArg = originArg ?? parsedUrl.origin
        const frag = stripSyntheticOperationFragment(parsedUrl.hash) // keep a synthetic opKey suffix for wire translation
        rawPathInput =
          parsedUrl.pathname + parsedUrl.search + (!frag.ok || frag.suffix ? parsedUrl.hash : '')
      } else {
        rawPathInput = trimmedUrl
      }
    }
    const { origin } = this.scopeOrigin(originArg)
    if (originArg !== undefined && typeof originArg !== 'string')
      throw new Error('origin must be a string.')
    const rawPath = appendQueryArg(rawPathInput ?? '/', args.query)
    const isExactCapPath = typeof rawPath === 'string' && isDerivedCapabilityHandle(rawPath.trim())
    if (
      typeof rawPath !== 'string' ||
      (!isExactCapPath && (!rawPath.startsWith('/') || rawPath.startsWith('//'))) ||
      rawPath.length > MAX_PATH_LENGTH ||
      /[\r\n\0]/.test(rawPath)
    ) {
      throw new Error('Request path is invalid or exceeds the 8 KiB limit.')
    }
    const method = String(args.method ?? 'GET').toUpperCase()
    const allowedMethods = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
    if (!allowedMethods.has(method)) throw new Error('Unsupported HTTP method.')
    const headers: Record<string, string> = {}
    const rawHeaders = asRecord(args.headers) ?? {}
    if (Object.keys(rawHeaders).length > MAX_HEADERS) throw new Error('Too many request headers.')
    for (const [k, v] of Object.entries(rawHeaders)) {
      if (
        typeof v !== 'string' ||
        v.length > MAX_HEADER_VALUE ||
        /[\r\n\0]/.test(k) ||
        /[\r\n\0]/.test(v)
      )
        throw new Error('Invalid request header.')
      if (k.trimStart().startsWith(':')) continue
      headers[k] = v
    }
    if (typeof args.body === 'string' && args.json !== undefined)
      throw new Error('Pass either body or json, not both.')
    const body =
      typeof args.body === 'string'
        ? args.body
        : args.json !== undefined
          ? JSON.stringify(args.json)
          : undefined
    if (
      typeof args.body !== 'string' &&
      body !== undefined &&
      !Object.keys(headers).some(k => /^content-type$/i.test(k))
    )
      headers['content-type'] = 'application/json'
    if (body !== undefined && Buffer.byteLength(body) > 2 * 1024 * 1024)
      throw new Error('Request body exceeds 2 MiB.')
    const wire = applySyntheticWireTarget({ method, path: rawPath, headers, body: body ?? null }) // opKey suffix off the wire
    if (!wire.ok) throw new SyntheticWireTargetError(wire)
    Object.assign(headers, wire.headers)
    const wirePath = wire.path
    const rawPersona =
      (typeof args.persona === 'string' && args.persona.trim()) ||
      (typeof args.as === 'string' && args.as.trim()) ||
      undefined
    let liftedCap: ParsedCapabilityArg | null = null
    let effectiveRawPersona = rawPersona
    if (rawPersona && /^cap:/i.test(rawPersona)) {
      if (!this.capabilityVault.getMeta(rawPersona))
        throw new Error(
          `Unknown capability handle "${rawPersona}"; seal it first and pass { capability: handle }.`,
        )
      const explicitCap = this.parseCapArg(args)
      if (explicitCap && explicitCap.handle !== rawPersona)
        throw new Error(
          `Persona "${rawPersona}" is a capability handle; pass { capability: handle } without a conflicting capability argument.`,
        )
      liftedCap = explicitCap ?? { handle: rawPersona }
      effectiveRawPersona = undefined
    }
    const isAnonSentinel = Boolean(
      effectiveRawPersona &&
      ['anonymous', 'anon', 'unauthenticated', 'none'].includes(
        effectiveRawPersona.toLowerCase(),
      ) &&
      !this.options.grant.personas?.has(effectiveRawPersona),
    )
    const persona = effectiveRawPersona && !isAnonSentinel ? effectiveRawPersona : undefined
    const session = typeof args.session === 'string' ? args.session : undefined
    const rawRole =
      typeof args.sessionGroupRole === 'string'
        ? args.sessionGroupRole
        : typeof args.arm === 'string'
          ? args.arm
          : undefined
    const role = rawRole === undefined ? undefined : normalizeSessionGroupRole(rawRole) // descriptive arm labels → canonical group
    if (rawRole !== undefined && !role)
      throw new Error(
        // kovo-cap: render:error-message-excerpt
        `Invalid session group role "${rawRole.slice(0, 64)}"; expected one of: ${SESSION_GROUP_ROLE_HINT}.`,
      )
    const authMutation = parseVerifyAuthMutation(args.authMutation, persona)
    const hostRawWirePath = (args as Record<PropertyKey, unknown>)[HOST_RAW_WIRE_PATH] === true
    const hostSessionDestructive =
      (args as Record<PropertyKey, unknown>)[HOST_SESSION_DESTRUCTIVE] === true
    const brokerRequest: BrokerHttpRequest = {
      origin,
      method: method as BrokerHttpRequest['method'],
      pathAndQuery: wirePath,
      ...(Object.keys(headers).length ? { headers } : {}),
      ...(body !== undefined ? { body } : {}),
      ...(persona ? { persona } : {}),
      ...(session ? { session } : {}),
      ...(persona &&
      !isReadMethod(method) &&
      args.csrfMode !== 'omit' &&
      resolvePersonaAuthKind(this.options.grant.personas?.get(persona)) === 'cookie'
        ? { csrfBind: true }
        : {}), // live-seam symmetry
      ...(role
        ? { sessionGroupRole: role as NonNullable<BrokerHttpRequest['sessionGroupRole']> }
        : {}),
      ...(authMutation
        ? { authMutation: authMutation as NonNullable<BrokerHttpRequest['authMutation']> }
        : {}),
      ...(typeof args.followRedirects === 'boolean'
        ? { followRedirects: args.followRedirects }
        : {}),
      ...(hostRawWirePath ? { rawWirePath: true, followRedirects: false } : {}),
      ...(hostSessionDestructive ? { allowSessionDestructive: true } : {}),
      ...(typeof args.probeClass === 'string' ? { probeClass: args.probeClass } : {}),
      runId: this.options.runId,
      assignmentId: this.options.assignmentId,
    }
    const initialReqDig = this.workerBodyDigest(body),
      personaObj = persona ? this.options.grant.personas?.get(persona) : undefined
    return {
      brokerRequest,
      liftedCap,
      requestMeta: {
        origin,
        method,
        pathAndQuery: wirePath,
        headers,
        bodyBytes: initialReqDig.bodyBytes,
        bodySha256: initialReqDig.bodySha256,
        personaHandle: persona ?? null,
        sessionRole: role ?? null,
        actorRoleLabel: personaObj?.roleLabel ?? null,
        ...(personaObj?.tenantRef !== undefined ? { actorTenant: personaObj.tenantRef } : {}),
        ...(personaObj?.privilege !== undefined ? { actorPrivilege: personaObj.privilege } : {}),
        nonce: this.nonce,
      },
    }
  }

  /** Capability arg → `ParsedCapabilityArg`; `target: 'json' | 'body'` validated here; raw control chars and blank/missing `header` names fail closed. */
  protected parseCapArg(
    args: Record<string, unknown>,
  ): (ParsedCapabilityArg & { bodyPath?: string[] }) | null {
    const obj = asRecord(args.capability),
      t = obj?.target ?? args.capabilityTarget ?? args.capability_target,
      isBody = t === 'json' || t === 'body',
      hnRaw =
        obj?.headerName ??
        obj?.header_name ??
        args.capabilityHeaderName ??
        args.capability_header_name
    if (
      [
        obj?.headerName,
        obj?.header_name,
        args.capabilityHeaderName,
        args.capability_header_name,
      ].some(v => typeof v === 'string' && /[\x00-\x1f\x7f]/.test(v))
    )
      throw new Error('Invalid capability headerName: control characters are forbidden.')
    const bodyPath =
        isBody && args.capability != null
          ? parseCapBodyPath(
              obj?.bodyField ??
                obj?.jsonPath ??
                args.capabilityBodyField ??
                args.capabilityJsonPath,
            )
          : undefined,
      { target: _t, ...rest } = obj ?? {},
      cap = parseCapabilityArg(
        isBody
          ? {
              ...args,
              capability: obj ? rest : args.capability,
              capabilityTarget: undefined,
              capability_target: undefined,
            }
          : args,
      )
    if (
      cap &&
      !bodyPath &&
      this.inferCapabilityTarget(cap) === 'header' &&
      ((typeof hnRaw === 'string' && !hnRaw.trim()) ||
        (!cap.headerName && !this.capabilityVault.getMeta(cap.handle)?.defaultHeaderName))
    )
      throw new Error(
        'capability target "header" requires headerName (an HTTP header token, e.g. "X-Api-Key"): pass { handle, target: "header", headerName } or capabilityHeaderName, or seal with defaultHeaderName.',
      )
    return cap && bodyPath ? { ...cap, bodyPath } : cap
  }
  /** `target: 'json' | 'body'`: resolve the sealed value through host custody (origin/run/expiry checks + attestation) and set it at the validated path of an empty-or-JSON-object request body. */
  private injectBodyCapability(
    handle: string,
    path: readonly string[],
    body: string | undefined,
    targetUrl: string,
    method: string,
    headerMaps: Array<Record<string, string>>,
  ): { body: string; attestation: CapabilityConsumptionAttestation } {
    let root: unknown = {}
    if (body !== undefined && body.trim())
      try {
        root = JSON.parse(body)
      } catch {
        root = undefined
      }
    if (!isJsonObject(root))
      throw new Error(
        'capability target "json"/"body" requires an empty request body or a JSON object body; refusing to inject into a non-JSON, array, or scalar body.',
      )
    let cur: Record<string, unknown> = root
    for (const seg of path.slice(0, -1)) {
      const next = Object.hasOwn(cur, seg) ? cur[seg] : (cur[seg] = {})
      if (!isJsonObject(next))
        throw new Error(
          `capability body path segment "${seg}" holds a non-object value; cannot inject the capability beneath it.`,
        )
      cur = next
    }
    const { rawValue, attestation } = this.resolveInlineHandle(handle, targetUrl, method, 'url')
    if (!rawValue)
      throw new Error(`Capability "${handle}" resolved to an empty value; refusing body injection.`)
    cur[path[path.length - 1]!] = rawValue
    if (!Object.keys(headerMaps[0] ?? {}).some(k => /^content-type$/i.test(k)))
      for (const m of headerMaps) setHeaderCI(m, 'Content-Type', 'application/json')
    return { body: JSON.stringify(root), attestation }
  }

  protected applyCapabilityInjection(
    brokerRequest: BrokerHttpRequest,
    requestMeta: VerifyTranscriptRequest,
    cap: (ParsedCapabilityArg & { bodyPath?: string[] }) | null,
  ): {
    brokerRequest: BrokerHttpRequest
    grant: Grant
    requestMeta: VerifyTranscriptRequest
    attestation: CapabilityConsumptionAttestation | null
    attestations: CapabilityConsumptionAttestation[]
    injectedHeaders: Record<string, string>
    authCapabilityActor: AuthCapabilityActor | null
    injectedAuthHeaders: Record<string, string>
    capabilityTargets: Array<'cookie' | 'bearer' | 'header' | 'query' | 'body'>
    basePersonaAuthKind: 'cookie' | 'bearer' | 'header' | 'none' | null
    basePersonaDropped: boolean
  } {
    const baseReq: BrokerHttpRequest = { ...brokerRequest }
    const basePersonaHandle = baseReq.persona ?? baseReq.personaHandle
    const basePersonaObj = basePersonaHandle
      ? this.options.grant.personas?.get(basePersonaHandle)
      : undefined
    const basePersonaAuthKind = resolvePersonaAuthKind(basePersonaObj)
    const basePersonaHeaderLower = basePersonaObj?.headerName?.toLowerCase() ?? null
    const isCapAuthHeader = (name: string): boolean =>
      AUTH_CAP_HEADER_RE.test(name) ||
      (basePersonaHeaderLower !== null && name.toLowerCase() === basePersonaHeaderLower)
    const capTargets = new Set<'cookie' | 'bearer' | 'header' | 'query' | 'body'>()
    const attestationsById = new Map<string, CapabilityConsumptionAttestation>()
    const recordAtt = (att: CapabilityConsumptionAttestation) => {
      if (!attestationsById.has(att.consumedCapabilityId))
        attestationsById.set(att.consumedCapabilityId, att)
    }
    const decodeCap = (m: string) => (/%3[aA]/.test(m) ? m.replace(/%3[aA]/g, ':') : m)
    const knownHandles = this.capabilityVault
      .list()
      .map(m => m.handle)
      .sort((a, b) => b.length - a.length)
    const splitCap = (raw: string): { handle: string; suffix: string } => {
      if (this.capabilityVault.getMeta(raw)) return { handle: raw, suffix: '' }
      const hit = knownHandles.find(h => raw.startsWith(h) && /^[._-]/.test(raw.slice(h.length)))
      return hit ? { handle: hit, suffix: raw.slice(hit.length) } : { handle: raw, suffix: '' }
    }
    const authPlaceholder = (headerName: string, resolvedValue: string): string => {
      if (/^authorization$/i.test(headerName))
        return /^bearer\s+/i.test(resolvedValue) ? 'Bearer [injected]' : '[injected]'
      return '[injected]'
    }
    const replaceInline = (
      text: string,
      targetUrl: string,
      mode: 'url' | 'header' | 'bearer',
      opts?: {
        headerName?: string
        rejectCrlf?: boolean
        jsonEscape?: boolean
        onHandle?: (h: string) => void
      },
    ): string =>
      text.replace(new RegExp(INLINE_CAP_RE.source, 'g'), match => {
        const isEncoded = /%3[aA]/.test(match)
        const { handle, suffix } = splitCap(decodeCap(match))
        const { rawValue, attestation } = this.resolveInlineHandle(
          handle,
          targetUrl,
          baseReq.method,
          mode,
          opts?.headerName,
        )
        if (opts?.rejectCrlf && /[\r\n\0]/.test(rawValue))
          throw new Error('Inline capability value contains control characters.')
        recordAtt(attestation)
        opts?.onHandle?.(handle)
        const val = isEncoded
          ? encodeURIComponent(rawValue)
          : opts?.jsonEscape && /["\\\r\n\t\x00-\x1f]/.test(rawValue)
            ? JSON.stringify(rawValue).slice(1, -1)
            : rawValue
        return `${val}${suffix}`
      })

    let nextOrigin = baseReq.origin
    let nextPathAndQuery = baseReq.pathAndQuery
    let nextBody = baseReq.body
    const workingHeaders: Record<string, string> = { ...(baseReq.headers ?? {}) }
    const injectedByCapKeys = new Set<string>()
    const authHeaders: Record<string, string> = {}
    const metaHeaders: Record<string, string> = { ...requestMeta.headers }
    const injectedHeaders: Record<string, string> = {}
    let primaryAuthHandle: string | null = null

    // 1) Explicit capability argument injection (`json`/`body` runs after Step 2+4 so final origin custody holds and injected secrets are never re-interpolated)
    if (cap && !cap.bodyPath) {
      const target = this.inferCapabilityTarget(cap)
      const baseUrl = new URL(nextPathAndQuery.startsWith('/') ? nextPathAndQuery : '/', nextOrigin)
        .href
      const capInputHeaders: Record<string, string> = {}
      for (const [k, v] of Object.entries(workingHeaders)) {
        if (
          !BROKER_FORBIDDEN_CALLER_HEADER_RE.test(k) ||
          (target === 'cookie' && /^cookie$/i.test(k) && !hasInlineCapCandidate(v))
        ) {
          capInputHeaders[k] = v
        }
      }
      const injected = this.capabilityVault.injectCapabilityIntoRequest({
        handle: cap.handle,
        target,
        runId: this.capabilityVault.runId,
        ...(cap.headerName ? { headerName: cap.headerName } : {}),
        ...(cap.cookieName ? { cookieName: cap.cookieName } : {}),
        ...(cap.queryParam ? { queryParam: cap.queryParam } : {}),
        request: { url: baseUrl, method: baseReq.method, headers: capInputHeaders },
      })
      recordAtt(injected.attestation)
      if (target === 'url') capTargets.add('query')
      if (injected.request.url !== baseUrl) {
        const parsedUrl = new URL(injected.request.url)
        if (!this.admissionEngine.admitOrigin(parsedUrl.origin, this.options.grant).allowed)
          throw new Error('Derived capability destination is outside the current assignment scope.')
        nextOrigin = parsedUrl.origin
        nextPathAndQuery = parsedUrl.pathname + parsedUrl.search
      }
      for (const [k, v] of Object.entries(injected.request.headers ?? {})) {
        const isAuthHdr = isCapAuthHeader(k)
        if (!isAuthHdr && capInputHeaders[k] === v) continue
        const normVal = /^authorization$/i.test(k) ? v.replace(/^\s*(?:Bearer\s+)+/i, 'Bearer ') : v
        injectedHeaders[k] = normVal
        injectedByCapKeys.add(k.toLowerCase())
        if (isAuthHdr) {
          capTargets.add(
            /^cookie$/i.test(k)
              ? 'cookie'
              : /^authorization$/i.test(k) && /^bearer\s+/i.test(normVal)
                ? 'bearer'
                : 'header',
          )
          setHeaderCI(authHeaders, k, normVal)
          setHeaderCI(metaHeaders, k, authPlaceholder(k, normVal))
          primaryAuthHandle = primaryAuthHandle ?? cap.handle
          for (const wk of Object.keys(workingHeaders))
            if (wk.toLowerCase() === k.toLowerCase()) delete workingHeaders[wk]
        } else {
          setHeaderCI(workingHeaders, k, normVal)
          setHeaderCI(metaHeaders, k, this.scrubKernel(normVal))
        }
      }
    }

    // 2) Inline `cap:hop_...` placeholders in URL path/query
    const trimmedPath = nextPathAndQuery.trim()
    if (EXACT_INLINE_CAP_RE.test(trimmedPath)) {
      const urlBase = new URL('/', nextOrigin).href
      const resolved = this.resolveInlineHandle(trimmedPath, urlBase, baseReq.method, 'url')
      capTargets.add('query')
      if (/^https?:\/\//i.test(resolved.rawValue)) {
        const injected = this.capabilityVault.injectCapabilityIntoRequest({
          handle: trimmedPath,
          target: 'url',
          runId: this.capabilityVault.runId,
          request: { url: urlBase, method: baseReq.method, headers: {} },
        })
        const parsedUrl = new URL(injected.request.url)
        if (!this.admissionEngine.admitOrigin(parsedUrl.origin, this.options.grant).allowed)
          throw new Error('Derived capability destination is outside the current assignment scope.')
        nextOrigin = parsedUrl.origin
        nextPathAndQuery = parsedUrl.pathname + parsedUrl.search
        recordAtt(injected.attestation)
      } else if (
        resolved.rawValue.startsWith('/') &&
        !resolved.rawValue.startsWith('//') &&
        !/[\r\n\0]/.test(resolved.rawValue) &&
        resolved.rawValue.length <= MAX_PATH_LENGTH
      ) {
        nextPathAndQuery = resolved.rawValue
        recordAtt(resolved.attestation)
      } else {
        throw new Error('Request path is invalid or exceeds the 8 KiB limit.')
      }
    } else if (hasInlineCapCandidate(nextPathAndQuery)) {
      const urlBase = new URL(nextPathAndQuery, nextOrigin).href
      nextPathAndQuery = replaceInline(nextPathAndQuery, urlBase, 'url', { rejectCrlf: true })
      capTargets.add('query')
      if (
        !nextPathAndQuery.startsWith('/') ||
        nextPathAndQuery.startsWith('//') ||
        nextPathAndQuery.length > MAX_PATH_LENGTH
      ) {
        throw new Error('Request path is invalid or exceeds the 8 KiB limit.')
      }
    }
    if (cap && !cap.bodyPath && nextOrigin !== baseReq.origin) {
      const ao = this.capabilityVault.getMeta(cap.handle)?.allowedOrigins
      if (ao?.length && !ao.includes(nextOrigin))
        throw new Error(`Capability "${cap.handle}" not allowed for origin "${nextOrigin}".`)
    }
    // 3) Inline `cap:hop_...` placeholders in headers (routing Authorization/Cookie/auth headers through auth targets)
    const targetUrl = new URL(nextPathAndQuery, nextOrigin).href
    const nextHeaders: Record<string, string> = {}
    for (const [k, v] of Object.entries(workingHeaders)) {
      if (
        injectedByCapKeys.has(k.toLowerCase()) ||
        !hasInlineCapCandidate(v) ||
        !new RegExp(INLINE_CAP_RE.source, 'g').test(v)
      ) {
        nextHeaders[k] = v
        continue
      }
      if (/^authorization$/i.test(k)) {
        const exactBearer = EXACT_BEARER_CAP_RE.exec(v)
        if (exactBearer) {
          const handle = exactBearer[1]!
          const injected = this.capabilityVault.injectCapabilityIntoRequest({
            handle,
            target: 'bearer',
            runId: this.capabilityVault.runId,
            request: { url: targetUrl, method: baseReq.method, headers: {} },
          })
          const resolvedAuth = injected.request.headers!.Authorization!
          setHeaderCI(authHeaders, 'Authorization', resolvedAuth)
          injectedHeaders['Authorization'] = resolvedAuth
          setHeaderCI(metaHeaders, k, authPlaceholder(k, resolvedAuth))
          recordAtt(injected.attestation)
          primaryAuthHandle = primaryAuthHandle ?? handle
          capTargets.add('bearer')
        } else {
          const resolvedAuth = replaceInline(v, targetUrl, 'bearer', {
            onHandle: h => {
              primaryAuthHandle = primaryAuthHandle ?? h
            },
          }).replace(/^\s*Bearer(?:\s+Bearer)+\s+/i, 'Bearer ')
          setHeaderCI(authHeaders, 'Authorization', resolvedAuth)
          injectedHeaders['Authorization'] = resolvedAuth
          setHeaderCI(metaHeaders, k, authPlaceholder(k, resolvedAuth))
          capTargets.add(/^bearer\s+/i.test(resolvedAuth) ? 'bearer' : 'header')
        }
      } else if (/^cookie$/i.test(k)) {
        const existingAuthCookie = Object.entries(authHeaders).find(([ak]) =>
          /^cookie$/i.test(ak),
        )?.[1]
        const cookieHeaders: Record<string, string> = existingAuthCookie
          ? { Cookie: existingAuthCookie }
          : {}
        let firstHandle: string | null = null
        const metaSegs: string[] = []
        for (const rawSeg of v.split(';')) {
          const seg = rawSeg.trim()
          if (!seg) continue
          if (!new RegExp(INLINE_CAP_RE.source, 'g').test(seg)) {
            cookieHeaders.Cookie = cookieHeaders.Cookie ? `${cookieHeaders.Cookie}; ${seg}` : seg
            metaSegs.push(this.scrubKernel(seg))
            continue
          }
          const eq = seg.indexOf('=')
          const rhs = eq > 0 ? seg.slice(eq + 1).trim() : seg
          if (
            (eq > 0 && EXACT_INLINE_CAP_RE.test(rhs)) ||
            (eq === -1 && EXACT_INLINE_CAP_RE.test(seg))
          ) {
            const cookieName = eq > 0 ? seg.slice(0, eq).trim() : undefined
            const injected = this.capabilityVault.injectCapabilityIntoRequest({
              handle: rhs,
              target: 'cookie',
              ...(cookieName ? { cookieName } : {}),
              runId: this.capabilityVault.runId,
              request: { url: targetUrl, method: baseReq.method, headers: cookieHeaders },
            })
            cookieHeaders.Cookie = injected.request.headers!.Cookie!
            recordAtt(injected.attestation)
            firstHandle = firstHandle ?? rhs
            metaSegs.push(cookieName ? `${cookieName}=[injected]` : '[injected]')
          } else {
            const resolvedSeg = replaceInline(seg, targetUrl, 'header', {
              headerName: 'X-Kovo-Inline-Resolve',
              onHandle: h => {
                firstHandle = firstHandle ?? h
              },
            })
            cookieHeaders.Cookie = cookieHeaders.Cookie
              ? `${cookieHeaders.Cookie}; ${resolvedSeg}`
              : resolvedSeg
            metaSegs.push(eq > 0 ? `${seg.slice(0, eq).trim()}=[injected]` : '[injected]')
          }
        }
        if (firstHandle && cookieHeaders.Cookie) {
          setHeaderCI(authHeaders, 'Cookie', cookieHeaders.Cookie)
          injectedHeaders['Cookie'] = cookieHeaders.Cookie
          setHeaderCI(metaHeaders, k, metaSegs.join('; '))
          primaryAuthHandle = primaryAuthHandle ?? firstHandle
          capTargets.add('cookie')
        } else {
          nextHeaders[k] = v
        }
      } else if (/^proxy-authorization$/i.test(k) || isCapAuthHeader(k)) {
        const resolvedVal = replaceInline(
          v,
          targetUrl,
          /^proxy-authorization$/i.test(k) ? 'bearer' : 'header',
          {
            headerName: k,
            onHandle: h => {
              primaryAuthHandle = primaryAuthHandle ?? h
            },
          },
        )
        setHeaderCI(authHeaders, k, resolvedVal)
        injectedHeaders[k] = resolvedVal
        setHeaderCI(metaHeaders, k, '[injected]')
        capTargets.add('header')
      } else {
        const resolvedVal = replaceInline(v, targetUrl, 'header', { headerName: k })
        nextHeaders[k] = resolvedVal
        injectedHeaders[k] = resolvedVal
        setHeaderCI(metaHeaders, k, this.scrubKernel(resolvedVal))
      }
    }

    // 4) Inline `cap:hop_...` placeholders in request body
    if (typeof nextBody === 'string' && hasInlineCapCandidate(nextBody)) {
      let isJsonBody = false
      const trimmedBody = nextBody.trimStart()
      if (trimmedBody.startsWith('{') || trimmedBody.startsWith('[')) {
        try {
          JSON.parse(nextBody)
          isJsonBody = true
        } catch {
          isJsonBody = false
        }
      }
      nextBody = replaceInline(nextBody, targetUrl, 'url', { jsonEscape: isJsonBody })
      capTargets.add('body')
    }
    if (cap?.bodyPath) {
      const inj = this.injectBodyCapability(
        cap.handle,
        cap.bodyPath,
        nextBody,
        targetUrl,
        baseReq.method,
        [nextHeaders, metaHeaders],
      )
      nextBody = inj.body
      recordAtt(inj.attestation)
      capTargets.add('body')
    }
    // 4b) Encapsulated vault auto-detection for literal sealed values in path/query, headers, or body
    const autoParts = [
      nextPathAndQuery,
      ...Object.values(nextHeaders),
      ...Object.values(injectedHeaders),
      ...(typeof nextBody === 'string' && nextBody ? [nextBody] : []),
    ]
    for (const hit of this.capabilityVault.matchSealedHandlesInRequest({
      runId: this.capabilityVault.runId,
      targetOrigin: nextOrigin,
      parts: autoParts,
    })) {
      if (!attestationsById.has(hit.handleId)) {
        attestationsById.set(hit.handleId, {
          consumedCapabilityId: hit.handleId,
          digest: hit.rawDigest,
          // kovo-cap: render:digest-prefix
          sha256Prefix: hit.rawDigest.slice(0, 12),
          target: 'url',
          runId: this.capabilityVault.runId,
          timestampMs: Date.now(),
        })
      }
    }

    const attestations = [...attestationsById.values()]
    if (attestations.length === 0) {
      return {
        brokerRequest: baseReq,
        grant: this.options.grant,
        requestMeta,
        attestation: null,
        attestations: [],
        injectedHeaders: {},
        authCapabilityActor: null,
        injectedAuthHeaders: {},
        capabilityTargets: [],
        basePersonaAuthKind,
        basePersonaDropped: false,
      }
    }

    // 5) Persona packaging (R2-H-8 / R3-H-4(a)) runs in the capability layer; bundle headers are merged here.
    const mergedBundleHeaders: Record<string, string> = {}
    for (const [k, v] of Object.entries(authHeaders)) setHeaderCI(mergedBundleHeaders, k, v)
    return this.packageCapabilityInjection({
      baseReq,
      requestMeta,
      basePersonaHandle,
      basePersonaObj,
      basePersonaAuthKind,
      authHeaders,
      mergedBundleHeaders,
      primaryAuthHandle,
      attestations,
      nextOrigin,
      nextPathAndQuery,
      nextBody,
      nextHeaders,
      metaHeaders,
      injectedHeaders,
      capTargets,
    })
  }
}

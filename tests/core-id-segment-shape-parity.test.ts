/**
 * Concrete-ID segment shape consolidation parity: `normalizeRouteTemplate`, `normalizeEndpointTemplate`, and
 * `routePatternForPath` now read the shared `core/url/id-segment-shape.ts` predicates. Persisted finding hashes,
 * approval-lease route patterns, and route templates must stay byte-identical, so each live normalizer is compared
 * against a frozen copy of its pre-consolidation segment grammar over a deterministic generated corpus plus goldens.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  computeFindingFingerprint,
  normalizeEndpointTemplate,
} from '../src/server/core/dedup/finding-fingerprint.ts'
import {
  canonicalPathAndQuery,
  routePatternForPath,
} from '../src/server/core/scope/policy-origins.ts'
import {
  isCapabilityHandleSegment,
  isLongHexSegment,
  isNumericSegment,
  isPrefixedIdSegment,
  isRedactedPlaceholderSegment,
  isUuidSegment,
} from '../src/server/core/url/id-segment-shape.ts'
import {
  normalizeRouteTemplate,
  type RouteTemplateOptions,
} from '../src/server/core/url/route-template.ts'
import { splitOperationSuffix } from '../src/server/protocol/operation-key.ts'
import { mulberry32 } from '../scripts/lib/seeded-rng.mts'

// ---- Frozen pre-consolidation reference grammars (do not "fix": they pin persisted outputs) ----

function refDecode(segment: string): string {
  if (!segment.includes('%')) return segment
  try {
    return decodeURIComponent(segment)
  } catch {
    return segment
  }
}

const RT = {
  express: /^:([A-Za-z_][A-Za-z0-9_-]{0,63})$/,
  next: /^\[{1,2}(?:\.\.\.)?([A-Za-z_][A-Za-z0-9_-]{0,63})\]{1,2}$/,
  openapi: /^\{([A-Za-z_][A-Za-z0-9_-]{0,63})\}$/,
  django: /^<(?:[A-Za-z0-9_]+:)?([A-Za-z_][A-Za-z0-9_-]{0,63})>$/,
  bracket: /^(?:\[[^\]]{1,64}\]|\{[^}]{1,64}\}|<[^>]{1,64}>)$/,
  version:
    /^(?:api[_-]?v\d+|v\d+(?:[_-](?:alpha|beta|rc)\d*)?|oauth[_-]?2|http[_-]?2|utf[_-]?8|sha[_-]?256|base[_-]?64)$/i,
  ids: [
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    /^(?=.*\d)[0-9A-HJKMNP-TV-Z]{26}$/i,
    /^\d+$/,
    /^(?:[a-z]{1,10}[_-])?[0-9a-f]{8,}$/i,
    /^[a-z]{1,12}[_-][0-9a-z]*\d[0-9a-z_-]*$/i,
    /^[a-z]{2,6}_(?=.*[A-Z])(?=.*[a-z])[A-Za-z0-9]{4,}$/,
    /^(?!es20\d\d$)[a-z]{2,8}\d{3,}$/i,
    /^(?:(?=.*\d)(?=.*[a-zA-Z])[a-zA-Z0-9]{14,}|(?=(?:.*\d){2})(?=.*[a-zA-Z])[a-zA-Z0-9_-]{14,}|(?=.*[a-z])(?=.*[A-Z])(?=.*\d)[A-Za-z0-9_-]{12,})$/,
    /\[redacted(?::[^\]]*)?\]/i,
    /^cap:[a-z0-9_.:-]+$/i,
    // Deliberate widening (tier2 lead template dedup): multi-word prefixed opaque IDs (`envelope_item_<16 random>`).
    /^[a-z]+(?:[_-][a-z]+)*[_-](?:[a-z0-9]{16,}|(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{12,})$/i,
  ],
}

function refRouteTemplate(path: string, options?: RouteTemplateOptions): string {
  const preserveCase = options?.preserveCase !== false
  const preserveParamNames = options?.preserveParamNames === true
  const preserveColonParams = options?.preserveColonParams === true
  const collapseConcreteIds = options?.collapseConcreteIds !== false
  const raw = path.trim()
  if (!raw) return '/'
  let pathname = raw
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    try {
      pathname = new URL(raw).pathname || '/'
    } catch {
      pathname = raw
    }
  }
  const qIdx = pathname.indexOf('?')
  if (qIdx >= 0) pathname = pathname.slice(0, qIdx)
  const hIdx = pathname.indexOf('#')
  if (hIdx >= 0) pathname = pathname.slice(0, hIdx)
  if (!pathname.startsWith('/')) pathname = `/${pathname}`
  pathname = pathname.replace(/\/{2,}/g, '/')
  if (pathname.length > 1 && pathname.endsWith('/')) pathname = pathname.slice(0, -1)
  const segments = pathname.split('/').map((seg, idx) => {
    if (idx === 0 && seg === '') return ''
    if (!seg) return ''
    const decoded = refDecode(seg)
    const expressName = RT.express.exec(decoded)?.[1]
    if (expressName !== undefined)
      return preserveParamNames || preserveColonParams ? `:${expressName}` : ':id'
    const frameworkName = (
      RT.next.exec(decoded) ??
      RT.openapi.exec(decoded) ??
      RT.django.exec(decoded)
    )?.[1]
    if (frameworkName !== undefined)
      return preserveParamNames && !preserveColonParams ? `:${frameworkName}` : ':id'
    if (RT.bracket.test(decoded)) return ':id'
    if (collapseConcreteIds && !RT.version.test(decoded) && RT.ids.some(re => re.test(decoded)))
      return ':id'
    // Deliberate widening (tier2 lead template dedup): a UUID-named file folds as it does in the finding fingerprint.
    const ext = collapseConcreteIds ? FP.uuidFile.exec(decoded)?.[1] : undefined
    if (ext !== undefined) return `:id${preserveCase ? ext : ext.toLowerCase()}`
    return preserveCase ? seg : seg.toLowerCase()
  })
  return segments.join('/') || '/'
}

const FP = {
  placeholder: [/\[redacted(?::[^\]]*)?\]/i, /^cap:[a-z0-9_.:-]+$/i],
  ids: [
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    /^[0-9a-f]{24}$/i,
    /^\d+$/,
    /^[0-9a-f]{16,}$/i,
    // Deliberate narrowing: a letters-only lowercase body under 16 chars is a snake_case route word (`user_settings`).
    /^[a-z]{2,10}_(?:(?=.*[A-Z0-9])[a-zA-Z0-9]{8,}|[a-z]{16,})$/,
    /^[a-z]{1,8}_(?!v\d+$)[a-z0-9_]*\d[a-z0-9_]*$/i,
    /^(?!cwe-|rfc-|iso-|utf-|sha-|aes-|http-|oauth-|saml-)[a-z]{1,12}(?:[_-][a-z0-9]+)*[_-](?:\d+|(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])(?!v\d+$)[a-z0-9]{4,})$/i,
    /^(?:(?=.*\d)(?=.*[a-zA-Z])[a-zA-Z0-9]{14,}|(?=(?:.*\d){2})(?=.*[a-zA-Z])[a-zA-Z0-9_-]{14,})$/,
  ],
  uuidFile: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}((?:\.[a-z0-9]+)+)$/i,
}

function refEndpointTemplate(endpoint: string, preserveCase: boolean): string {
  const { path: raw, opId } = splitOperationSuffix(endpoint.trim())
  const opSuffix = opId ? `#${opId}` : ''
  if (!raw) return `/${opSuffix}`
  let pathname = raw
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(pathname)) {
    try {
      pathname = new URL(pathname).pathname || '/'
    } catch {
      // keep raw
    }
  }
  const qIdx = pathname.indexOf('?')
  if (qIdx >= 0) pathname = pathname.slice(0, qIdx)
  if (!pathname.startsWith('/')) pathname = '/' + pathname
  pathname = pathname.replace(/\/{2,}/g, '/')
  if (pathname.length > 1 && pathname.endsWith('/')) pathname = pathname.slice(0, -1)
  const segments = pathname.split('/').map((seg, idx) => {
    if (idx === 0 && seg === '') return ''
    if (!seg) return ''
    const d = refDecode(seg)
    if (
      d.startsWith(':') ||
      (d.startsWith('{') && d.endsWith('}')) ||
      (d.startsWith('[') && d.endsWith(']')) ||
      FP.placeholder.some(re => re.test(d))
    ) {
      return ':id'
    }
    if (FP.ids.some(re => re.test(d))) return ':id'
    const uuidFile = FP.uuidFile.exec(d)
    if (uuidFile) return `:id${preserveCase ? uuidFile[1]! : uuidFile[1]!.toLowerCase()}`
    return preserveCase ? seg : seg.toLowerCase()
  })
  return (segments.join('/') || '/') + opSuffix
}

const RP_IDS = [
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
  /^\d+$/,
  /^[0-9a-f]{16,}$/i,
  /^[a-z]{2,10}_(?:(?=.*[A-Z0-9])[a-zA-Z0-9]{8,}|[a-z]{16,})$/,
  /^(?=.*\d)(?=.*[a-zA-Z])[a-zA-Z0-9_-]{14,}$/,
]

function refRoutePattern(pathAndQuery: string): string {
  const canonical = canonicalPathAndQuery(pathAndQuery)
  if (canonical === null) return ''
  const pathname = canonical.split('?', 1)[0]!
  const segments = pathname.split('/').map((segment, index) => {
    if (index === 0 || segment === '') return segment
    if (segment === '*' || segment === '**') return segment
    if (RP_IDS.some(re => re.test(segment))) return '*'
    return segment.toLowerCase()
  })
  return segments.join('/') || '/'
}

// ---- Deterministic segment corpus ----

const ALPHABETS = [
  '0123456789',
  '0123456789abcdef',
  '0123456789ABCDEF',
  'abcdef',
  'ABCDEFabcdef',
  'abcdefghijklmnopqrstuvwxyz',
  'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
  'abcdefghijklmnopqrstuvwxyz0123456789_-',
  '0123456789ABCDEFGHJKMNPQRSTVWXYZ',
  'abc019_-.:%[]{}<>XYZ',
]
const PREFIXES = [
  '',
  'cus_',
  'ord-',
  'v',
  'api_v',
  'es20',
  'cap:',
  'inv-',
  'user_',
  'pfx_item_',
  'oauth2',
  'sha-',
]
const SUFFIXES = ['', '.html', '.tar.gz', '.PDF', '%2F', ']', ':x', '-v2', '_9']

function generateSegments(count: number, seed: number): string[] {
  const rand = mulberry32(seed)
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rand() * xs.length)]!
  const out: string[] = []
  while (out.length < count) {
    const roll = rand()
    if (roll < 0.08) {
      const hex = () => Math.floor(rand() * 16).toString(16)
      const run = (n: number) => Array.from({ length: n }, hex).join('')
      const uuid = `${run(8)}-${run(4)}-${run(4)}-${run(4)}-${run(12)}`
      out.push(`${rand() < 0.5 ? uuid : uuid.toUpperCase()}${pick(SUFFIXES)}`)
      continue
    }
    if (roll < 0.12) {
      out.push(
        `[redacted${rand() < 0.5 ? '' : `:${pick(['email', 'token', ''])}`}]${pick(SUFFIXES)}`,
      )
      continue
    }
    const alphabet = pick(ALPHABETS)
    const len = 1 + Math.floor(rand() * 40)
    let body = ''
    for (let i = 0; i < len; i += 1) body += alphabet[Math.floor(rand() * alphabet.length)]!
    out.push(`${pick(PREFIXES)}${body}${pick(SUFFIXES)}`)
  }
  return out
}

const SEGMENTS = generateSegments(20_000, 0xc83)

describe('core id-segment shape consolidation parity', () => {
  it('normalizeRouteTemplate is byte-identical over the generated corpus for every option shape', () => {
    const optionShapes: (RouteTemplateOptions | undefined)[] = [
      undefined,
      { preserveCase: false },
      { collapseConcreteIds: false },
      { preserveParamNames: true },
      { preserveColonParams: true },
    ]
    for (const seg of SEGMENTS) {
      const path = `/api/${seg}/items`
      for (const opts of optionShapes) {
        assert.equal(
          normalizeRouteTemplate(path, opts),
          refRouteTemplate(path, opts),
          `${path} ${JSON.stringify(opts)}`,
        )
      }
    }
  })

  it('normalizeEndpointTemplate is byte-identical over the generated corpus (both case modes)', () => {
    for (const seg of SEGMENTS) {
      const path = `/API/${seg}/Items`
      assert.equal(normalizeEndpointTemplate(path), refEndpointTemplate(path, false), path)
      assert.equal(
        normalizeEndpointTemplate(path, { preserveCase: true }),
        refEndpointTemplate(path, true),
        path,
      )
    }
  })

  it('routePatternForPath is byte-identical over the generated corpus', () => {
    for (const seg of SEGMENTS) {
      const path = `/API/${seg}/Items?x=1`
      assert.equal(routePatternForPath(path), refRoutePattern(path), path)
    }
  })

  it('golden fixtures pin each normalizer output', () => {
    const uuid = '7b91c853-1234-4abc-8def-0123456789ab'
    const mongo = '507f1f77bcf86cd799439011'
    assert.equal(normalizeRouteTemplate(`/api/orgs/${uuid}/users/42`), '/api/orgs/:id/users/:id')
    assert.equal(
      normalizeRouteTemplate('/api/v2/files/cap:share.abc/[redacted:token]'),
      '/api/v2/files/:id/:id',
    )
    assert.equal(normalizeRouteTemplate('/api/getInvoice/oauth2'), '/api/getInvoice/oauth2')
    assert.equal(normalizeEndpointTemplate(`/API/Docs/${mongo}`), '/api/docs/:id')
    assert.equal(normalizeEndpointTemplate('/api/keys/cus_9fA2bC3dE4'), '/api/keys/:id')
    assert.equal(normalizeEndpointTemplate('/api_keys/settle-race'), '/api_keys/settle-race')
    assert.equal(normalizeEndpointTemplate(`/temp/${uuid}.HTML`), '/temp/:id.html')
    assert.equal(
      normalizeEndpointTemplate('/graphql#gql:mutation:deleteUser'),
      '/graphql#gql:mutation:deleteUser',
    )
    assert.equal(routePatternForPath(`/API/Items/${mongo}?x=1`), '/api/items/*')
    assert.equal(routePatternForPath('/api/Keys/cus_9fA2bC3dE4/**'), '/api/keys/*/**')
    assert.equal(routePatternForPath('/api/../admin'), '')
  })

  it('shared predicates classify their canonical shapes', () => {
    assert.ok(isUuidSegment('7B91C853-1234-4ABC-8DEF-0123456789AB'))
    assert.ok(!isUuidSegment('7b91c853-1234-4abc-8def-0123456789ab.html'))
    assert.ok(isNumericSegment('0042') && !isNumericSegment('42a'))
    assert.ok(isLongHexSegment('507f1f77bcf86cd799439011') && !isLongHexSegment('507f1f77bcf86cd'))
    assert.ok(isPrefixedIdSegment('cus_9fA2bC3d') && !isPrefixedIdSegment('CUS_9fA2bC3d'))
    assert.ok(
      isRedactedPlaceholderSegment('x[REDACTED:email]y') &&
        !isRedactedPlaceholderSegment('redacted'),
    )
    assert.ok(isCapabilityHandleSegment('cap:a.b-c_d:1') && !isCapabilityHandleSegment('cap:'))
  })

  it('snake_case route words stay literal, so two operations never share one finding fingerprint', () => {
    const hashOf = (endpoint: string) =>
      computeFindingFingerprint({
        origin: 'http://app.test',
        cwe: 'CWE-639',
        endpoint,
        method: 'GET',
      }).hash
    assert.notEqual(hashOf('/api/user_settings'), hashOf('/api/user_invoices'))
    assert.equal(normalizeEndpointTemplate('/api/export_invoices'), '/api/export_invoices')
    assert.equal(routePatternForPath('/api/user_settings'), '/api/user_settings')
    // Twin: one operation over real ids still keys ONE finding, letters-only random ids included.
    assert.equal(hashOf('/api/keys/cus_9fA2bC3dE4'), hashOf('/api/keys/cus_7hK4mN8pQ1'))
    for (const id of ['cus_9fA2bC3dE4', 'usr_abcdefg1', 'envelope_uewxkotkvckxethf'])
      assert.equal(normalizeEndpointTemplate(`/api/keys/${id}`), '/api/keys/:id', id)
  })

  it('pins a persisted computeFindingFingerprint hash', () => {
    const fp = computeFindingFingerprint({
      origin: 'HTTP://App.Test:80/',
      cwe: 'CWE-639',
      endpoint: '/API/Orgs/507f1f77bcf86cd799439011/Invoices/42?x=1',
      method: 'get',
      mutated: { kind: 'param', name: 'InvoiceId', location: 'path' },
    })
    assert.equal(
      fp.key,
      'http://app.test|/api/orgs/:id/invoices/:id|GET|mutated:param:invoiceid|CWE-639',
    )
    assert.equal(fp.hash, PINNED_FINGERPRINT_HASH)
  })
})

const PINNED_FINGERPRINT_HASH = '8e737d3c690f56e84192838d71702e0b547161771dcdc3b45593ad9bbc88e646'

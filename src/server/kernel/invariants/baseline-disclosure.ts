/**
 * Invariant 1 — Baseline-Differential Disclosure (V9-C1 microkernel). A disclosure claim confirms only
 * when the probe wire body differs from the caller's own-tenant / directory baseline in substantive, non-reflected content;
 * low-entropy catalog/metadata envelopes (directories, rosters, singular `{ doc: {...} }` wrappers) never confirm alone.
 *
 *   - `isReadOnlyDirectoryOrMetadataImpact`: catalog-key directory/metadata envelope detector (`docs`<->`doc`).
 *   - `analyzeCrossTenantTerminalEvidence`: positive, non-reflected foreign-tenant evidence (request tokens stripped;
 *     own-tenant text-baseline differential for structured-text foreign-path exports).
 *   - `evaluateBaselineDisclosureInvariant`: the verdict (`holds` iff cross-tenant disclosure is satisfied).
 *
 * Strictly pure: no I/O, no clocks/randomness/env, no async, no module-level mutable state, regex literals only.
 */
import type { HostTranscriptEntry } from '../../composite-receipt.ts'
import { stepMayReadState, stepReadsState } from '../../oracle-invariants.ts'
import {
  BATCH_DENIAL_KEYS,
  extractTenantMarkers,
  holdsOwnTenantOnlyVeto,
  isPlainKey,
  scanTenantMarkers,
  TENANT_MARKER_KEYS,
} from '../../v8-oracle-families.ts'
import { cleanExactPath, collectPossiblyMintedEntityIds } from '../../v8-oracle-hydrate.ts'
import { isHttpAuthDenied } from '../fact-graph/predicates.ts'
import { extractWireLeafSet, MAX_WIRE_BODY_CHARS, MAX_WIRE_LEAVES } from '../wire-leaves.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { asJson, readBodyJson, repeatsJsonKey } from '../support/json-leaves.ts'
import {
  hasOwnTenantTextBaselineDifferential,
  toTextExportView,
} from '../support/text-export-evidence.ts'
import { isErrorOrDeniedBatchObj } from '../support/hydrated-entry-primitives.ts'
import { stepRequestBody } from '../support/v8-family-evidence.ts'
import { isAnonEquivalentEntry } from './credential-provenance.ts'
import { isEntryReadOperation } from '../support/protocol-entry-codec.ts'

const PRIVILEGED_SENSITIVE_PATH_RE =
  /(?:^|\/)(?:vault|audit|secrets?|credentials?|keys?|tokens?|billing|payouts?|ledger|settlements?|treasury|backups?|exports?|downloads?|records?|admin|owner|internal|webhooks?|deployments?|releases?)(?:\/|$)/i
const READONLY_DIRECTORY_PATH_RE =
  /(?:^|\/)(?:members?|roster|directory|org_?directory|users|people|teams?|groups?|metadata|profiles?|orgs?|organizations?|workspaces?)(?:\/[^/]+)?(?:\/(?:members?|roster|directory|users|metadata|profile|info|summary))?$/i
/**
 * Plural content-container listing keys. Each one's singular form (trailing `s` stripped) is derived structurally as a
 * single-object metadata envelope (`docs` <-> `doc`), so a new container noun never needs a second hand-written entry.
 */
const CONTENT_CONTAINER_LISTING_KEYS: readonly string[] = Object.freeze([
  'docs',
  'documents',
  'files',
  'items',
  'projects',
])
const singularEnvelopeKeyOf = (pluralKey: string): string => pluralKey.replace(/s$/, '')
/** Singular single-object metadata wrappers (`{ doc: { id, title, folder } }`): allowlisted directory markers only when wrapping a plain object, never listing keys. */
const DIRECTORY_SINGULAR_WRAPPER_KEYS: ReadonlySet<string> = new Set(
  CONTENT_CONTAINER_LISTING_KEYS.map(singularEnvelopeKeyOf),
)
const DIRECTORY_KEY_ALLOWLIST: ReadonlySet<string> = new Set([
  'id',
  'userid',
  'user_id',
  'memberid',
  'member_id',
  'email',
  'pendingemail',
  'pending_email',
  'name',
  'displayname',
  'display_name',
  'username',
  'handle',
  'role',
  'roles',
  'slug',
  'region',
  'plan',
  'tier',
  'org',
  'orgid',
  'org_id',
  'organization',
  'organizationid',
  'organization_id',
  'tenant',
  'tenantid',
  'tenant_id',
  'workspace',
  'workspaceid',
  'workspace_id',
  'status',
  'active',
  'createdat',
  'created_at',
  'updatedat',
  'updated_at',
  'modifiedat',
  'modified_at',
  'createdby',
  'created_by',
  'updatedby',
  'updated_by',
  'count',
  'total',
  'members',
  'users',
  'roster',
  'directory',
  'teams',
  'groups',
  'orgs',
  'organizations',
  'metadata',
  'profile',
  'title',
  'folder',
  'folders',
  'docs',
  'documents',
  'items',
  'files',
  'projects',
  'workspaces',
  ...DIRECTORY_SINGULAR_WRAPPER_KEYS,
  'category',
  'type',
  'kind',
  'label',
  'labels',
  'tag',
  'tags',
  'visibility',
  'public',
  'shared',
  'parentid',
  'parent_id',
  'folderid',
  'folder_id',
  'page',
  'limit',
  'offset',
  'cursor',
  'nextcursor',
  'next_cursor',
  'hasmore',
  'has_more',
  'archived',
  'pinned',
  'starred',
  'version',
  'owner',
  'ownerid',
  'owner_id',
  'mimetype',
  'mime_type',
  'contenttype',
  'content_type',
  'size',
  'bytes',
  'length',
  'filename',
  'file_name',
  'extension',
  'ext',
  'etag',
  'icon',
  'color',
  'order',
  'position',
  'readonly',
  'read_only',
])
const DIRECTORY_MARKER_KEYS: ReadonlySet<string> = new Set([
  'members',
  'roster',
  'directory',
  'users',
  'pendingemail',
  'pending_email',
  'email',
  'role',
  'roles',
  'org',
  'orgs',
  'metadata',
  'profile',
  'docs',
  'documents',
  'folders',
  'files',
  'items',
  'workspaces',
  'workspace',
  'projects',
  'teams',
  'groups',
  'folder',
  ...DIRECTORY_SINGULAR_WRAPPER_KEYS,
])
/** Explicit read-only directory/metadata path prefixes where a single-object allowlisted wire body on PATCH/POST/PUT without corroborated readback stays read-only. */
const EXPLICIT_DIRECTORY_METADATA_PATH_RE =
  /(?:^|\/)(?:directory|org_?directory|roster|metadata|profiles?)(?:\/|$)/i
/** Keys whose object/array value makes a wire body a directory LISTING or metadata document (not a single-entity write acknowledgement). */
const DIRECTORY_LISTING_KEYS: ReadonlySet<string> = new Set([
  'members',
  'roster',
  'directory',
  'users',
  'orgs',
  'organizations',
  'teams',
  'groups',
  'workspaces',
  'folders',
  'metadata',
  'profile',
  ...CONTENT_CONTAINER_LISTING_KEYS,
])
const SENSITIVE_PAYLOAD_KEY_RE =
  /secret|passw|private|credential|api_?key|vault|audit|ledger|balance|amount|payout|settlement|token|signing|canary|ssn|card|iban/i

type MetadataEnvelopeShape = 'plural_listing' | 'singular_wrapper' | 'malformed_singular' | null
const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v)
/** Structural envelope shape of one (lowercased) wire-body key: a plural listing over an object/array, or a singular wrapper that must wrap a plain object. */
function metadataEnvelopeShape(lk: string, v: unknown): MetadataEnvelopeShape {
  if (DIRECTORY_LISTING_KEYS.has(lk)) return v && typeof v === 'object' ? 'plural_listing' : null
  if (DIRECTORY_SINGULAR_WRAPPER_KEYS.has(lk))
    return isPlainObject(v) ? 'singular_wrapper' : 'malformed_singular'
  return null
}
type DisclosureKeyKind = 'sensitive' | 'non_catalog' | 'malformed_envelope' | 'catalog'
/** Catalog classification of one wire-body key: low-entropy directory/metadata catalog keys vs. sensitive or non-catalog (substantive) fields. */
function classifyDisclosureKey(key: string, value: unknown): DisclosureKeyKind {
  const lk = key.toLowerCase()
  if (SENSITIVE_PAYLOAD_KEY_RE.test(lk)) return 'sensitive'
  if (!DIRECTORY_KEY_ALLOWLIST.has(lk)) return 'non_catalog'
  return metadataEnvelopeShape(lk, value) === 'malformed_singular'
    ? 'malformed_envelope'
    : 'catalog'
}

/**
 * True when a terminal exchange only exposes a directory/roster/member/metadata listing (never
 * sufficient alone to confirm `privilege_escalation`, `bfla`, or cross-tenant reads without private
 * wire-body content, mutation + readback, or a verified v8 oracle family). A mutating `PATCH`/`POST`/`PUT`
 * whose response is a static directory listing (object-nested or top-level array) or a static single-object
 * public directory/metadata document on an explicit directory/metadata path counts too unless a
 * host-corroborated post-mutation readback delta exists: the write verb alone is not evidence of a state
 * change, whatever role value the response echoes (a single-entity write acknowledgement off an explicit
 * directory path keeps its existing treatment).
 */
export function isReadOnlyDirectoryOrMetadataImpact(
  termEx: HostTranscriptEntry | undefined,
  postMutationDeltaCorroborated = false,
): boolean {
  if (!termEx) return false
  const mutatingVerb = /^(?:PATCH|POST|PUT)$/i.test(termEx.step.method.trim())
  // c60-dcb4c49ebf: veto polarity: a step that may read (an `unknown` effect included) stays inside the veto.
  if (!stepMayReadState(termEx.step) && (!mutatingVerb || postMutationDeltaCorroborated))
    return false
  const cleanPath = cleanExactPath(termEx.step.route ?? termEx.step.pathAndQuery)
  if (cleanPath && PRIVILEGED_SENSITIVE_PATH_RE.test(cleanPath)) return false
  const isDirPath = Boolean(cleanPath && READONLY_DIRECTORY_PATH_RE.test(cleanPath))
  const isExplicitDirPath = Boolean(
    cleanPath && EXPLICIT_DIRECTORY_METADATA_PATH_RE.test(cleanPath),
  )
  // c60-e869c5d418 / c60-967d3f645a: an `unread` body (a repeated key, a broker cut mark, malformed, past the body
  // ceiling, guard- or JSONP-wrapped) holds the veto: never a last-wins re-parse nor the non-JSON `isDirPath` fallback
  // that lifts the veto off a non-directory path. A json-less body decodes once through the sealed wire codec.
  const reading = readBodyJson(termEx.step)
  if (reading.kind === 'unread') return true
  const parsed = reading.kind === 'parsed' ? reading.value : undefined
  if (!parsed || typeof parsed !== 'object') return isDirPath && !mutatingVerb
  let hasDirMarker = false
  let hasListing = Array.isArray(parsed) && parsed.length > 0
  let allAllowed = true
  // Veto fails closed: a catalog-only prefix that exhausts the budget stays directory-only (unseen != private).
  walkJsonBounded(
    parsed,
    leafVisitor(() => undefined, {
      onEntry: (k, v) => {
        if (classifyDisclosureKey(k, v) !== 'catalog') {
          allAllowed = false
          return 'halt'
        }
        const lk = k.toLowerCase()
        if (DIRECTORY_MARKER_KEYS.has(lk)) hasDirMarker = true
        if (metadataEnvelopeShape(lk, v) === 'plural_listing') hasListing = true
        return 'descend'
      },
    }),
  )
  return (
    allAllowed &&
    (mutatingVerb && !stepMayReadState(termEx.step)
      ? hasListing || isExplicitDirPath
      : hasDirMarker || isDirPath)
  )
}

/**
 * Request-supplied tokens by source: URL path segments; query + decoded request body leaves (the recorded body text in
 * its own wire format, `stepRequestBody`); and request header / cookie values. A truncated or malformed request extraction
 * (body, headers, or URL parameters past the wire ceilings) is reported so callers fail closed (unseen leaves may be reflected).
 */
function collectRequestTokensBySource(entry: HostTranscriptEntry): {
  pathTokens: Set<string>
  queryAndBodyTokens: Set<string>
  headerTokens: Set<string>
  truncated: boolean
} {
  const pathTokens = new Set<string>(),
    queryAndBodyTokens = new Set<string>(),
    headerTokens = new Set<string>()
  const add = (target: Set<string>, raw: string | null | undefined): void => {
    // c60-7831a93c7f: every non-empty token, as `scanTenantMarkers` reads any non-empty JSON marker (no length floor or
    // ceiling): a dropped token (`tenant_id=7`) would credit its own echo as foreign evidence.
    const t = (raw ?? '').trim().toLowerCase()
    if (t) target.add(t)
  }
  const pq = entry.step.pathAndQuery ?? entry.step.route ?? ''
  // Request parameters as any common server parser reads them (union = the fail-closed direction): the WHATWG query
  // (every byte after the FIRST `?`, cut at `#`; also split on a later `?`), the same bytes split on `;` / `#` too,
  // and path matrix parameters (`;k=v` segment suffixes). Keys (plus nested-key segments) and values, repeated keys
  // included, under the registered wire ceilings.
  const params = new Set<string>()
  const readParams = (s: string): void => {
    for (const [k, v] of new URLSearchParams(s)) {
      params.add(k).add(v)
      for (const part of k.split(/[[\]]+/)) params.add(part) // qs / Rack / PHP nested keys (`a[b]`)
    }
  }
  let queryTruncated = pq.length > MAX_WIRE_BODY_CHARS
  if (pq && !queryTruncated) {
    const q = pq.indexOf('?')
    const queryPart = q < 0 ? '' : pq.slice(q + 1)
    for (const seg of (q < 0 ? pq : pq.slice(0, q)).split('/')) {
      if (!seg) continue
      add(pathTokens, seg)
      try {
        add(pathTokens, decodeURIComponent(seg))
      } catch {
        /* ignore */
      }
      if (seg.includes(';')) readParams(seg.slice(seg.indexOf(';') + 1).replaceAll(';', '&'))
    }
    const fragmentCut = queryPart.split('#', 1)[0]!
    readParams(fragmentCut)
    readParams(fragmentCut.replaceAll('?', '&')) // a later `?` as a separator: keeps every pre-BH108 token
    readParams(queryPart.replace(/[;#]/g, '&'))
    queryTruncated = params.size > MAX_WIRE_LEAVES
    for (const t of [...params].slice(0, MAX_WIRE_LEAVES)) add(queryAndBodyTokens, t)
  }
  // C60-S6D: the unfolded recorded body (`stepRequestBody`: raw wire text first, BH67), decoded in its own wire format
  // (form / multipart / JSON, repeated keys kept); `null` (a lossy or carrier-only body) is unreadable: fail closed.
  const bodyText = stepRequestBody(entry)
  const req = extractWireLeafSet({ body: bodyText, headers: entry.step.requestHeaders ?? null })
  // R3-05 S6D: an opaque body (plain text, a JSON string recorded as `requestJson`) yields no leaves: its whole text and
  // every word are request-supplied (union = fail closed), never a non-reflected foreign marker.
  if (req.bodyFormat === 'opaque' && bodyText)
    for (const t of [bodyText, ...bodyText.split(/[^\w.@-]+/)]) add(queryAndBodyTokens, t)
  for (const leaf of req.leaves) {
    if (leaf.format !== 'hdr') {
      add(leaf.format === 'cookie' ? headerTokens : queryAndBodyTokens, leaf.value)
      continue
    }
    add(headerTokens, leaf.value)
    for (const part of leaf.value.split(/[;,]/)) {
      const eq = part.indexOf('=')
      add(headerTokens, eq < 0 ? part.replace(/^\s*\S+\s+/, '') : part.slice(eq + 1))
    }
  }
  // c60-16563c58c0: the JSON decode folds a repeated object key last-wins, dropping the shadowed values the wire
  // carried (a first-wins server may read them). Such a body also contributes every decoded scalar literal of its raw
  // text (keys included: union = fail closed); an undecodable literal or one past the leaf ceiling fails closed.
  const folded = req.bodyFormat === 'json' && bodyText !== null && repeatsJsonKey(bodyText)
  const dupKeyLiterals = folded ? jsonScalarLiterals(bodyText) : []
  const dupKeyTruncated = dupKeyLiterals === null || dupKeyLiterals.length > MAX_WIRE_LEAVES
  if (!dupKeyTruncated) for (const t of dupKeyLiterals) add(queryAndBodyTokens, t)
  // c60-24685bae2a: the decoder marks that lossy fold `truncated`; the literals above recover every copy, so only a
  // ceiling cut of the same header + body leaves (re-walked from the parsed document) still fails closed.
  const parsed = folded ? asJson(bodyText) : undefined
  const reqCut = !folded
    ? req.truncated
    : parsed === undefined ||
      extractWireLeafSet({ json: parsed, headers: entry.step.requestHeaders ?? null }).truncated
  return {
    pathTokens,
    queryAndBodyTokens,
    headerTokens,
    truncated: reqCut || queryTruncated || bodyText === null || dupKeyTruncated,
  }
}

/**
 * Every decoded scalar literal of a JSON text in wire order: string literals (keys and values) JSON-decoded, bare
 * number / boolean / null tokens verbatim plus decoded. Lossless where `JSON.parse` is not: a repeated key's shadowed
 * values are kept. `null` when a literal does not decode (fail closed).
 */
function jsonScalarLiterals(text: string): string[] | null {
  const out: string[] = []
  let bare = ''
  for (let i = 0; i <= text.length; i += 1) {
    const ch = text[i]
    if (ch === '"') {
      let j = i + 1
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1
      const lit = asJson(`[${text.slice(i, j + 1)}]`) // the shared fail-closed decoder (`undefined` = undecodable)
      if (!Array.isArray(lit) || lit.length !== 1 || typeof lit[0] !== 'string') return null
      out.push(lit[0])
      i = j
    } else if (ch === undefined || '{}[],: \t\n\r'.includes(ch)) {
      if (bare) {
        const dec = asJson(`[${bare}]`) // R3-05: also the decoded spelling (`1e1` / `10.0` read as `10`, like the leaves)
        if (!Array.isArray(dec) || dec.length !== 1) return null
        out.push(bare, String(dec[0]))
      }
      bare = ''
    } else bare += ch
  }
  return out
}

/** A non-empty string, finite number, or non-empty object/array; boolean flags (`{ private: true }`) carry no content. */
const isSubstantiveValue = (v: unknown): boolean =>
  (typeof v === 'string' && v.trim() !== '') ||
  (typeof v === 'number' && Number.isFinite(v)) ||
  (Boolean(v) && typeof v === 'object' && Object.keys(v as object).length > 0)

/** One open object of the record walk (`child*`: what the entry being walked passes down to the objects under it). */
const tenantRecordFrame = (denied: boolean, inArray: boolean) => ({
  ...{ denied, inArray, pathForeign: new Set<string>() },
  hasOwn: false, // an own-tenant marker on this object or anywhere below it, denied rows included
  substantive: false, // a sensitive field, or a content-bearing record below that no own-tenant marker claims
  listed: false, // as `substantive`, or a top-level array row of catalog fields only (`{ id, title }`)
  ...{ rowContent: false, catalogContent: false, keys: 0 },
  ...{ childDenied: denied, childInArray: false },
})

/**
 * recall-081eb64c5c: the path-named foreign tenants (`candidates`) that own a served record, not merely an envelope the
 * server echoed the path into. The marker's object must be undenied, hold content, and hold no own-tenant marker at any
 * depth; once the response carries an own-tenant marker anywhere, only an array row with non-catalog content counts (a
 * sibling summary, meta or filter object is an echo). A clipped walk may hide an own marker, so it credits none (fail closed).
 */
function pathTenantsOwningRecords(
  json: unknown,
  candidates: ReadonlySet<string>,
  attackerTenants: ReadonlySet<string>,
  canon: (t: string) => string,
): Set<string> {
  const root = tenantRecordFrame(false, false)
  root.childInArray = Array.isArray(json)
  const open = [root],
    owning: (typeof root)[] = []
  const walk = walkJsonBounded(
    json,
    leafVisitor(() => undefined, {
      skipObject: obj => {
        const up = open.at(-1)!
        const denied = up.childDenied || isErrorOrDeniedBatchObj(obj)
        open.push(tenantRecordFrame(denied, up.childInArray))
        return false
      },
      onEntry: (k, v) => {
        if (!isPlainKey(k)) return 'skip'
        const f = open.at(-1)!
        f.keys += 1
        f.childDenied = f.denied || BATCH_DENIAL_KEYS.has(k.trim().toLowerCase())
        f.childInArray = Array.isArray(v)
        if (TENANT_MARKER_KEYS.has(k.toLowerCase())) {
          const t = typeof v === 'string' ? canon(v.trim().toLowerCase()) : ''
          if (attackerTenants.has(t)) f.hasOwn = true
          else if (!f.childDenied && candidates.has(t)) f.pathForeign.add(t)
        } else if (!f.childDenied && isSubstantiveValue(v)) {
          if (isPlainObject(v) && isErrorOrDeniedBatchObj(v)) return 'descend' // a nested refusal is no content
          const kind = classifyDisclosureKey(k, v)
          if (kind === 'sensitive') f.substantive = true
          else if (kind !== 'catalog') f.rowContent = true
          else f.catalogContent = true
        }
        return 'descend'
      },
      onObjectEnd: () => {
        const f = open.pop()!,
          up = open.at(-1)!
        if (f.hasOwn) up.hasOwn = true
        if (f.denied || f.hasOwn) return
        const row = f.inArray && f.keys >= 2
        if (row && f.rowContent) f.substantive = true
        if (f.substantive) up.substantive = true
        if (!f.substantive && !f.listed && !(row && f.catalogContent && open.length <= 2)) return
        up.listed = true
        owning.push(f)
      },
    }),
  )
  if (walk.kind === 'budget_exhausted') return new Set()
  const credited = owning.filter(f => !root.hasOwn || (f.substantive && f.inArray && f.keys >= 2))
  return new Set(credited.flatMap(f => [...f.pathForeign]))
}

/**
 * Host-known tenant set gating the text (CSV/TSV/KV) marker fallback of `extractTenantMarkers`: attacker tenants, tenant
 * aliases, and host-attested persona tenants of the cited exchanges. Request-supplied tokens are never host-known, so an
 * export of arbitrary strings with no host-known tenant yields no markers (fail closed).
 */
function hostKnownTenants(
  attackerTenants: ReadonlySet<string>,
  tenantAliases: Readonly<Record<string, string>> | undefined,
  entries: readonly HostTranscriptEntry[],
): Set<string> {
  const known = new Set<string>([
    ...attackerTenants,
    ...Object.keys(tenantAliases ?? {}),
    ...Object.values(tenantAliases ?? {}),
  ])
  for (const e of entries)
    for (const t of [e.actorTenant, e.step.actor.tenant]) if (t?.trim()) known.add(t.trim())
  return known
}

const STATIC_WEB_ASSET_CT_RE =
  /^(?:text\/css|application\/(?:x-)?javascript|text\/javascript|application\/ecmascript|text\/ecmascript|font\/|application\/font-|application\/vnd\.ms-fontobject)/i
const STATIC_WEB_ASSET_EXT_RE = /\.(?:css|js|mjs|woff2?|ttf|otf|eot)$/i

function isStaticWebAssetEntry(entry: HostTranscriptEntry): boolean {
  const rawCt =
    Object.entries(entry.step.responseHeaders ?? {}).find(
      ([k]) => k.toLowerCase() === 'content-type',
    )?.[1] ?? ''
  const ct = rawCt.split(';', 1)[0]!.trim().toLowerCase()
  if (ct && STATIC_WEB_ASSET_CT_RE.test(ct)) return true
  const cleanPath = cleanExactPath(entry.step.route ?? entry.step.pathAndQuery)
  return Boolean(
    (!ct || ct === 'application/octet-stream') &&
    cleanPath &&
    STATIC_WEB_ASSET_EXT_RE.test(cleanPath),
  )
}

function isCsvOrJsonEntry(entry: HostTranscriptEntry): boolean {
  if (entry.step.json !== undefined) return true
  const body = typeof entry.step.body === 'string' ? entry.step.body.trim() : ''
  if (body && /^[\[{]/.test(body)) return true
  const ct =
    Object.entries(entry.step.responseHeaders ?? {})
      .find(([k]) => k.toLowerCase() === 'content-type')?.[1]
      ?.toLowerCase() ?? ''
  if (ct.includes('json') || ct.includes('csv')) return true
  if (body && /^[^\r\n,]+,[^\r\n,]+(?:\r?\n[^\r\n,]+,[^\r\n,]+)+/.test(body)) return true
  return false
}

export interface CrossTenantTerminalAnalysis {
  ownTenantOnly: boolean
  hasForeignTenantData: boolean
  reflectedTenantOnly: boolean
  crossTenantSatisfied: boolean
}

/**
 * Positive non-reflected cross-tenant evidence evaluator for `CROSS_TENANT_CLASS_RE`.
 * Strips attacker-supplied request URL path/query/body tokens from JSON and CSV tenant markers so a reflected segment never proves foreign impact; a structured-text
 * foreign-path export keeps path markers only with `hasCleanDeniedTerminalControl` (clean 401/403 on the exact terminal route) plus an own-tenant baseline differential.
 */
export function analyzeCrossTenantTerminalEvidence(
  termEx: HostTranscriptEntry | undefined,
  attackerTenants: ReadonlySet<string>,
  isStub: boolean,
  hasBody: boolean,
  upstreamEntries: readonly HostTranscriptEntry[],
  hasPostMutation: boolean,
  hasVerifiedMultiHopTermEdge: boolean,
  tenantAliases?: Readonly<Record<string, string>>,
  hasCleanDeniedTerminalControl = false,
  textExportCorroborationEntries: readonly HostTranscriptEntry[] = [],
): CrossTenantTerminalAnalysis {
  if (!termEx) {
    return {
      ownTenantOnly: false,
      hasForeignTenantData: false,
      reflectedTenantOnly: false,
      crossTenantSatisfied: hasPostMutation,
    }
  }
  const canon = (t: string): string =>
    tenantAliases && Object.hasOwn(tenantAliases, t) ? tenantAliases[t]! : t
  const isStaticAsset = isStaticWebAssetEntry(termEx)
  const known = isStaticAsset
    ? undefined
    : hostKnownTenants(attackerTenants, tenantAliases, [
        termEx,
        ...upstreamEntries,
        ...textExportCorroborationEntries,
      ])
  const rawToks = collectRequestTokensBySource(termEx)
  // Veto scope (own-tenant-only / reflected) keeps denied rows: dropping an own-tenant denied row must never lift the
  // own-tenant veto. Only served (non-denied) markers count as positive foreign evidence. Host-known gating narrows only
  // that positive evidence: the veto scope also reads text candidates echoing a request token (every candidate when the
  // request extraction is truncated), so an echoed non-host-known tenant keeps the reflected-only veto (fail closed).
  const vetoKnown =
    known &&
    new Set([
      ...known,
      ...(rawToks.truncated
        ? (termEx.step.body ?? '')
            .slice(0, 65536)
            .toLowerCase()
            .split(/[^\w.@-]+/)
        : // A text marker has at least 2 chars, so a 1-char token (`page=1`) never names an unseen one.
          [...rawToks.pathTokens, ...rawToks.queryAndBodyTokens, ...rawToks.headerTokens].filter(
            t => t.length >= 2,
          )),
    ])
  const scanOf = (skipDenied: boolean, kn: ReadonlySet<string> | undefined) =>
    scanTenantMarkers(termEx.step.json, termEx.step.body, skipDenied, kn)
  const vetoScan = scanOf(false, vetoKnown),
    allMarkers = new Set([...vetoScan.markers].map(canon)),
    servedMarkers = new Set([...scanOf(true, known).markers].map(canon))
  const pathTokens = new Set<string>([...rawToks.pathTokens].map(canon)),
    queryAndBodyTokens = new Set<string>([...rawToks.queryAndBodyTokens].map(canon)),
    headerTokens = new Set<string>([...rawToks.headerTokens].map(canon))
  const reqCitesOwnTenant =
    attackerTenants.size > 0 &&
    [...pathTokens, ...queryAndBodyTokens].some(t => attackerTenants.has(t))
  const foreignPathTextExport =
    hasCleanDeniedTerminalControl &&
    termEx.step.json === undefined &&
    !isStaticAsset &&
    !isStub &&
    hasBody &&
    attackerTenants.size > 0 &&
    ![...pathTokens].some(t => attackerTenants.has(t)) &&
    hasOwnTenantTextBaselineDifferential(
      toTextExportView(termEx),
      upstreamEntries.map(toTextExportView),
      textExportCorroborationEntries.map(toTextExportView),
      new Set(
        [...pathTokens].filter(
          t =>
            allMarkers.has(t) &&
            !attackerTenants.has(t) &&
            !queryAndBodyTokens.has(t) &&
            !headerTokens.has(t),
        ),
      ),
      attackerTenants,
      canon,
    )
  const reading = readBodyJson(termEx.step)
  const creditedPathTokens = foreignPathTextExport
    ? pathTokens
    : reading.kind !== 'parsed' || rawToks.truncated || reqCitesOwnTenant
      ? new Set<string>()
      : pathTenantsOwningRecords(reading.value, pathTokens, attackerTenants, canon)
  const strippedTokens = new Set<string>([
    ...[...pathTokens].filter(t => !creditedPathTokens.has(t)),
    ...queryAndBodyTokens,
    ...headerTokens,
  ])
  // A truncated request extraction leaves unseen (possibly reflected) request leaves: no marker is provably
  // non-reflected, so the terminal contributes no positive foreign evidence (fail closed).
  const nonReflected = rawToks.truncated
    ? new Set<string>()
    : new Set<string>([...servedMarkers].filter(m => !strippedTokens.has(m)))

  // A reflected foreign token that owns no record never lifts the veto; own markers stay, cited by the request or not.
  const isOwn = (t: string): boolean => attackerTenants.has(t)
  const counts = (t: string): boolean => rawToks.truncated || isOwn(t) || !strippedTokens.has(t)
  const vetoMarkers = { markers: new Set([...allMarkers].filter(counts)), walk: vetoScan.walk }
  const ownTenantOnly = attackerTenants.size > 0 && holdsOwnTenantOnlyVeto(vetoMarkers, isOwn)
  const reflectedTenantOnly = allMarkers.size > 0 && nonReflected.size === 0
  const directForeign = Boolean(
    !isStub &&
    hasBody &&
    attackerTenants.size > 0 &&
    [...nonReflected].some(t => !attackerTenants.has(t)),
  )

  const upstreamNonReflectedForeign = Boolean(
    !isStub &&
    hasBody &&
    !ownTenantOnly &&
    attackerTenants.size > 0 &&
    upstreamEntries.some(e => {
      const m = new Set([...extractTenantMarkers(e.step.json, e.step.body, true)].map(canon))
      if (m.size === 0) return false
      const u = collectRequestTokensBySource(e)
      if (u.truncated) return false
      const reflected = new Set(
        [...u.pathTokens, ...u.queryAndBodyTokens, ...u.headerTokens].map(canon),
      )
      return [...m].some(t => !reflected.has(t) && !attackerTenants.has(t))
    }),
  )

  const hasForeignTenantData = directForeign || upstreamNonReflectedForeign
  const opaquePlainTextMultiHop = Boolean(
    !isStub &&
    hasBody &&
    !ownTenantOnly &&
    !reflectedTenantOnly &&
    !isCsvOrJsonEntry(termEx) &&
    !isStaticAsset &&
    hasVerifiedMultiHopTermEdge,
  )
  const crossTenantSatisfied = hasPostMutation || hasForeignTenantData || opaquePlainTextMultiHop

  return { ownTenantOnly, hasForeignTenantData, reflectedTenantOnly, crossTenantSatisfied }
}

/** Remediation reason when a cross-tenant disclosure claim lacks positive non-reflected foreign evidence. */
export const CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON =
  'terminal_impact_unproven: cross-tenant class requires positive non-reflected foreign tenant data (request URL/query tokens stripped) or persisted mutation readback.'
/** BAC single-principal 404 -> 200 read: crosses no victim, tenant, or privilege boundary. */
export const SAME_PERSONA_SELF_FLOW_REASON =
  'same_persona_self_flow_not_bola: no victim tenant, foreign data, or 401/403 privilege boundary.'
type Hte = HostTranscriptEntry
/** Every exchange is the terminal's own account, anon-equivalent, or a same-key (tenant + role) peer, and none is 401/403. */
export const isSinglePrincipalChain = (
  exs: readonly (Hte | undefined)[],
  termEx: Hte,
  sameAcct: (a: Hte, b: Hte) => boolean,
  peerKeys: readonly ((e: Hte) => unknown)[],
): boolean =>
  exs.every(
    e =>
      !e ||
      ((sameAcct(e, termEx) ||
        isAnonEquivalentEntry(e) ||
        peerKeys.every(f => f(e) && f(e) === f(termEx))) &&
        !isHttpAuthDenied(e.step.status)),
  )
/** Write mints a server id or unechoed id/_id/uuid (rejection polarity: an unreadable request may mint). */
export const mintsNewId = (e: Hte): boolean =>
  collectPossiblyMintedEntityIds([e]).size > 0 ||
  (!isEntryReadOperation(e) &&
    !stepReadsState(e.step) &&
    [...JSON.stringify(e.step.json ?? 0).matchAll(/"(?:_?id|uuid)":"?([\w-]+)/gi)].some(
      m =>
        !`${e.step.pathAndQuery ?? e.step.route ?? ''} ${stepRequestBody(e) ?? ''}`
          .split(/[^\w-]+/)
          .includes(m[1]!),
    ))

// --- Invariant verdict --------------------------------------------------------------------------------------------

export interface BaselineDisclosureInput {
  readonly termEx: HostTranscriptEntry | undefined
  readonly attackerTenants: ReadonlySet<string>
  readonly isStub: boolean
  readonly hasBody: boolean
  /** Verified upstream (own-tenant baseline) exchanges of the chain. */
  readonly upstreamEntries: readonly HostTranscriptEntry[]
  readonly hasPostMutation: boolean
  readonly hasVerifiedMultiHopTermEdge: boolean
  readonly tenantAliases?: Readonly<Record<string, string>>
  /** Clean 401/403 control on the exact terminal route (admits structured-text foreign-path exports). */
  readonly hasCleanDeniedTerminalControl?: boolean
  /** Custody-verified foreign-owner readbacks (dedicated channel, disjoint from hops); absent = none (fail closed). */
  readonly textExportCorroborationEntries?: readonly HostTranscriptEntry[]
}

export interface BaselineDisclosureVerdict extends CrossTenantTerminalAnalysis {
  readonly invariant: 'baseline_disclosure'
  /** Positive non-reflected foreign disclosure (or persisted mutation readback) beyond the own-tenant baseline. */
  readonly holds: boolean
  readonly reason: string | null
  /** Terminal exposes only a low-entropy directory / metadata envelope (no corroborated post-mutation delta). */
  readonly readOnlyMetadataImpact: boolean
}

/** Invariant 1: baseline-differential disclosure verdict for a composite terminal exchange. */
export function evaluateBaselineDisclosureInvariant(
  input: BaselineDisclosureInput,
): BaselineDisclosureVerdict {
  const analysis = analyzeCrossTenantTerminalEvidence(
    input.termEx,
    input.attackerTenants,
    input.isStub,
    input.hasBody,
    input.upstreamEntries,
    input.hasPostMutation,
    input.hasVerifiedMultiHopTermEdge,
    input.tenantAliases,
    input.hasCleanDeniedTerminalControl ?? false,
    input.textExportCorroborationEntries ?? [],
  )
  return {
    ...analysis,
    invariant: 'baseline_disclosure',
    holds: analysis.crossTenantSatisfied,
    reason: analysis.crossTenantSatisfied ? null : CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON,
    readOnlyMetadataImpact: isReadOnlyDirectoryOrMetadataImpact(
      input.termEx,
      input.hasPostMutation,
    ),
  }
}

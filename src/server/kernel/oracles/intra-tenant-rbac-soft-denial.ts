/**
 * P0-1 differentially derived soft-200 denial witness (`layer: kernel`; pure, sync, zero-regex, zero-wordlist, locale
 * independent). Some apps refuse a lower persona with a 2xx HTML refusal page or a 2xx JSON error envelope, never a
 * 401/403. The refusal template is learned from the run's own exchanges and never from denial text. A lower-persona
 * 2xx is `soft_denied` only when all of the following hold:
 *  (a) its structural skeleton (markup tag/text skeleton with id-like tokens masked, or the JSON key shape with all
 *      leaf values dropped) is identical on >= 2 operation-distinct requests of the same principal. On each of those
 *      requests a strictly outranking owner replayed the exact same inputs and got a substantive 2xx whose structure
 *      differs even after collections are collapsed. A JSON receipt whose collapsed shape is contained in the owner's
 *      (every key path present there with the same type, `null` matching any) is the owner's own resource with less
 *      data (an empty or filtered view with empty-only keys omitted), never a refusal template;
 *  (b) it shares no content atom with those owner 2xx responses once owner chrome is removed (owner chrome = atoms
 *      present in every corroborating owner response);
 *  (c) no outranking owner 2xx and no anonymous 2xx anywhere in the run carries that skeleton (shared empty-list,
 *      validation, login-shell and request-reflected templates);
 *  (d) the same principal still gets a substantive 2xx with a different skeleton after its last template receipt
 *      (the session is alive, so an expired-session shell never qualifies).
 * The host ledger / resolver and the kernel premise validators call this same function.
 */
import { isHttp2xx, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
} from '../support/bounded-json-walk.ts'
import {
  bindEvidence,
  operationBindingSuffix,
  operationRequirement,
  type RecordedRequest,
} from '../support/evidence-binding.ts'
import { canonicalBodyText } from './tenancy-visibility.ts'

/** One recorded exchange as the differential sees it; the caller decides principal identity and rank. */
export interface SoftDenialSample {
  readonly id: string
  readonly seq: number
  /** Credential identity; `''` = anonymous / credential-free. */
  readonly principal: string
  /** Strictly outranks the candidate's principal in the candidate's tenant. */
  readonly outranks: boolean
  /** 2xx with no redirect header. */
  readonly ok2xx: boolean
  /** Decoded semantic success carrying substantive data. */
  readonly substantive: boolean
  readonly request: RecordedRequest
  readonly responseBody: string
  readonly responseJson: unknown
}
export type SoftDenialUnprovenCode =
  | 'soft_denial_candidate_ineligible'
  | 'soft_denial_skeleton_undecodable'
  | 'soft_denial_template_seen_by_owner'
  | 'soft_denial_template_seen_anonymously'
  | 'soft_denial_owner_replay_missing'
  | 'soft_denial_single_operation'
  | 'soft_denial_owner_structure_shared'
  | 'soft_denial_shares_owner_content'
  | 'soft_denial_session_unproven'
export type SoftDenialVerdict =
  | {
      readonly ok: true
      readonly skeleton: string
      /** Every lower template receipt and owner replay that corroborates the template, plus the liveness read. */
      readonly corroboratingIds: readonly string[]
    }
  | { readonly ok: false; readonly code: SoftDenialUnprovenCode }

interface DecodedResponse {
  /** Template identity: value-free JSON shape, or the markup tag/text skeleton with id-like tokens masked. */
  readonly skeleton: string
  /** Owner-template identity: JSON shape with every collection collapsed, or the tag-only markup skeleton. */
  readonly structure: string
  /** JSON only: every collapsed key path with its value kinds (array elements share one path); `null` = markup. */
  readonly paths: ReadonlyMap<string, ReadonlySet<string>> | null
  /** Content atoms: whole leaf / text-node values plus id- or canary-like tokens. */
  readonly atoms: ReadonlySet<string>
}

/** A token with a digit at least this long is id / counter / canary material (masked in skeletons, kept as atom). */
const ID_TOKEN_MIN_DIGIT_CHARS = 3
/** A token at least this long is opaque token material (nonce, hash, session id) regardless of its alphabet. */
const OPAQUE_TOKEN_MIN_CHARS = 16
const RAW_TEXT_TAGS: ReadonlySet<string> = new Set(['script', 'style'])

const unproven = (code: SoftDenialUnprovenCode): SoftDenialVerdict => ({ ok: false, code })
const isSpace = (c: number): boolean => c <= 32 || c === 160
const isDigit = (c: number): boolean => c >= 48 && c <= 57
const isNameChar = (c: number): boolean =>
  isDigit(c) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 58 || c === 33

function tokensOf(text: string): string[] {
  const out: string[] = []
  let start = -1
  for (let i = 0; i <= text.length; i++) {
    const sp = i === text.length || isSpace(text.charCodeAt(i))
    if (!sp && start < 0) start = i
    else if (sp && start >= 0) {
      out.push(text.slice(start, i))
      start = -1
    }
  }
  return out
}
function isIdLike(tok: string): boolean {
  if (tok.length >= OPAQUE_TOKEN_MIN_CHARS) return true
  if (tok.length < ID_TOKEN_MIN_DIGIT_CHARS) return false
  for (let i = 0; i < tok.length; i++) if (isDigit(tok.charCodeAt(i))) return true
  return false
}
function addTextAtoms(text: string, atoms: Set<string>): string[] {
  const toks = tokensOf(text)
  if (toks.length === 0) return toks
  atoms.add(toks.join(' '))
  for (const t of toks) if (isIdLike(t)) atoms.add(t)
  return toks
}

interface JsonForm {
  readonly shape: string
  readonly collapsed: string
}
const LEAF = (t: string): JsonForm => ({ shape: t, collapsed: t })
type PathKinds = Map<string, Set<string>>
const addKind = (paths: PathKinds, path: string, kind: string): void => {
  const set = paths.get(path) ?? new Set<string>()
  set.add(kind)
  paths.set(path, set)
}
function jsonForm(
  v: unknown,
  depth: number,
  left: { n: number },
  atoms: Set<string>,
  paths: PathKinds,
  path: string,
): JsonForm | null {
  if (depth > KERNEL_JSON_WALK_MAX_DEPTH || --left.n < 0) return null
  const f = jsonNode(v, depth, left, atoms, paths, path)
  if (f) addKind(paths, path, f.collapsed.charAt(0))
  return f
}
function jsonNode(
  v: unknown,
  depth: number,
  left: { n: number },
  atoms: Set<string>,
  paths: PathKinds,
  path: string,
): JsonForm | null {
  if (v === null) return LEAF('z')
  if (typeof v === 'string') {
    addTextAtoms(v, atoms)
    return LEAF('s')
  }
  if (typeof v === 'number') {
    if (Number.isFinite(v)) atoms.add(String(v))
    return LEAF('n')
  }
  if (typeof v === 'boolean') return LEAF('b')
  if (Array.isArray(v)) {
    const shapes = new Set<string>()
    for (const el of v) {
      const f = jsonForm(el, depth + 1, left, atoms, paths, `${path}[]`)
      if (!f) return null
      shapes.add(f.shape)
    }
    return { shape: `[${[...shapes].sort().join(',')}]`, collapsed: '[]' }
  }
  if (typeof v !== 'object') return null
  const shapes: string[] = [],
    collapsed: string[] = []
  for (const k of Object.keys(v).sort()) {
    const key = JSON.stringify(k)
    const f = jsonForm(
      (v as Record<string, unknown>)[k],
      depth + 1,
      left,
      atoms,
      paths,
      `${path}.${key}`,
    )
    if (!f) return null
    shapes.push(`${key}:${f.shape}`)
    collapsed.push(`${key}:${f.collapsed}`)
  }
  return { shape: `{${shapes.join(',')}}`, collapsed: `{${collapsed.join(',')}}` }
}

/** Markup / text skeleton: tag names (attributes dropped), text nodes with id-like tokens masked; raw-text skipped. */
function markupForm(body: string): DecodedResponse | null {
  const low = body.toLowerCase(),
    parts: string[] = [],
    tags: string[] = [],
    atoms = new Set<string>()
  let i = 0,
    at = 0
  const text = (end: number): void => {
    const toks = addTextAtoms(body.slice(i, end), atoms)
    if (toks.length > 0) parts.push(`t:${toks.map(t => (isIdLike(t) ? '#' : t)).join(' ')}`)
  }
  while (at < body.length) {
    const lt = body.indexOf('<', at)
    if (lt < 0) break
    if (low.startsWith('<!--', lt)) {
      text(lt)
      const end = body.indexOf('-->', lt + 4)
      i = at = end < 0 ? body.length : end + 3
      continue
    }
    const closing = body.charCodeAt(lt + 1) === 47
    let j = lt + (closing ? 2 : 1)
    while (j < body.length && isNameChar(body.charCodeAt(j))) j++
    const name = low.slice(lt + (closing ? 2 : 1), j)
    const gt = name ? body.indexOf('>', j) : -1
    if (gt < 0) {
      // A bare `<` stays text.
      at = lt + 1
      continue
    }
    text(lt)
    const tag = `<${closing ? '/' : ''}${name}>`
    parts.push(tag)
    tags.push(tag)
    i = at = gt + 1
    if (!closing && RAW_TEXT_TAGS.has(name)) {
      const end = low.indexOf(`</${name}`, at)
      i = at = end < 0 ? body.length : end
    }
  }
  text(body.length)
  if (parts.length === 0) return null
  return { skeleton: `m:${parts.join('\n')}`, structure: `m:${tags.join('')}`, paths: null, atoms }
}

function decodeResponse(body: string, json: unknown): DecodedResponse | null {
  if (json !== null && typeof json === 'object') {
    const atoms = new Set<string>(),
      paths: PathKinds = new Map()
    const f = jsonForm(json, 0, { n: KERNEL_JSON_WALK_MAX_NODES }, atoms, paths, '$')
    return f ? { skeleton: `j:${f.shape}`, structure: `j:${f.collapsed}`, paths, atoms } : null
  }
  return body.trim() ? markupForm(body) : null
}

/**
 * The lower receipt's structure is the owner's (markup: identical tags) or, for JSON, contained in it: every lower key
 * path exists in the owner response with a shared value kind, and a lower `null` matches any owner kind.
 */
function ownerStructureShared(low: DecodedResponse, owner: DecodedResponse): boolean {
  if (low.structure === owner.structure) return true
  if (!low.paths || !owner.paths) return false
  for (const [path, kinds] of low.paths) {
    const ownerKinds = owner.paths.get(path)
    if (!ownerKinds) return false
    for (const k of kinds) if (k !== 'z' && !ownerKinds.has(k)) return false
  }
  return true
}

/** Exact-input identity: method, path with sorted query, canonical body. */
function inputKey(r: RecordedRequest): string {
  const raw = r.pathAndQuery.split('#')[0] ?? '',
    q = raw.indexOf('?')
  let path = q >= 0 ? raw.slice(0, q) : raw
  while (path.length > 1 && path.endsWith('/')) path = path.slice(0, -1)
  const query =
    q >= 0
      ? [...new URLSearchParams(raw.slice(q + 1))]
          .map(([k, v]) => `${k}=${v}`)
          .sort()
          .join('&')
      : ''
  return `${r.method.trim().toUpperCase()} ${path}?${query} ${canonicalBodyText(r.requestBody)}`
}
const replays = (lower: SoftDenialSample, owner: SoftDenialSample): boolean =>
  inputKey(lower.request) === inputKey(owner.request) &&
  bindEvidence([operationRequirement(lower.request, owner.request)]).bound
/** Operation-distinct only on a decoded contradiction; an unobserved operation never counts as distinct. */
const operationDistinct = (a: SoftDenialSample, b: SoftDenialSample): boolean =>
  operationBindingSuffix(bindEvidence([operationRequirement(a.request, b.request)])) ===
  'operation_unbound'

/** Differential soft-denial verdict for `candidateId` over every same-origin sample of the run. */
export function assessSoftDenial(
  candidateId: string,
  samples: readonly SoftDenialSample[],
): SoftDenialVerdict {
  const memo = new Map<SoftDenialSample, DecodedResponse | null>()
  const dec = (s: SoftDenialSample): DecodedResponse | null => {
    if (!memo.has(s)) memo.set(s, decodeResponse(s.responseBody, s.responseJson))
    return memo.get(s) ?? null
  }
  const cand = samples.find(s => s.id === candidateId)
  if (!cand || !cand.principal || cand.outranks || !cand.ok2xx)
    return unproven('soft_denial_candidate_ineligible')
  const tpl = dec(cand)
  if (!tpl) return unproven('soft_denial_skeleton_undecodable')
  const isTemplate = (s: SoftDenialSample): boolean => s.ok2xx && dec(s)?.skeleton === tpl.skeleton
  // (c) The template never reaches an outranking owner or an anonymous caller anywhere in the run.
  for (const s of samples) {
    if (!isTemplate(s)) continue
    if (s.outranks) return unproven('soft_denial_template_seen_by_owner')
    if (!s.principal) return unproven('soft_denial_template_seen_anonymously')
  }
  const lows = [
    cand,
    ...samples.filter(s => s !== cand && s.principal === cand.principal && isTemplate(s)),
  ]
  // (a) + (d) One owner exact-input replay per operation-distinct lower template receipt.
  const pairs: { readonly low: SoftDenialSample; readonly owner: SoftDenialSample }[] = []
  for (const low of lows) {
    if (pairs.some(p => !operationDistinct(p.low, low))) continue
    const owner = samples.find(
      o =>
        o.outranks &&
        o.principal !== '' &&
        o.principal !== cand.principal &&
        o.ok2xx &&
        o.substantive &&
        dec(o) !== null &&
        replays(low, o),
    )
    if (owner) pairs.push({ low, owner })
    else if (low === cand) return unproven('soft_denial_owner_replay_missing')
  }
  if (pairs.length < 2) return unproven('soft_denial_single_operation')
  if (
    pairs.some(p => {
      const l = dec(p.low),
        o = dec(p.owner)
      return !l || !o || ownerStructureShared(l, o)
    })
  )
    return unproven('soft_denial_owner_structure_shared')
  // (b) No owner content atom (owner chrome removed) reaches any lower template receipt.
  const ownerAtoms = pairs.map(p => dec(p.owner)?.atoms ?? new Set<string>())
  const chrome = (a: string): boolean => ownerAtoms.every(set => set.has(a))
  for (const low of lows)
    for (const a of dec(low)?.atoms ?? [])
      if (!chrome(a) && ownerAtoms.some(set => set.has(a)))
        return unproven('soft_denial_shares_owner_content')
  // (d) Session liveness: a later substantive 2xx of the same principal off the template.
  const lastSeq = Math.max(...lows.map(s => s.seq))
  const alive = samples.find(
    s =>
      s.principal === cand.principal &&
      s.seq > lastSeq &&
      s.ok2xx &&
      s.substantive &&
      dec(s) !== null &&
      !isTemplate(s),
  )
  if (!alive) return unproven('soft_denial_session_unproven')
  return {
    ok: true,
    skeleton: tpl.skeleton,
    corroboratingIds: [...pairs.flatMap(p => [p.low.id, p.owner.id]), alive.id],
  }
}

/** A response's template identity (`null` = undecodable): the host ledger's rank-free soft-candidate prefilter. */
export const responseTemplate = (body: string, json: unknown): string | null =>
  decodeResponse(body, json)?.skeleton ?? null
/** {@link responseTemplate} of a fact, for contradiction checks that must skip the refusal template itself. */
export const softTemplateOf = (f: FactExchange): string | null =>
  responseTemplate(f.responseBody ?? '', f.responseJson)

const hasRedirectHeader = (f: FactExchange): boolean =>
  ['location', 'x-nextjs-redirect', 'x-action-redirect'].some(h =>
    Boolean((f.responseHeaders[h] ?? '').trim()),
  )

/**
 * Kernel re-derivation over the transcript facts: `denied` is soft-denied iff {@link assessSoftDenial} holds over every
 * same-origin fact, with `principalOf` the credential identity and `outranks` the strict same-tenant rank order.
 */
export function assessFactSoftDenial(
  denied: FactExchange,
  exchanges: readonly FactExchange[],
  principalOf: (f: FactExchange) => string,
  outranks: (f: FactExchange) => boolean,
): SoftDenialVerdict {
  const samples = exchanges
    .filter(f => f.origin === denied.origin)
    .map((f): SoftDenialSample => ({
      id: f.exchangeId,
      seq: f.seq,
      principal: f.isAnonymous ? '' : principalOf(f),
      outranks: !f.isAnonymous && outranks(f),
      ok2xx: isHttp2xx(f.status) && !hasRedirectHeader(f),
      substantive: isSubstantiveSuccess(f),
      request: f,
      responseBody: f.responseBody ?? '',
      responseJson: f.responseJson,
    }))
  return assessSoftDenial(denied.exchangeId, samples)
}

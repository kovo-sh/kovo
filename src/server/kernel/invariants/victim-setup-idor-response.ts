/**
 * C69-W1-K1-FLOORS-AND-VSI: response-plane leaf helpers of the 2-persona victim-setup IDOR invariant
 * (`victim-setup-idor.ts`), extracted so the invariant sheds its pure JSON / header walks. Structural parameter types
 * only: no kernel file-SCC member is imported (value or type), so this module stays a leaf of that SCC.
 */
import { leafVisitor, walkJsonBounded, type BoundedJsonWalk } from '../support/bounded-json-walk.ts'
import { readBodyJson, type StepJsonReading } from '../support/json-leaves.ts'

/** The recorded response plane a helper reads (a `HostTranscriptEntry` is assignable). */
export interface ResponsePlane {
  readonly step: {
    readonly json?: unknown
    readonly body?: string
    readonly responseHeaders?: Readonly<Record<string, string>> | null
  }
  readonly entityId?: string
}

/**
 * The invariant's key / value vocabulary (credential keys, tenancy-scope / meta keys, non-substantive read keys, denial
 * string values). Its regexes stay in `victim-setup-idor.ts`, counted by that file's semantic-regex ratchet; these walks
 * only consult it.
 */
export interface ResponseVocabulary {
  readonly credentialKey: (key: string) => boolean
  readonly scopeKey: (key: string) => boolean
  readonly nonSubstantiveKey: (key: string) => boolean
  readonly denialValue: (value: string) => boolean
}

const ECHO_RESPONSE_KEY_RE =
  /^(?:q|query|search|filter|input|param|params|request|requested_?id|requested_?ids|echo|error|errors|err|message|detail|details|reason)$/i
const STATIC_ASSET_CT_RE =
  /^(?:text\/css|application\/(?:x-)?javascript|text\/javascript|application\/ecmascript|text\/ecmascript|font\/|application\/font-)/i
const NULL_WRAPPER_KEYS: ReadonlySet<string> = new Set(
  'data item record result doc document note resource object entity payload'.split(' '),
)
export const NON_SECRET_TRANSPORT_HDR_RE =
  /^(?:content-type|content-length|accept|accept-encoding|accept-language|user-agent|host|origin|referer|connection|keep-alive|cache-control|pragma|date|server|etag|vary|transfer-encoding|upgrade-insecure-requests|dnt|sec-fetch-|sec-ch-ua|next-action|next-router-|rsc|location)$/i

/**
 * c60-2ad13e4832: a JSON object / array text through the sealed wire codec (`readBodyJson`); `undefined` when it is no
 * container or the codec refuses it (a repeated key, malformed or cut): never a last-wins `JSON.parse` fold.
 */
export const jsonText = (text: string): unknown => {
  const t = text.trim()
  if (!t.startsWith('{') && !t.startsWith('[')) return undefined
  const reading = readBodyJson({ body: text })
  return reading.kind === 'parsed' ? reading.value : undefined
}

/** Budgeted leaf walk (`walkJsonBounded`): a `budget_exhausted` walk never proves a value unseen. */
export function walkJson(
  node: unknown,
  onLeaf: (val: string | number | boolean, key: string) => void,
  opts: {
    skipObj?: (obj: Record<string, unknown>) => boolean
    skipKey?: (key: string) => boolean
  } = {},
): BoundedJsonWalk['kind'] {
  const { skipObj, skipKey } = opts
  return walkJsonBounded(
    node,
    leafVisitor(onLeaf, {
      ...(skipObj ? { skipObject: skipObj } : {}),
      ...(skipKey ? { onEntry: (k: string) => (skipKey(k) ? 'skip' : 'descend') } : {}),
    }),
  ).kind
}

/**
 * c60-2ad13e4832: the host decoder's three-state reading of the response (`readBodyJson`, headers included so the broker
 * cut mark reads `unread`); each caller picks its own fail-closed polarity for `unread`.
 */
export const readResponseJson = (e: ResponsePlane): StepJsonReading => readBodyJson(e.step)
/** The `parsed` value of a reading; `undefined` for `absent` and `unread` (callers gate `unread` first). */
export const parsedOrUndefined = (r: StepJsonReading): unknown =>
  r.kind === 'parsed' ? r.value : undefined

/** {@link walkJson} over a reading: an `unread` response is an unseen remainder (`budget_exhausted`, fail closed). */
export function walkReading(
  reading: StepJsonReading,
  onLeaf: (val: string | number | boolean, key: string) => void,
  opts?: Parameters<typeof walkJson>[2],
): BoundedJsonWalk['kind'] {
  if (reading.kind === 'unread') return 'budget_exhausted'
  return walkJson(reading.kind === 'parsed' ? reading.value : undefined, onLeaf, opts)
}

function isErrorOrDenialJsonObject(
  obj: Record<string, unknown>,
  vocab: ResponseVocabulary,
): boolean {
  if (
    obj.ok === false ||
    obj.success === false ||
    obj.allowed === false ||
    obj.authorized === false ||
    obj.permitted === false ||
    obj.granted === false ||
    obj.denied === true ||
    obj.forbidden === true ||
    obj.unauthorized === true ||
    obj.rejected === true ||
    obj.failed === true ||
    obj.error === true
  )
    return true
  if (
    (typeof obj.error === 'string' && obj.error.trim().length > 0) ||
    (obj.error !== null && typeof obj.error === 'object') ||
    (Array.isArray(obj.errors) && obj.errors.length > 0)
  )
    return true
  return Object.entries(obj).some(([k, v]) => {
    const lk = k.toLowerCase()
    return (
      (typeof v === 'number' &&
        v >= 400 &&
        v <= 599 &&
        /^(?:status|status_?code|http_?status|code)$/.test(lk)) ||
      (typeof v === 'string' &&
        /^(?:status|state|result|outcome|reason|code|message|detail)$/.test(lk) &&
        vocab.denialValue(v.trim()))
    )
  })
}

/**
 * A substantive scalar outside error / denial envelopes and non-substantive / echo keys, over the registered kernel walk
 * budget (S7-028: no private depth / item cage). Positive witness: a seen substantive leaf is conclusive; a walk that
 * stopped at a ceiling before one proves nothing (`budget_exhausted` reads as absent, never as served data). `rootDepth`
 * is the walk's root position: always `0` (the registered walk owns every depth below it).
 */
export function hasSubstantiveJsonValue(
  node: unknown,
  rootDepth: 0,
  vocab: ResponseVocabulary,
): boolean {
  let found = false
  walkJsonBounded(
    node,
    leafVisitor(
      v => {
        if (typeof v !== 'string' || (v.trim().length > 0 && !vocab.denialValue(v.trim())))
          found = true
      },
      {
        skipObject: obj => isErrorOrDenialJsonObject(obj, vocab),
        onEntry: k => {
          if (found) return 'halt'
          return vocab.nonSubstantiveKey(k) || ECHO_RESPONSE_KEY_RE.test(k) ? 'skip' : 'descend'
        },
      },
    ),
  )
  return found
}

/**
 * HTTP-200 error / denial envelopes, empty objects / null wrappers and (strict reads) empty arrays or strings. The
 * retired plain-text denial word list is gone: a non-JSON boundary routes through `support/session-boundary.ts`.
 */
export function isJsonDenialBody(
  parsed: unknown,
  strictRead: boolean,
  vocab: ResponseVocabulary,
): boolean {
  if (parsed === null) return true
  if (Array.isArray(parsed)) return strictRead && parsed.length === 0
  if (typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>
    if (!strictRead) return isErrorOrDenialJsonObject(obj, vocab)
    const keys = Object.keys(obj)
    return (
      keys.length === 0 ||
      isErrorOrDenialJsonObject(obj, vocab) ||
      keys.every(
        k =>
          vocab.nonSubstantiveKey(k) ||
          (NULL_WRAPPER_KEYS.has(k.toLowerCase()) &&
            (obj[k] === null || obj[k] === undefined || obj[k] === '')),
      )
    )
  }
  return typeof parsed === 'string' && !parsed.trim()
}

/** A CSS / script / font response (first `content-type` media type) never carries a read record. */
export function isStaticAssetResponse(e: ResponsePlane): boolean {
  const ct = (
    Object.entries(e.step.responseHeaders ?? {}).find(
      ([k]) => k.toLowerCase() === 'content-type',
    )?.[1] ?? ''
  )
    .split(';', 1)[0]!
    .trim()
    .toLowerCase()
  return Boolean(ct) && STATIC_ASSET_CT_RE.test(ct)
}

/**
 * C69 (G3 / M4): string leaves a setup record / served read carries for value provenance. Credential values and
 * tenancy-scope values (shared by every principal of a tenant, never principal_b-unique) are skipped, as are error / denial
 * envelopes; key-name "substance" and echo filters are gone (provenance, not vocabulary, admits a value).
 */
export function collectProvenanceLeaves(
  node: unknown,
  out: Set<string>,
  vocab: ResponseVocabulary,
): BoundedJsonWalk['kind'] {
  return walkJson(
    node,
    (val, key) => {
      if (typeof val === 'string' && val.trim() && !(key && vocab.scopeKey(key)))
        out.add(val.trim())
    },
    { skipObj: o => isErrorOrDenialJsonObject(o, vocab), skipKey: k => vocab.credentialKey(k) },
  )
}

/** Collect setup ID leaves + ALL non-trivial response value digests (header-agnostic N4 credential-reuse guard). */
export function collectSetupResponseIdLeaves(
  e: ResponsePlane,
  sha256Hex: (v: string) => string,
  vocab: ResponseVocabulary,
): {
  tokens: Set<string>
  digestToScopeOnly: Map<string, boolean>
  credentialDigests: Set<string>
  allValueDigests: Set<string>
  walk: BoundedJsonWalk['kind']
} {
  const tokens = new Set<string>(),
    digestToScopeOnly = new Map<string, boolean>()
  const credentialDigests = new Set<string>(),
    allValueDigests = new Set<string>()
  // `tokens` are case-folded, so the credential scrub must fold too: a mixed-case credential never survives as an id.
  const foldedCredentials = new Set<string>()
  // R3-05: case-folded value -> wire-case digests of every setup value, so a case-variant echo of a credential (which a
  // terminal may bind verbatim as `boundDigest`) joins `credentialDigests` after the walk: still wire-case digests.
  const wireDigestsByFold = new Map<string, Set<string>>()
  const noteWire = (v: string, dig: string): void => {
    const f = v.toLowerCase()
    wireDigestsByFold.set(f, (wireDigestsByFold.get(f) ?? new Set<string>()).add(dig))
  }
  const record = (raw: string, isScopeOnly: boolean, isCred: boolean): void => {
    const t = raw.trim()
    if (!t || t.length > 256) return
    const dig = sha256Hex(t).toLowerCase()
    noteWire(t, dig)
    if (t.length >= 6 || isCred) allValueDigests.add(dig)
    if (isCred) {
      credentialDigests.add(dig)
      foldedCredentials.add(t.toLowerCase())
      return
    }
    digestToScopeOnly.set(dig, digestToScopeOnly.get(dig) === false ? false : isScopeOnly)
    if (!isScopeOnly) tokens.add(t.toLowerCase())
  }
  const walk = walkReading(readResponseJson(e), (node, key) => {
    if (typeof node !== 'string' && typeof node !== 'number') return
    const s = String(node).trim()
    if (s.length >= 3)
      record(s, key.length > 0 && vocab.scopeKey(key), key.length > 0 && vocab.credentialKey(key))
  })
  for (const [hk, raw] of Object.entries(e.step.responseHeaders ?? {})) {
    const lk = hk.trim().toLowerCase()
    if (lk === 'location') {
      const loc = raw.trim()
      if (!loc) continue
      record(loc, false, false)
      for (const seg of (
        loc.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '').split(/[?#]/, 1)[0] ?? ''
      )
        .split('/')
        .filter(Boolean)) {
        record(seg, false, false)
        try {
          const dec = decodeURIComponent(seg)
          if (dec !== seg) record(dec, false, false)
        } catch {
          /* ignore */
        }
      }
    } else if (!NON_SECRET_TRANSPORT_HDR_RE.test(lk) && raw.trim().length >= 6) {
      const addHdr = (v: string): void => {
        const dig = sha256Hex(v).toLowerCase()
        allValueDigests.add(dig)
        noteWire(v, dig)
      }
      addHdr(raw.trim())
      if (raw.includes('=')) {
        for (const p of raw.split(';')) {
          const eq = p.indexOf('=')
          if (eq > 0 && p.slice(eq + 1).trim().length >= 6) addHdr(p.slice(eq + 1).trim())
        }
      }
    }
  }
  if (e.entityId?.trim()) record(e.entityId.trim(), false, false)
  for (const tok of [...tokens]) if (foldedCredentials.has(tok)) tokens.delete(tok)
  for (const f of foldedCredentials)
    for (const d of wireDigestsByFold.get(f) ?? []) credentialDigests.add(d)
  return { tokens, digestToScopeOnly, credentialDigests, allValueDigests, walk }
}

export function collectWrittenMutationValues(
  node: unknown,
  kvOut: Set<string>,
  strOut: Set<string>,
  vocab: ResponseVocabulary,
): BoundedJsonWalk['kind'] {
  return walkJson(node, (val, key) => {
    const lk = key.trim().toLowerCase()
    if (lk && (vocab.nonSubstantiveKey(lk) || vocab.scopeKey(lk) || vocab.credentialKey(lk))) return
    const str = String(val).trim().toLowerCase()
    if (!str) return
    if (lk) kvOut.add(`${lk}=${str}`)
    if (typeof val === 'string' && str.length >= 3) strOut.add(str)
  })
}

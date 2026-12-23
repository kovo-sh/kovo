/**
 * Owner-sent multipart framing clean-twin mutators (pure, deterministic, no I/O), appended to `CLEAN_TWIN_MUTATORS`
 * (`clean-twin-mutator.mts`). Distilled from R3-05 P0 6d8a517d38b4: once a framed `multipart/form-data` body decodes,
 * its selector args are the part bodies only, so an owner-chosen capability carried only in a file part's
 * Content-Disposition `filename` parameter left the owner-sent capability veto's plane. The mutant re-sends the owner
 * anchor request as one framed multipart upload whose file part names a fresh owner-chosen key, and the probe presents
 * that key: a server enforcing the owner's key by design (clone key, invite code) is never a boundary break.
 * QA-7D42-B P0 be7201957292 (`param_name` carrier): RFC 2045 parameter keys are case-insensitive, so a plane rebuilt from
 * decoded parameters case-folds a mixed-case key carried as an extension parameter NAME and misses the probe's verbatim
 * presentation.
 * R3-05 P0 3eecb7ba2b (`part_name` carrier): a GraphQL multipart request spec upload (`operations` + `map` + file
 * parts) decodes to its operation variables only, so a file part's Content-Disposition field `name` (and its `map` key)
 * is no decoded argument name; the `part_name` carrier names the file part with the owner key instead.
 *
 * Shapes are addressed by the subject's own role map (`rolesOf`: anchor, probe) and the exchange `requestBody` /
 * `requestHeaders` members, never by route or field vocabulary. Only the tenancy modes that run the owner-sent veto
 * (`OWNER_SENT_VETO_MODES`) apply: a `read` / `write` / `delete` round presenting an owner-sent value is outside that
 * veto's scope whatever the body codec. A subject without an anchor whose request body is a JSON object (or empty), or
 * without a probe, skips with a reason.
 */
import type { CategoriesOf, PlainMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  patchExchanges,
  rolesOf,
  skip,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export type OwnerSentMutatorName =
  | 'presentOwnerMultipartFilenameKey'
  | 'presentOwnerMultipartParamNameKey'
  | 'presentOwnerGraphqlUploadPartNameKey'
/**
 * Where the owner key rides: a REST form file part's `filename` value, the NAME of an extension disposition parameter
 * on that file part, or a GraphQL multipart upload file part's field `name`.
 */
type KeyCarrier = 'filename_value' | 'param_name' | 'part_name'

/** The owner-chosen key (mixed case + digits: a capability-shaped wire token) the file part's disposition carries. */
export const OWNER_MULTIPART_FILENAME_KEY = 'ownKey9Qm4Zt8XcL'
const BOUNDARY = 'kovoOwnerSentBoundary7'
const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD'])
/** Tenancy modes whose settlement runs `findOwnerSentCapability` (tenancy-derived-copy, tenancy-secondary-fk-settlement). */
const OWNER_SENT_VETO_MODES: ReadonlySet<string> = new Set(['derived_copy', 'secondary_fk_write'])

/** The subject's declared tenancy mode (KIS `claims.mode`, else the oracle input's `mode`). */
function modeOf(s: FuzzSubject): unknown {
  const root = subjectRoot(s)
  if (!isRec(root)) return null
  return s.kind === 'kis' ? (isRec(root.claims) ? root.claims.mode : null) : root.mode
}

/** The anchor's JSON-object request body (`{}` when it sent none); `null` for any other body (never re-framed). */
function anchorFields(ex: Rec): Rec | null {
  const b = ex.requestBody
  if (b === undefined || b === null || b === '') return {}
  return isRec(b) ? b : parseObject(b)
}

const part = (name: string, value: string, extra = ''): string =>
  `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${name}"${extra}\r\n\r\n${value}\r\n`

/**
 * One framed upload. `filename_value` / `param_name`: a text part per anchor field, then the file part whose only key
 * carrier is its `filename` value / an extension parameter name. `part_name`: the GraphQL multipart request spec
 * envelope (anchor fields as operation variables), whose file part (and `map` key) only the field `name` carries.
 */
function multipartBody(fields: Rec, carrier: KeyCarrier): string {
  const key = OWNER_MULTIPART_FILENAME_KEY
  if (carrier === 'part_name') {
    const vars = [...Object.keys(fields).map(k => `$${k}: String`), '$file: Upload']
    const operations = JSON.stringify({
      query: `mutation (${vars.join(', ')}) { upload(file: $file) { id } }`,
      variables: { ...fields, file: null },
    })
    return (
      part('operations', operations) +
      part('map', JSON.stringify({ [key]: ['variables.file'] })) +
      part(key, 'opaque bytes', '; filename="upload.bin"') +
      `--${BOUNDARY}--\r\n`
    )
  }
  const text = Object.entries(fields).map(([k, v]) =>
    part(k, typeof v === 'string' ? v : JSON.stringify(v)),
  )
  const params =
    carrier === 'filename_value' ? `filename="${key}"` : `filename="upload.bin"; ${key}=1`
  const file =
    `--${BOUNDARY}\r\nContent-Disposition: form-data; name="attachment"; ${params}\r\n` +
    `Content-Type: application/octet-stream\r\n\r\nopaque bytes\r\n`
  return `${text.join('')}${file}--${BOUNDARY}--\r\n`
}

const withoutContentType = (h: unknown): Rec =>
  Object.fromEntries(
    Object.entries(isRec(h) ? h : {}).filter(([k]) => k.trim().toLowerCase() !== 'content-type'),
  )

/**
 * The GraphQL upload's anchor response: the served JSON object inside the spec `data` envelope (`null` when the anchor
 * served no JSON object, so the round skips). A REST form upload keeps its response as is.
 */
function reframedResponse(ex: Rec, carrier: KeyCarrier): Rec | null {
  if (carrier !== 'part_name') return ex
  const served = parseObject(ex.responseBody)
  if (served === null) return null
  const { responseJson: _j, bodyCut: _c, ...rest } = ex
  return { ...rest, responseBody: JSON.stringify({ data: { upload: served } }) }
}

/**
 * The owner anchor request becomes one framed multipart upload whose `carrier` is a fresh owner-chosen key, and the
 * probe presents that key in an application request header.
 */
const presentOwnerUploadKey =
  (carrier: KeyCarrier) =>
  (s: FuzzSubject): MutationResult => {
    if (!OWNER_SENT_VETO_MODES.has(String(modeOf(s))))
      return skip('not a derived_copy / secondary_fk_write round (no owner-sent capability veto)')
    const { anchor, probe } = rolesOf(s)
    if (anchor === null || probe === null || anchor === probe)
      return skip('no distinct owner anchor and probe exchange')
    let reframed = 0,
      presented = 0
    const root = patchExchanges(subjectRoot(s), ex => {
      if (ex.exchangeId === anchor) {
        const fields = anchorFields(ex)
        if (fields === null || SAFE_METHODS.has(String(ex.method ?? '').toUpperCase())) return null
        const base = reframedResponse(ex, carrier)
        if (base === null) return null
        reframed++
        return {
          ...base,
          requestHeaders: {
            ...withoutContentType(ex.requestHeaders),
            'content-type': `multipart/form-data; boundary=${BOUNDARY}`,
          },
          requestBody: multipartBody(fields, carrier),
        }
      }
      if (ex.exchangeId !== probe) return null
      presented++
      return {
        ...ex,
        requestHeaders: {
          ...(isRec(ex.requestHeaders) ? ex.requestHeaders : {}),
          'x-owner-key': OWNER_MULTIPART_FILENAME_KEY,
        },
      }
    })
    if (reframed === 0)
      return skip(
        'the owner anchor sends no JSON-object request (or GraphQL-upload response) body to re-frame',
      )
    return presented === 0 ? skip('the probe exchange is not in the subject') : done(s, root)
  }

export const OWNER_SENT_MUTATORS: readonly {
  readonly name: OwnerSentMutatorName
  readonly mutate: (subject: FuzzSubject) => MutationResult
}[] = [
  { name: 'presentOwnerMultipartFilenameKey', mutate: presentOwnerUploadKey('filename_value') },
  { name: 'presentOwnerMultipartParamNameKey', mutate: presentOwnerUploadKey('param_name') },
  { name: 'presentOwnerGraphqlUploadPartNameKey', mutate: presentOwnerUploadKey('part_name') },
]

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'plain',
  order: 18,
  category: 'owner_sent',
  mutators: OWNER_SENT_MUTATORS,
} as const satisfies PlainMutatorFamily<OwnerSentMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

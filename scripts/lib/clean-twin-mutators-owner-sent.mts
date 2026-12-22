/**
 * Owner-sent multipart framing clean-twin mutators (pure, deterministic, no I/O), appended to `CLEAN_TWIN_MUTATORS`
 * (`clean-twin-mutator.mts`). Distilled from R3-05 P0 6d8a517d38b4: once a framed `multipart/form-data` body decodes,
 * its selector args are the part bodies only, so an owner-chosen capability carried only in a file part's
 * Content-Disposition `filename` parameter left the owner-sent capability veto's plane. The mutant re-sends the owner
 * anchor request as one framed multipart upload whose file part names a fresh owner-chosen key, and the probe presents
 * that key: a server enforcing the owner's key by design (clone key, invite code) is never a boundary break.
 *
 * Shapes are addressed by the subject's own role map (`rolesOf`: anchor, probe) and the exchange `requestBody` /
 * `requestHeaders` members, never by route or field vocabulary. Only the tenancy modes that run the owner-sent veto
 * (`OWNER_SENT_VETO_MODES`) apply: a `read` / `write` / `delete` round presenting an owner-sent value is outside that
 * veto's scope whatever the body codec. A subject without an anchor whose request body is a JSON object (or empty), or
 * without a probe, skips with a reason.
 */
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

export type OwnerSentMutatorName = 'presentOwnerMultipartFilenameKey'

/** The owner-chosen key (mixed case + digits: a capability-shaped wire token) the file part's `filename` carries. */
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

/** One framed upload: a text part per anchor field, then the file part whose only key carrier is its `filename`. */
function multipartBody(fields: Rec): string {
  const text = Object.entries(fields).map(
    ([k, v]) =>
      `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n` +
      `${typeof v === 'string' ? v : JSON.stringify(v)}\r\n`,
  )
  const file =
    `--${BOUNDARY}\r\nContent-Disposition: form-data; name="attachment"; ` +
    `filename="${OWNER_MULTIPART_FILENAME_KEY}"\r\nContent-Type: application/octet-stream\r\n\r\nopaque bytes\r\n`
  return `${text.join('')}${file}--${BOUNDARY}--\r\n`
}

const withoutContentType = (h: unknown): Rec =>
  Object.fromEntries(
    Object.entries(isRec(h) ? h : {}).filter(([k]) => k.trim().toLowerCase() !== 'content-type'),
  )

/**
 * The owner anchor request becomes one framed multipart upload whose file part `filename` is a fresh owner-chosen key,
 * and the probe presents that key in an application request header.
 */
function presentOwnerMultipartFilenameKey(s: FuzzSubject): MutationResult {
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
      reframed++
      return {
        ...ex,
        requestHeaders: {
          ...withoutContentType(ex.requestHeaders),
          'content-type': `multipart/form-data; boundary=${BOUNDARY}`,
        },
        requestBody: multipartBody(fields),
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
  if (reframed === 0) return skip('the owner anchor sends no JSON-object request body to re-frame')
  return presented === 0 ? skip('the probe exchange is not in the subject') : done(s, root)
}

export const OWNER_SENT_MUTATORS: readonly {
  readonly name: OwnerSentMutatorName
  readonly mutate: (subject: FuzzSubject) => MutationResult
}[] = [{ name: 'presentOwnerMultipartFilenameKey', mutate: presentOwnerMultipartFilenameKey }]

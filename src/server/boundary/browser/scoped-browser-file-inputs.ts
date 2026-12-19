/**
 * Universal `set_input_files` browser action (split from `scoped-browser-interactive.ts`): populates an
 * `<input type="file">` with host-minted, in-memory canary files. Custody: only `{ name, mimeType, buffer }`
 * Playwright `FilePayload`s are ever built — no host filesystem path form exists on this seam. Every file is
 * basename-only, carries an RFC 6838 media type, and the decoded total is bounded by the registered wire-codec
 * multipart parse window (`MAX_JSON_PARSE_CHARS`): a larger upload body could not be decoded by the host codec, so it
 * fails closed here (never truncated). Validation runs pre-flight (`validateVisitActions`) and again at execution.
 */
import { containsWebshellSignature } from '../../../replay-spec.ts'
import { MAX_JSON_PARSE_CHARS } from '../../core/budgets/run-safety-budgets-transport.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { BrokerDenied } from '../transport/broker.ts'
import type { Grant } from '../transport/broker.ts'
import { validateSafeSelector } from './scoped-browser-request-policy.ts'
import type {
  BrowserActionOutcome,
  BrowserInputFile,
  BrowserInteractiveAction,
  PlaywrightFilePayload,
  PlaywrightPage,
} from './scoped-browser-types.ts'

type SetInputFilesAction = Extract<BrowserInteractiveAction, { type: 'set_input_files' }>

export type SetInputFilesRejectReason =
  | 'empty_files'
  | 'invalid_file_name'
  | 'invalid_mime_type'
  | 'invalid_encoding'
  | 'blocked_content'
  | 'byte_budget_exceeded'

/** Typed fail-closed rejection; the message names indexes, counts and budgets — never file content. */
export class SetInputFilesRejectedError extends BrokerDenied {
  readonly reason: SetInputFilesRejectReason
  constructor(reason: SetInputFilesRejectReason, detail: string) {
    super(`Browser set_input_files rejected (${reason}): ${detail}`)
    this.name = 'SetInputFilesRejectedError'
    this.reason = reason
  }
}

/** Non-secret per-file metadata recorded on the action outcome. */
interface SetInputFileMeta {
  name: string
  mimeType: string
  bytes: number
}

interface DecodedInputFiles {
  payloads: PlaywrightFilePayload[]
  files: SetInputFileMeta[]
  totalBytes: number
}

/** RFC 6838 §4.2 `type/subtype` restricted-name grammar (each name 1..127 chars). */
const MEDIA_TYPE =
  /^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}\/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}$/
const CANONICAL_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
const CONTROL_CHARS = /\p{Cc}/u

/** Basename only: no `/` or `\` separators, no `.`/`..` segment, no control characters. */
function isBasename(name: string): boolean {
  return (
    name.length > 0 &&
    name.trim() === name &&
    name !== '.' &&
    name !== '..' &&
    !name.includes('/') &&
    !name.includes('\\') &&
    !CONTROL_CHARS.test(name)
  )
}

function decodeContent(file: BrowserInputFile, index: number): Buffer {
  if (file.encoding === 'utf8') return Buffer.from(file.content, 'utf8')
  if (file.encoding === 'base64' && CANONICAL_BASE64.test(file.content)) {
    return Buffer.from(file.content, 'base64')
  }
  throw new SetInputFilesRejectedError(
    'invalid_encoding',
    `files[${index}] must be utf8 text or canonical base64`,
  )
}

/** Decode and structurally validate in-memory files into Playwright `FilePayload`s (throws the typed rejection). */
function decodeInputFiles(files: readonly BrowserInputFile[]): DecodedInputFiles {
  if (files.length === 0) throw new SetInputFilesRejectedError('empty_files', 'files is empty')
  const payloads: PlaywrightFilePayload[] = []
  const metas: SetInputFileMeta[] = []
  let totalBytes = 0
  for (const [index, file] of files.entries()) {
    if (!isBasename(file.name)) {
      throw new SetInputFilesRejectedError(
        'invalid_file_name',
        `files[${index}].name must be a bare basename`,
      )
    }
    if (!MEDIA_TYPE.test(file.mimeType)) {
      throw new SetInputFilesRejectedError(
        'invalid_mime_type',
        `files[${index}].mimeType must be an RFC 6838 type/subtype`,
      )
    }
    const buffer = decodeContent(file, index)
    totalBytes += buffer.byteLength
    if (totalBytes > MAX_JSON_PARSE_CHARS) {
      throw new SetInputFilesRejectedError(
        'byte_budget_exceeded',
        `decoded total ${totalBytes} bytes through files[${index}] exceeds ` +
          `MAX_JSON_PARSE_CHARS=${MAX_JSON_PARSE_CHARS}`,
      )
    }
    payloads.push({ name: file.name, mimeType: file.mimeType, buffer })
    metas.push({ name: file.name, mimeType: file.mimeType, bytes: buffer.byteLength })
  }
  return { payloads, files: metas, totalBytes }
}

/** Destructive-payload / webshell screen over each file's name and decoded text (same screen `fill` values get). */
function screenInputFiles(
  decoded: DecodedInputFiles,
  hasDestructiveInput: (text: string) => boolean,
): void {
  for (const [index, payload] of decoded.payloads.entries()) {
    for (const screened of [payload.name, payload.buffer.toString('utf8')]) {
      if (hasDestructiveInput(screened) || containsWebshellSignature(screened)) {
        throw new SetInputFilesRejectedError(
          'blocked_content',
          `files[${index}] blocked by destructive-payload / webshell denylist`,
        )
      }
    }
  }
}

/**
 * Pre-flight screening (before Playwright launches): safe selector, decodable in-budget files, and the facade-owned
 * destructive-payload predicate plus the replay upload step's webshell screen. Audits every denial.
 */
export function validateSetInputFilesAction(
  action: SetInputFilesAction,
  origin: CanonicalOrigin,
  grant: Grant,
  hasDestructiveInput: (text: string) => boolean,
): void {
  validateSafeSelector(action.selector, origin, grant)
  try {
    screenInputFiles(decodeInputFiles(action.files), hasDestructiveInput)
  } catch (err) {
    grant.audit('denied', origin)
    throw err
  }
}

/** Decode + screen in-memory files for a live locator's `setInputFiles` (the same screen a visit action gets). */
export function screenedInputFilePayloads(
  files: readonly BrowserInputFile[],
  hasDestructiveInput: (text: string) => boolean,
): PlaywrightFilePayload[] {
  const decoded = decodeInputFiles(files)
  screenInputFiles(decoded, hasDestructiveInput)
  return decoded.payloads
}

/** Execute a pre-flight-validated `set_input_files` via Playwright's strict single-match `setInputFiles` (in-memory payloads only). */
export async function runSetInputFilesAction(
  page: PlaywrightPage,
  action: SetInputFilesAction,
  remainingMs: number,
  secrets: readonly NamedSecret[],
): Promise<BrowserActionOutcome> {
  const decoded = decodeInputFiles(action.files)
  await page.setInputFiles(action.selector, decoded.payloads, {
    strict: true,
    timeout: Math.min(5_000, remainingMs),
  })
  const files = decoded.files.map(f => ({ ...f, name: redact(f.name, secrets) }))
  return {
    type: 'set_input_files',
    ok: true,
    detail: redact(`Set ${files.length} file(s) on ${action.selector}`, secrets),
    data: { selector: action.selector, files, totalBytes: decoded.totalBytes },
  }
}

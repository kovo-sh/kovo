/**
 * The text a binary explore answer holds once decoded (`layer: verify`): every archive member (ZIP / XLSX / DOCX, gzip,
 * tar, nested ones too) and the strings of every PDF, standalone or inside an archive. The foreign-canary scan reads
 * these beside the raw body, where a deflate stream hides a planted value. Both decoders are the repo's own
 * (`core/http/archive-member-bytes.ts`, the kernel's `responseLeaves`), each under its registered decoded-byte ceiling.
 *
 * An answer the host could not read whole is counted (`coding_prove.explore.decoded_scan.<reason>`), never called clean.
 */
import { archiveMemberBytes } from '../../core/http/archive-member-bytes.ts'
import type {
  ExploreCanaryCarrier,
  RuntimeResponseBinaryCustody,
} from '../../core/ports/kovo-scan-runtime.ts'
import { responseLeaves } from '../../kernel/support/response-leaves.ts'
import { KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES } from '../../run-safety-budgets.ts'

/** One text the canary scan reads. */
export interface DecodedBodyText {
  readonly carrier: Exclude<ExploreCanaryCarrier, 'body'>
  readonly text: string
}

type Unread = 'truncated' | 'undecodable'

const PDF_MAGIC = '%PDF-'
const viewOf = (b: Uint8Array): Buffer => Buffer.from(b.buffer, b.byteOffset, b.byteLength)
const isPdf = (b: Buffer): boolean => b.toString('latin1', 0, PDF_MAGIC.length) === PDF_MAGIC

/** The decoded texts of one answer; empty when it is neither an archive nor a PDF. */
export function decodedBodyTextsOf(
  ex: {
    readonly responseBody: string
    readonly bodyTruncated?: boolean
    readonly binaryCustody?: RuntimeResponseBinaryCustody
  },
  onUnread: (reason: Unread) => void,
): readonly DecodedBodyText[] {
  const { binaryCustody: custody, responseBody } = ex
  // A PDF of plain ASCII has no binary custody: its text is its bytes.
  if (custody === undefined && !responseBody.startsWith(PDF_MAGIC)) return []
  if (custody?.truncated === true || ex.bodyTruncated === true) {
    onUnread('truncated')
    return []
  }
  const whole =
    custody === undefined
      ? Buffer.from(responseBody, 'utf8')
      : Buffer.from(custody.bodyBase64, 'base64')
  const scan = archiveMemberBytes(whole, KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES)
  if (scan.kind === 'unscannable') onUnread('undecodable')
  const members = scan.kind === 'members' ? scan.views.map(viewOf) : []
  const pdfTexts = [whole, ...members].filter(isPdf).flatMap(pdf => pdfTextsOf(pdf, onUnread))
  return [
    // First: a PDF's shown text names its carrier better than the inflated stream it came from.
    ...pdfTexts.map(text => ({ carrier: 'pdf_text' as const, text })),
    ...members.map(m => ({ carrier: 'archive_member' as const, text: m.toString('utf8') })),
  ]
}

function pdfTextsOf(pdf: Buffer, onUnread: (reason: Unread) => void): readonly string[] {
  const binary = { bodyBase64: pdf.toString('base64'), truncated: false }
  const read = responseLeaves({ body: undefined, json: undefined, binary }, 'exact')
  if ('leaves' in read) return [...read.leaves.values()]
  onUnread(read.kind)
  return []
}

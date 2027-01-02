/**
 * What a declared `multipart/form-data` request presents, part by part: the value of each text field, and the recorded bytes
 * of each file or typed part, which no field reading covers and a reader searches as they are.
 */
import { observedCustodyText } from '../../core/http/body-observation.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { textMultipartOf } from '../../kernel/support/request-plane-diffs.ts'
import { decodeMultipartEnvelope, type MultipartPart } from '../../protocol/multipart-envelope.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'

export interface FormParts {
  /** Each text field, and what the sender wrote in a file part's headers (its file name). */
  readonly fields: readonly string[]
  /** Each file or typed part, as recorded. */
  readonly files: readonly string[]
}

const NO_PARTS: FormParts = Object.freeze({ fields: [], files: [] })
/** Stands in for a file part while the text fields around it are read. */
const FILE_SLOT = 'Content-Disposition: form-data; name="file"\r\n\r\n'

const isFilePart = ({ filename, partContentType: type }: MultipartPart): boolean =>
  filename !== undefined || (type !== undefined && !type.toLowerCase().startsWith('text/'))

const rawOf = (p: MultipartPart): string => `${p.rawHeaders}${p.headerSeparator}${p.rawBody}`

/**
 * `null`: the envelope is cut, unrecorded or has more than one reading, a text field is no plain text, or a part's bytes were
 * only hashed or are transfer-encoded, so nobody can say what they hold. None: another media type.
 */
export function formPartsOf(f: KisFact): FormParts | null {
  if (!hasMediaType(f.requestHeaders, 'multipart/form-data')) return NO_PARTS
  const { requestBody: body } = f
  if (typeof body !== 'string' || observedCustodyText(body) === null) return null
  const contentType = headerCI(f.requestHeaders, 'content-type')
  const envelope = decodeMultipartEnvelope(contentType, body)
  if (envelope === null) return null
  const { boundary, epilogue, parts } = envelope
  const framed = (raws: readonly string[]): string =>
    `${raws.map(raw => `--${boundary}\r\n${raw}\r\n`).join('')}--${boundary}--${epilogue}`
  if (body !== framed(parts.map(rawOf))) return null
  const isEncoded = (p: MultipartPart): boolean =>
    p.rawHeaders.toLowerCase().includes('content-transfer-encoding')
  if (parts.some(p => isEncoded(p) || p.name === null || p.rawBody.includes(`--${boundary}`)))
    return null
  const text = textMultipartOf(
    contentType,
    framed(parts.map(p => (isFilePart(p) ? FILE_SLOT : rawOf(p)))),
  )
  if (text === null) return null
  const fields = text.parts.map(p => p.value)
  if (fields.some(v => v.includes('\uFFFD') || v.includes('\0'))) return null
  const files = parts.filter(isFilePart)
  return {
    fields: [...fields, ...files.flatMap(p => p.headerValues)],
    files: files.map(p => p.rawBody),
  }
}

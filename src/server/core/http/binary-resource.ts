/**
 * WHATWG MIME Sniffing "binary data byte" classification of one body (`layer: core`; pure). The egress response custody
 * and the prove host's request-body substitution share it, so one body is never text to one and binary to the other.
 */
import { isUtf8 } from 'node:buffer'

/** A "binary data byte": 0x00-0x08, 0x0B, 0x0E-0x1A, 0x1C-0x1F. */
const isBinaryDataByte = (c: number): boolean =>
  c <= 0x08 || c === 0x0b || (c >= 0x0e && c <= 0x1a) || (c >= 0x1c && c <= 0x1f)

/**
 * A resource that is not well-formed UTF-8, or carries a binary data byte: never text, even when its octets happen to
 * be well-formed UTF-8 (a tar of text files, a stored ZIP).
 */
export function isBinaryResource(bytes: Buffer): boolean {
  if (!isUtf8(bytes)) return true
  for (const c of bytes) if (isBinaryDataByte(c)) return true
  return false
}

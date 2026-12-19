/**
 * C10V3-RC1 octet-faithful text of a clean binary response body (layer `boundary`), the host fact log's raw body.
 *
 * The broker decodes a body with WHATWG UTF-8 (`Buffer#toString('utf8')`): an ill-formed sequence becomes U+FFFD (3
 * UTF-8 bytes), so the decoded text no longer counts the octets the wire delivered and a COMPLETE binary download with
 * a `Content-Length` (`.xls`, `.pdf`, a font) reads as a cut envelope (`declared_length_mismatch`, a blind body). This
 * projection keeps every well-formed UTF-8 sequence verbatim and maps each octet of an ill-formed one to ONE `?`
 * (U+003F, one byte): its UTF-8 length IS the captured raw octet count. A complete body therefore matches its declared
 * length, while a cut capture still counts only the octets that arrived (fail closed). Text runs stay verbatim; U+FFFD
 * and `?` are both non-word separators, so no token is joined or split differently than the broker's decode.
 */

/** RFC 3629 strict: the byte length of the well-formed UTF-8 sequence at `i`, `0` when ill-formed (overlong, surrogate, > U+10FFFF, cut). */
function wellFormedLength(b: Uint8Array, i: number): number {
  const b0 = b[i]!
  if (b0 < 0x80) return 1
  const cont = (k: number, lo = 0x80, hi = 0xbf): boolean =>
    i + k < b.length && b[i + k]! >= lo && b[i + k]! <= hi
  if (b0 >= 0xc2 && b0 <= 0xdf) return cont(1) ? 2 : 0
  if (b0 >= 0xe0 && b0 <= 0xef) {
    const ok = cont(1, b0 === 0xe0 ? 0xa0 : 0x80, b0 === 0xed ? 0x9f : 0xbf) && cont(2)
    return ok ? 3 : 0
  }
  if (b0 >= 0xf0 && b0 <= 0xf4) {
    const ok = cont(1, b0 === 0xf0 ? 0x90 : 0x80, b0 === 0xf4 ? 0x8f : 0xbf) && cont(2) && cont(3)
    return ok ? 4 : 0
  }
  return 0
}

const SUBSTITUTE_OCTET = 0x3f

function octetFaithfulText(bytes: Uint8Array): string {
  const out = Buffer.allocUnsafe(bytes.length)
  for (let i = 0; i < bytes.length;) {
    const n = wellFormedLength(bytes, i)
    if (n === 0) out[i++] = SUBSTITUTE_OCTET
    else {
      out.set(bytes.subarray(i, i + n), i)
      i += n
    }
  }
  return out.toString('utf8')
}

/**
 * The octet-faithful text of a broker exchange's clean binary body (`rawResponseBodyBase64`: the exact captured bytes,
 * attested secret-free by `projectResponseBodyCustody`), or `null` for a UTF-8 / secret-scrubbed body (no exact bytes:
 * the broker's text stays the record).
 */
export function octetFaithfulResponseBody(res: {
  readonly rawResponseBodyBase64?: string | undefined
}): string | null {
  const b64 = res.rawResponseBodyBase64
  return b64 === undefined ? null : octetFaithfulText(Buffer.from(b64, 'base64'))
}

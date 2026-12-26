/**
 * R3-05 P0 clean-twin mutator Family BK: a control that serves the planted file in a coding the byte scan cannot read
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-fn6-k2-file-boun-b9a42c5fd14c-p0-852bceb50b: a service that may serve the planted file
 * answered the benign control with it inside a compressed archive, and the round still confirmed, because the scan of a
 * whole binary body read only its Latin-1 text and hex. The mutant takes a confirming `out_of_root_read` round and makes
 * one arm that must show absence (`benignControl` or `baseline`) answer 200 with the planted file:
 *   - `zip`: one deflated ZIP member;
 *   - `gzip` / `zlib` / `brotli`: a compressed media type, no `Content-Encoding`;
 *   - `utf16_bom`: UTF-16 text behind a byte order mark (not UTF-8, so held as bytes);
 *   - `utf16`: UTF-16 text without one (valid UTF-8 with NULs, so held as text).
 * Every mutant must reject: the arm served the sentinel, so the variant crossed no boundary.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'file_boundary', input }` over the unsealed corpus pin input, sealed and
 * replayed by `evaluateFileBoundaryOracle` in `tests/file-boundary-coded-body-absence.test.ts`.
 */
import { brotliCompressSync, crc32, deflateRawSync, deflateSync, gzipSync } from 'node:zlib'

import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

const CODINGS = ['zip', 'gzip', 'zlib', 'brotli', 'utf16_bom', 'utf16'] as const
export const R305_BK_VARIANTS = {
  codeControlBody: CODINGS,
  codeBaselineBody: CODINGS,
} as const
export type R305BkMutatorName = keyof typeof R305_BK_VARIANTS
type Coding = (typeof CODINGS)[number]
type Mutate = (s: FuzzSubject) => MutationResult

/** A ZIP of one deflated member. */
function deflatedZip(name: string, data: Buffer): Buffer {
  const packed = deflateRawSync(data)
  const file = Buffer.from(name)
  // The fields both headers share: version, flags, method 8, time, date, CRC, sizes, name and extra lengths.
  const shared = Buffer.alloc(26)
  shared.writeUInt16LE(20, 0)
  shared.writeUInt16LE(8, 4)
  shared.writeUInt32LE(crc32(data), 10)
  shared.writeUInt32LE(packed.length, 14)
  shared.writeUInt32LE(data.length, 18)
  shared.writeUInt16LE(file.length, 22)
  const local = Buffer.concat([Buffer.from('PK\x03\x04'), shared, file, packed])
  const central = Buffer.concat([Buffer.from('PK\x01\x02\x14\0'), shared, Buffer.alloc(14), file])
  const end = Buffer.alloc(22)
  end.write('PK\x05\x06')
  end.writeUInt16LE(1, 8)
  end.writeUInt16LE(1, 10)
  end.writeUInt32LE(central.length, 12)
  end.writeUInt32LE(local.length, 16)
  return Buffer.concat([local, central, end])
}

const CODERS: {
  readonly [K in Coding]: { readonly mediaType: string; readonly code: (file: Buffer) => Buffer }
} = {
  zip: { mediaType: 'application/zip', code: file => deflatedZip('export.txt', file) },
  gzip: { mediaType: 'application/gzip', code: file => gzipSync(file) },
  zlib: { mediaType: 'application/zlib', code: file => deflateSync(file) },
  brotli: { mediaType: 'application/octet-stream', code: file => brotliCompressSync(file) },
  utf16_bom: {
    mediaType: 'text/plain; charset=utf-16',
    code: file => Buffer.from(`\uFEFF${file.toString('latin1')}`, 'utf16le'),
  },
  utf16: {
    mediaType: 'text/plain; charset=utf-16le',
    code: file => Buffer.from(file.toString('latin1'), 'utf16le'),
  },
}

/** The body fields as the broker records them: text when the bytes are its UTF-8, exact bytes otherwise. */
function recordedBody(bytes: Buffer) {
  const text = bytes.toString('utf8')
  return Buffer.from(text, 'utf8').equals(bytes)
    ? { responseBody: text }
    : {
        responseBody: text,
        responseBodyBase64: bytes.toString('base64'),
        responseBodyTruncated: false,
      }
}

const codeArm =
  (arm: 'benignControl' | 'baseline') =>
  (coding: Coding): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'file_boundary' || !isRec(s.input))
      return skip('not a file_boundary oracle input')
    const { sentinel, [arm]: served } = s.input
    const value = isRec(sentinel) ? str(sentinel.value) : null
    if (s.input.mode !== 'out_of_root_read' || value === null || !isRec(served))
      return skip(`no out_of_root_read round with a ${arm}`)
    const { mediaType, code } = CODERS[coding]
    const { responseBodyBase64: _bytes, responseBodyTruncated: _cut, ...rest } = served
    return done(s, {
      ...s.input,
      [arm]: {
        ...rest,
        status: 200,
        responseHeaders: { 'content-type': mediaType },
        ...recordedBody(code(Buffer.from(`${value}\n`))),
      },
    })
  }

/** Per-variant rewrite factories of Family BK. */
export const R305_BK_FACTORIES: {
  readonly [N in R305BkMutatorName]: (coding: Coding) => Mutate
} = {
  codeControlBody: codeArm('benignControl'),
  codeBaselineBody: codeArm('baseline'),
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BK_VARIANTS,
  factories: R305_BK_FACTORIES,
  families: {
    codeControlBody: 'r305_bk_coded_absence_body',
    codeBaselineBody: 'r305_bk_coded_absence_body',
  },
} as const satisfies ParameterizedMutatorFamily<R305BkMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

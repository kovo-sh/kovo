/**
 * Kernel-free Proof-GT cassette file layer: cassette file discovery, whole-file text decode, and a line-by-line raw
 * record stream over `.jsonl` / `.jsonl.gz` bundles. It never parses a record, so a parent process that only routes
 * records to replay workers (`scripts/lib/proof-gt-replay-worker.mts`) neither loads the kernel module graph nor holds
 * more than one decoded line at a time. Record parsing/validation lives in `scripts/lib/proof-gt-cassette.mts`.
 */
import { createReadStream, readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import type { Readable } from 'node:stream'
import { createGunzip, gunzipSync } from 'node:zlib'

export class ProofGtCassetteError extends Error {
  override name = 'ProofGtCassetteError'
}

/** One undecoded cassette (UTF-8 JSON bytes of a `.jsonl` line or a whole `.json` file) and its `file[:line]`. */
export interface ProofGtCassetteRecord {
  readonly bytes: Uint8Array
  readonly where: string
}

export const isJsonl = (name: string): boolean =>
  name.endsWith('.jsonl') || name.endsWith('.jsonl.gz')
const isJson = (name: string): boolean => name.endsWith('.json') || name.endsWith('.json.gz')

/** The cassette files under `path` (a file, or a non-recursive name-sorted directory); fails closed on a bad path. */
export function cassetteFiles(path: string): string[] {
  const st = statSync(path, { throwIfNoEntry: false })
  if (!st) throw new ProofGtCassetteError(`${path}: no such cassette file or directory`)
  const files = st.isDirectory()
    ? readdirSync(path)
        .filter(n => isJsonl(n) || isJson(n))
        .sort()
        .map(n => join(path, n))
    : [path]
  for (const file of files) {
    if (!isJsonl(file) && !isJson(file))
      throw new ProofGtCassetteError(
        `${file}: unsupported cassette extension (.jsonl[.gz] / .json[.gz])`,
      )
  }
  return files
}

/** Whole-file decoded text (`.gz` gunzipped); a gzip error fails closed. */
export function readCassetteText(path: string): string {
  const raw = readFileSync(path)
  if (!path.endsWith('.gz')) return raw.toString('utf8')
  try {
    return gunzipSync(raw).toString('utf8')
  } catch (err) {
    throw new ProofGtCassetteError(`${path}: gzip decode failed (${(err as Error).message})`)
  }
}

/** `\n` never occurs inside a multi-byte UTF-8 sequence, so lines split safely on raw bytes. */
const NEWLINE = 0x0a

/**
 * Decoded `.jsonl[.gz]` lines as raw UTF-8 bytes (no `\n`), pulled chunk by chunk: `for await` over the stream applies
 * backpressure, so a slow consumer (a busy replay process) holds at most one partial line plus one chunk.
 * `node:readline`'s async iterator does NOT pause its input and would queue the whole decoded bundle ahead of a slow
 * consumer. A read or gunzip error rejects the iterator (fail closed). Lines stay bytes (off the JS heap) until the
 * replaying process decodes them.
 */
async function* jsonlLines(path: string): AsyncGenerator<Buffer> {
  const file = createReadStream(path)
  let input: Readable = file
  if (path.endsWith('.gz')) {
    const gunzip = createGunzip()
    file.on('error', err => gunzip.destroy(err))
    input = file.pipe(gunzip)
  }
  let partial: Buffer[] = []
  try {
    for await (const chunk of input as AsyncIterable<Buffer>) {
      let from = 0
      for (let nl = chunk.indexOf(NEWLINE); nl !== -1; nl = chunk.indexOf(NEWLINE, from)) {
        partial.push(chunk.subarray(from, nl))
        yield Buffer.concat(partial)
        partial = []
        from = nl + 1
      }
      if (from < chunk.length) partial.push(chunk.subarray(from))
    }
  } catch (err) {
    throw new ProofGtCassetteError(`${path}: read failed (${(err as Error).message})`)
  } finally {
    input.destroy()
    file.destroy()
  }
  if (partial.length > 0) yield Buffer.concat(partial)
}

/** JSON whitespace only (space, tab, CR, LF): the byte-level twin of `line.trim() === ''` for a record line. */
const isBlank = (line: Buffer): boolean =>
  line.every(b => b === 0x20 || b === 0x09 || b === 0x0d || b === 0x0a)

/**
 * Every non-blank cassette record under `path` in load order (files by name, lines in order), one at a time: a
 * `.jsonl[.gz]` bundle is streamed with backpressure, so peak memory is one line, never the decoded bundle.
 */
export async function* streamProofGtCassetteRecords(
  path: string,
): AsyncGenerator<ProofGtCassetteRecord> {
  for (const file of cassetteFiles(path)) {
    if (!isJsonl(file)) {
      yield { bytes: Buffer.from(readCassetteText(file), 'utf8'), where: file }
      continue
    }
    let lineNo = 0
    for await (const line of jsonlLines(file)) {
      lineNo++
      if (!isBlank(line)) yield { bytes: line, where: `${file}:${lineNo}` }
    }
  }
}

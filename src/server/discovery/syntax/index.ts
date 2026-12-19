/**
 * Run-scoped, content-keyed polyglot syntax index (C61 Wave 1b): one lowering per `(realpath, byteLength, sha256)`
 * per run, shared by every consumer through the `PolicyUnitSyntaxHost.syntaxOf` seam. The parse + lower step is a
 * caller-supplied function, so this module never touches a grammar runtime; it carries no framework or authorization
 * vocabulary.
 *
 * Disposal: entries are keyed by realpath (a changed file supersedes its stale entry, so the map is bounded by the
 * run's distinct source files) and `dispose()` drops them all; any use after disposal throws.
 */
import { createHash } from 'node:crypto'

import type {
  ParsedSyntaxFile,
  PolicyUnitSyntaxHost,
  SyntaxCacheKey,
  SyntaxFile,
  SyntaxSourceRef,
} from './polyglot-ir.ts'

/** Parses and lowers one source under its content key (the Wave 2 grammar host implements this). */
export type SyntaxLowerFn = (source: SyntaxSourceRef, key: SyntaxCacheKey) => SyntaxFile

export interface SyntaxIndexStats {
  readonly entries: number
  readonly hits: number
  readonly misses: number
  /** Misses that replaced an entry whose content key no longer matched the file (edited during the run). */
  readonly superseded: number
}

export interface PolyglotSyntaxIndex extends PolicyUnitSyntaxHost {
  /** Every cached file that lowered to syntax IR (insertion order; a superseded file moves last). */
  readonly parsedFiles: () => readonly ParsedSyntaxFile[]
  readonly stats: () => SyntaxIndexStats
  readonly dispose: () => void
}

/** Content key of decoded source text: UTF-8 byte length and lowercase-hex SHA-256 of those bytes. */
export function syntaxCacheKey(realpath: string, text: string): SyntaxCacheKey {
  const bytes = Buffer.from(text, 'utf8')
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  return { realpath, byteLength: bytes.byteLength, sha256 }
}

const sameKey = (a: SyntaxCacheKey, b: SyntaxCacheKey): boolean =>
  a.realpath === b.realpath && a.byteLength === b.byteLength && a.sha256 === b.sha256

export function createPolyglotSyntaxIndex(lower: SyntaxLowerFn): PolyglotSyntaxIndex {
  let entries: Map<string, { readonly key: SyntaxCacheKey; readonly file: SyntaxFile }> | null =
    new Map()
  let hits = 0
  let misses = 0
  let superseded = 0
  const live = (): Map<string, { readonly key: SyntaxCacheKey; readonly file: SyntaxFile }> => {
    if (entries === null) throw new Error('polyglot syntax index used after dispose()')
    return entries
  }
  return {
    syntaxOf: source => {
      const cache = live()
      const key = syntaxCacheKey(source.realpath, source.text)
      const cached = cache.get(key.realpath)
      if (cached !== undefined && sameKey(cached.key, key)) {
        hits++
        return cached.file
      }
      misses++
      if (cached !== undefined) superseded++
      const file = lower(source, key)
      const echoed = file.kind === 'parsed' || file.reason === 'parse_fault' ? file.key : key
      if (!sameKey(echoed, key)) {
        throw new Error(
          `syntax lowering for ${source.rel} returned a different content key than requested`,
        )
      }
      cache.delete(key.realpath)
      cache.set(key.realpath, { key, file })
      return file
    },
    parsedFiles: () =>
      [...live().values()].flatMap(e => (e.file.kind === 'parsed' ? [e.file] : [])),
    stats: () => ({ entries: live().size, hits, misses, superseded }),
    dispose: () => {
      entries?.clear()
      entries = null
    },
  }
}

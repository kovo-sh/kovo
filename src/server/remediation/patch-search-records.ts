/**
 * Structured ripgrep match records for the Patch Author `rg` tool (`C76-W2C-RG-JSON-RECORDS`). The tool runs
 * `rg --json`, so each match arrives with its checkout path as a discrete JSON field: a path containing `:` (for
 * example `docs/a:b.md`) is visibility-checked as the whole path instead of being split at its first colon. A record
 * cut by the registered stdout ceiling counts as truncation; a record whose path or line is not UTF-8 (`bytes`) is
 * refused because it cannot be visibility-checked as text; an unparseable complete record is surfaced, never dropped.
 */
import { z } from 'zod'
import { isSensitiveRepoRelativePath } from '../safety-primitives.ts'

const rgTextOrBytesSchema = z.union([
  z.object({ text: z.string() }).strict(),
  z.object({ bytes: z.string() }).strict(),
])

const rgRecordHeadSchema = z.object({ type: z.string() })

const rgMatchRecordSchema = z.object({
  type: z.literal('match'),
  data: z.object({
    path: rgTextOrBytesSchema,
    lines: rgTextOrBytesSchema,
    line_number: z.number().int().positive().nullable(),
  }),
})

/** Matches rendered as `path:line:text` after visibility filtering, plus every reason a record was not rendered. */
export interface RipgrepSearchRecords {
  readonly matches: readonly string[]
  /** The byte ceiling stopped ripgrep; any trailing record it cut mid-line is dropped as part of that truncation. */
  readonly truncated: boolean
  /** Match records refused because the path or line was not UTF-8 text (`bytes` form). */
  readonly refusedByteRecords: number
  /** Complete stdout lines that were not valid ripgrep JSON records. */
  readonly malformedRecords: number
}

/** Parse `rg --json` stdout (possibly stopped at the byte ceiling, `overflow`) into visibility-filtered matches. */
export function parseRipgrepJsonRecords(stdout: string, overflow: boolean): RipgrepSearchRecords {
  const lines = stdout.split('\n')
  const trailing = lines.pop() ?? ''
  const matches: string[] = []
  let refusedByteRecords = 0
  let malformedRecords = trailing !== '' && !overflow ? 1 : 0
  for (const line of lines) {
    if (line === '') continue
    let raw: unknown
    try {
      raw = JSON.parse(line)
    } catch {
      malformedRecords += 1
      continue
    }
    const head = rgRecordHeadSchema.safeParse(raw)
    if (!head.success) {
      malformedRecords += 1
      continue
    }
    if (head.data.type !== 'match') continue
    const match = rgMatchRecordSchema.safeParse(raw)
    if (!match.success) {
      malformedRecords += 1
      continue
    }
    const { path, lines: text, line_number: lineNumber } = match.data.data
    if (!('text' in path) || !('text' in text)) {
      refusedByteRecords += 1
      continue
    }
    // ripgrep reports checkout paths verbatim under the `.` root; a top-level `a/` dir stays itself.
    const repoPath = path.text.replace(/^\.\//, '')
    if (isSensitiveRepoRelativePath(repoPath)) continue
    const body = text.text.replace(/\r?\n$/, '')
    matches.push(`${repoPath}:${lineNumber ?? ''}:${body}`)
  }
  return { matches, truncated: overflow, refusedByteRecords, malformedRecords }
}

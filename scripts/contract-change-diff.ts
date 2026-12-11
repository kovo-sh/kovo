/** Contract-Change Diff Lint: unified-diff parsing and tunable / gate-assert literal edit detection. */
import type { ContractChangeHit, ParsedDiffFile, ParsedDiffHunk } from './contract-change-types.ts'
import { isGateOrKernelTestFile, isTunableSourceFile } from './contract-change-trailers.ts'

/**
 * One shared suffix vocabulary for SCREAMING tunables: scalar constants (`*_MS`, `*_CAP`, ...) and
 * multi-line tunable objects (`*_DEFAULTS`, `*_BUDGETS`, `*_HARD_CEILINGS`, `*_BOUNDS`).
 */
const TUNABLE_OBJECT_SUFFIX = 'DEFAULTS?|BUDGETS?|CEILINGS?|BOUNDS?'
const TUNABLE_SCALAR_SUFFIX = `${TUNABLE_OBJECT_SUFFIX}|MS|CAP|IN_FLIGHT|RPS|LIMIT`
/** Module-private tunables count too, but only at top level (column 0) with an explicit tunable prefix. */
const LOCAL_TUNABLE_PREFIX_RE = /^(?:DEFAULT|MAX|HARD)_/
const SCREAMING_TUNABLE_DECL_RE = new RegExp(
  String.raw`^(\s*export\s+|)(?:const|let)\s+` +
    String.raw`((?:[A-Z][A-Z0-9_]*_(?:${TUNABLE_SCALAR_SUFFIX})|(?:[A-Z][A-Z0-9_]*_)?(?:MAX|DEFAULT|HARD)_[A-Z0-9_]+))` +
    String.raw`\b[^=]*=\s*(.+)$`,
)
const CAMEL_TUNABLE_EXPORT_RE =
  /^\s*export\s+(?:const|let)\s+((?:(?:default|max)[A-Z][A-Za-z0-9]*|[a-z][A-Za-z0-9]*(?:Default|Budget|Ms|Cap|InFlight|Rps|Limit)))\b[^=]*=\s*(.+)$/
/**
 * Opener of a multi-line tunable object (`export const FOO_DEFAULTS = {` / `= Object.freeze({`,
 * `FOO_HARD_CEILINGS`, `FOO_BUDGETS`, `FOO_BOUNDS`; exported or top-level module-private).
 * Property lines inside it are tunables keyed by the object symbol.
 */
const DEFAULTS_OBJECT_OPEN_RE = new RegExp(
  String.raw`^(?:\s*export\s+)?(?:const|let)\s+([A-Z][A-Z0-9_]*_(?:${TUNABLE_OBJECT_SUFFIX}))\b` +
    String.raw`[^=]*=\s*(?:Object\.freeze\(\s*)?\{\s*(?:\/\/.*)?$`,
)
/** A non-indented, non-blank, non-comment line closes any enclosing top-level object. */
const TOP_LEVEL_LINE_RE = /^[^\s/*]/
/** Git truncates funcname sections (~80 bytes); a truncated tunable-object opener still seeds scope. */
const DEFAULTS_OBJECT_SECTION_PREFIX_RE = new RegExp(
  String.raw`^(?:\s*export\s+)?(?:const|let)\s+([A-Z][A-Z0-9_]*_(?:${TUNABLE_OBJECT_SUFFIX}))\b[^}]*$`,
)
const COMMENT_ONLY_LINE_RE = /^\s*(?:\/\/|\/\*|\*)/
const OBJECT_PROPERTY_LINE_RE = /^\s+([A-Za-z_$][\w$]*|'[^']*'|"[^"]*")\s*:\s*(.*)$/
const FUNCTION_RHS_RE = /^(?:async\s+)?(?:\(|function\b|<[^>]+>\s*\()/
const ASSERT_CALL_RE = /\bassert\.[A-Za-z_]\w*\s*\(/
const NUMERIC_LITERAL_RE =
  /(?<![A-Za-z0-9_$])(?:\d[\d_]*(?:\.[\d_]+)?|\.\d[\d_]*)(?![A-Za-z0-9_$])/g

function normalizeObjectLine(text: string): string {
  if (COMMENT_ONLY_LINE_RE.test(text)) return ''
  return normalizeRhs(text.replace(/\/\*.*?\*\//g, ' '))
    .replace(/\s+/g, ' ')
    .replace(/[,;]+$/, '')
    .trim()
}

/**
 * Detect edited property lines inside multi-line exported `*_DEFAULTS` objects. Tracks the
 * enclosing object on the old and new side independently (seeded from the hunk's git funcname
 * section, then updated by opener / top-level lines in hunk order). Pure formatting (numeric
 * separators, trailing commas, whitespace, comments) is ignored; newly added properties are
 * ignored like newly added constants.
 */
function detectDefaultsObjectEdits(file: string, hunk: ParsedDiffHunk): ContractChangeHit[] {
  if (!hunk.body || hunk.body.length === 0) return []
  const section = hunk.section ?? ''
  const seed =
    DEFAULTS_OBJECT_OPEN_RE.exec(section) ??
    (section.length >= 76 ? DEFAULTS_OBJECT_SECTION_PREFIX_RE.exec(section) : null)
  let oldSym: string | null = seed ? seed[1]! : null
  let newSym: string | null = oldSym
  type Entry = { lineNo: number; text: string; norm: string }
  const removed = new Map<string, Map<string, Entry[]>>()
  const added = new Map<string, Map<string, Entry[]>>()
  const push = (
    bucket: Map<string, Map<string, Entry[]>>,
    sym: string,
    key: string,
    entry: Entry,
  ) => {
    let byKey = bucket.get(sym)
    if (!byKey) bucket.set(sym, (byKey = new Map()))
    const list = byKey.get(key)
    if (list) list.push(entry)
    else byKey.set(key, [entry])
  }
  const step = (sym: string | null, text: string): string | null => {
    const opener = DEFAULTS_OBJECT_OPEN_RE.exec(text)
    if (opener) return opener[1]!
    if (TOP_LEVEL_LINE_RE.test(text)) return null
    return sym
  }
  for (const line of hunk.body) {
    const text = line.text
    const prevOld = oldSym
    const prevNew = newSym
    if (line.op !== '+') oldSym = step(oldSym, text)
    if (line.op !== '-') newSym = step(newSym, text)
    if (line.op === ' ') continue
    const sym = line.op === '-' ? prevOld : prevNew
    // Only lines strictly inside the object body count (not the opener / closer themselves).
    if (!sym || (line.op === '-' ? oldSym : newSym) !== sym) continue
    const norm = normalizeObjectLine(text)
    if (norm.length === 0) continue
    const prop = OBJECT_PROPERTY_LINE_RE.exec(text)
    const key = prop ? prop[1]!.replace(/^['"]|['"]$/g, '') : ''
    const entry: Entry = {
      lineNo: line.op === '-' ? line.oldLineNo : line.newLineNo,
      text: text.trim(),
      norm,
    }
    push(line.op === '-' ? removed : added, sym, key, entry)
  }
  const hits: ContractChangeHit[] = []
  for (const [sym, byKey] of removed) {
    for (const [key, before] of byKey) {
      const after = added.get(sym)?.get(key) ?? []
      const beforeNorms = before.map(e => e.norm).sort()
      const afterNorms = after.map(e => e.norm).sort()
      if (isSubMultiset(beforeNorms, afterNorms)) continue
      hits.push({
        kind: 'tunable_constant_change',
        id: sym,
        file,
        line: after[0]?.lineNo ?? before[0]!.lineNo,
        symbol: sym,
        before: before.map(e => e.text).join(' '),
        after: after.length > 0 ? after.map(e => e.text).join(' ') : '(removed)',
      })
    }
  }
  return hits
}

function matchTunableExport(line: string): { symbol: string; rhs: string } | null {
  const m1 = SCREAMING_TUNABLE_DECL_RE.exec(line)
  if (m1 && (m1[1] !== '' || LOCAL_TUNABLE_PREFIX_RE.test(m1[2]!)))
    return { symbol: m1[2]!, rhs: m1[3]!.trim() }
  const m2 = CAMEL_TUNABLE_EXPORT_RE.exec(line)
  if (m2) {
    const rhs = m2[2]!.trim()
    if (FUNCTION_RHS_RE.test(rhs)) return null
    return { symbol: m2[1]!, rhs }
  }
  return null
}

/**
 * Strip comments and quoted string literals from a single TS line so numeric literal extraction
 * ignores assertion error messages and comments.
 */
export function stripStringsAndLineComment(line: string): string {
  let out = ''
  let quote: string | null = null
  let escaped = false
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!
    const next = line[i + 1]
    if (quote) {
      if (escaped) {
        escaped = false
      } else if (ch === '\\') {
        escaped = true
      } else if (ch === quote) {
        quote = null
        out += '""'
      }
      continue
    }
    if (ch === '/' && next === '/') {
      break
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch
      continue
    }
    out += ch
  }
  return out
}

export function extractCodeNumericLiterals(line: string): string[] {
  const stripped = stripStringsAndLineComment(line)
  const matches = stripped.match(NUMERIC_LITERAL_RE)
  if (!matches) return []
  return matches.map(raw => String(Number(raw.replace(/_/g, ''))))
}

function normalizeRhs(rawRhs: string): string {
  const stripped = stripStringsAndLineComment(rawRhs).trim().replace(/;$/, '').trim()
  // Normalize numeric underscores so 6000 -> 6_000 is not flagged as a semantic change.
  return stripped.replace(NUMERIC_LITERAL_RE, m => String(Number(m.replace(/_/g, ''))))
}

export function parseUnifiedDiff(diffText: string): ParsedDiffFile[] {
  const files: ParsedDiffFile[] = []
  let currentFile: ParsedDiffFile | null = null
  let currentHunk: ParsedDiffHunk | null = null
  let oldLine = 0
  let newLine = 0

  for (const rawLine of diffText.split(/\r?\n/)) {
    if (rawLine.startsWith('diff --git ')) {
      currentHunk = null
      const match = /^diff --git [abciwo]\/(.+?) [abciwo]\/(.+)$/.exec(rawLine)
      currentFile = { file: match ? match[2]! : '', hunks: [] }
      files.push(currentFile)
      continue
    }
    if (/^\+\+\+ [abciwo]\//.test(rawLine)) {
      if (currentFile) currentFile.file = rawLine.slice(6).trim()
      continue
    }
    if (rawLine.startsWith('+++ /dev/null')) {
      // File deleted; keep old filename from header so deleted constants can still be observed.
      if (currentFile) currentFile.deleted = true
      continue
    }
    if (rawLine.startsWith('@@ ')) {
      const match = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@ ?(.*)$/.exec(rawLine)
      if (match && currentFile) {
        oldLine = Number(match[1])
        newLine = Number(match[2])
        currentHunk = {
          oldStart: oldLine,
          newStart: newLine,
          removed: [],
          added: [],
          section: match[3] ?? '',
          body: [],
        }
        currentFile.hunks.push(currentHunk)
      }
      continue
    }
    if (!currentHunk) continue
    if (rawLine.startsWith('-') && !rawLine.startsWith('---')) {
      currentHunk.removed.push({ lineNo: oldLine, text: rawLine.slice(1) })
      currentHunk.body?.push({
        op: '-',
        text: rawLine.slice(1),
        oldLineNo: oldLine,
        newLineNo: newLine,
      })
      oldLine += 1
    } else if (rawLine.startsWith('+') && !rawLine.startsWith('+++')) {
      currentHunk.added.push({ lineNo: newLine, text: rawLine.slice(1) })
      currentHunk.body?.push({
        op: '+',
        text: rawLine.slice(1),
        oldLineNo: oldLine,
        newLineNo: newLine,
      })
      newLine += 1
    } else if (rawLine.startsWith(' ')) {
      currentHunk.body?.push({
        op: ' ',
        text: rawLine.slice(1),
        oldLineNo: oldLine,
        newLineNo: newLine,
      })
      oldLine += 1
      newLine += 1
    }
  }

  return files.filter(f => f.file.length > 0)
}

/** Returns true iff every value in `sub` appears with at least as high multiplicity in `sup`. */
function isSubMultiset(sub: readonly string[], sup: readonly string[]): boolean {
  const counts = new Map<string, number>()
  for (const v of sup) counts.set(v, (counts.get(v) ?? 0) + 1)
  for (const v of sub) {
    const n = counts.get(v) ?? 0
    if (n <= 0) return false
    counts.set(v, n - 1)
  }
  return true
}

export function detectContractChanges(
  diffText: string,
  opts?: { rootDir?: string },
): ContractChangeHit[] {
  const parsedFiles = parseUnifiedDiff(diffText)
  const hits: ContractChangeHit[] = []

  for (const fileEntry of parsedFiles) {
    const tunable = isTunableSourceFile(fileEntry.file)
    const gateTest = isGateOrKernelTestFile(fileEntry.file, { rootDir: opts?.rootDir })
    if (!tunable && !gateTest) continue

    for (const hunk of fileEntry.hunks) {
      if (tunable) {
        const removedConsts = new Map<string, { lineNo: number; rhs: string; norm: string }>()
        const addedConsts = new Map<string, { lineNo: number; rhs: string; norm: string }>()
        for (const rem of hunk.removed) {
          const m = matchTunableExport(rem.text)
          if (m)
            removedConsts.set(m.symbol, {
              lineNo: rem.lineNo,
              rhs: m.rhs,
              norm: normalizeRhs(m.rhs),
            })
        }
        for (const add of hunk.added) {
          const m = matchTunableExport(add.text)
          if (m)
            addedConsts.set(m.symbol, { lineNo: add.lineNo, rhs: m.rhs, norm: normalizeRhs(m.rhs) })
        }
        for (const [symbol, before] of removedConsts) {
          const after = addedConsts.get(symbol)
          if (!after) {
            hits.push({
              kind: 'tunable_constant_change',
              id: symbol,
              file: fileEntry.file,
              line: before.lineNo,
              symbol,
              before: before.rhs,
              after: '(removed)',
            })
          } else if (after.norm !== before.norm) {
            hits.push({
              kind: 'tunable_constant_change',
              id: symbol,
              file: fileEntry.file,
              line: after.lineNo,
              symbol,
              before: before.rhs,
              after: after.rhs,
            })
          }
        }
        hits.push(...detectDefaultsObjectEdits(fileEntry.file, hunk))
      }

      if (gateTest) {
        const remAsserts = hunk.removed
          .filter(r => ASSERT_CALL_RE.test(r.text))
          .map(r => ({ ...r, nums: extractCodeNumericLiterals(r.text) }))
          .filter(r => r.nums.length > 0)
        if (remAsserts.length === 0) continue

        const addAsserts = hunk.added
          .filter(a => ASSERT_CALL_RE.test(a.text))
          .map(a => ({ ...a, nums: extractCodeNumericLiterals(a.text) }))

        const remNums = remAsserts.flatMap(r => r.nums)
        const addNums = addAsserts.flatMap(a => a.nums)
        if (!isSubMultiset(remNums, addNums)) {
          const firstAdd = addAsserts[0]
          const firstRem = remAsserts[0]!
          hits.push({
            kind: 'gate_assert_literal_change',
            id: fileEntry.file,
            file: fileEntry.file,
            line: firstAdd ? firstAdd.lineNo : firstRem.lineNo,
            before: firstRem.text.trim(),
            after: firstAdd ? firstAdd.text.trim() : '(assertion removed)',
          })
        }
      }
    }
  }

  return hits
}

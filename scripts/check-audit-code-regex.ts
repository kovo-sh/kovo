#!/usr/bin/env node
/**
 * Parser-only ratchet for regexes in discovery/audit. Parse code with Tree-sitter.
 * An adjacent `// @syntactic-regex: <reason>` exempts one wire-syntax regex.
 *
 * --write-baseline initializes a missing baseline or lowers existing counts.
 * With KOVO_GATE_BASE_REF set, CI also rejects edits that raise the committed baseline; a split recorded in
 * `scripts/path-moves.json` (or `scripts/path-moves.d/`) conserves its mass across the ledger-linked files.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, posix, relative, resolve, sep } from 'node:path'
import { pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'
import { KOVO_REPO_ROOT, loadRepoMoveLedger } from './lib/path-aliases.ts'
import { enforceBaseRatchet, raisedCountTables } from './lib/ratchet-base-compare.ts'

export const AUDIT_SOURCE_REL = 'src/server/discovery/audit'
export const AUDIT_REGEX_BASELINE_REL = 'scripts/audit-code-regex-baseline.json'
export const AUDIT_CODE_REGEX = 'AUDIT-CODE-REGEX'
const TAG = '// @syntactic-regex:'

interface AuditRegexBaseline {
  readonly version: 1
  readonly files: Readonly<Record<string, number>>
}

interface AuditRegexViolation {
  readonly invariant: typeof AUDIT_CODE_REGEX
  readonly file: string
  readonly line: number
  readonly reason: string
}

function isSourceFile(file: string): boolean {
  return (
    file.startsWith(`${AUDIT_SOURCE_REL}/`) &&
    file.endsWith('.ts') &&
    !file.endsWith('.test.ts') &&
    !file.endsWith('.spec.ts')
  )
}

function parseBaseline(source: string, label: string): AuditRegexBaseline {
  const baseline = JSON.parse(source) as AuditRegexBaseline | null
  if (
    baseline?.version !== 1 ||
    !baseline.files ||
    typeof baseline.files !== 'object' ||
    Array.isArray(baseline.files)
  ) {
    throw new Error(`invalid audit regex baseline: ${label}`)
  }
  for (const [file, count] of Object.entries(baseline.files)) {
    if (
      !isSourceFile(file) ||
      posix.normalize(file) !== file ||
      file.includes('\\') ||
      !Number.isSafeInteger(count) ||
      count <= 0
    ) {
      throw new Error(`invalid audit regex baseline entry: ${label} (${file})`)
    }
  }
  return baseline
}

function isRegex(node: ts.Node): boolean {
  if (ts.isRegularExpressionLiteral(node)) return true
  if (!ts.isNewExpression(node) && !ts.isCallExpression(node)) return false
  const callee = unwrapExpression(node.expression)
  if (ts.isIdentifier(callee)) return callee.text === 'RegExp'
  if (
    !ts.isPropertyAccessExpression(callee) ||
    callee.name.text !== 'RegExp' ||
    !ts.isIdentifier(callee.expression)
  ) {
    return false
  }
  return ['globalThis', 'global', 'window'].includes(callee.expression.text)
}

function lineOf(sf: ts.SourceFile, position: number): number {
  return sf.getLineAndCharacterOfPosition(position).line + 1
}

function precedingTag(sf: ts.SourceFile, node: ts.Node, line: number): number | undefined {
  // The comment may lead the containing statement or property rather than the regex itself.
  for (
    let current = node;
    current !== sf && lineOf(sf, current.getStart(sf)) === line;
    current = current.parent
  ) {
    const comment = ts.getLeadingCommentRanges(sf.text, current.pos)?.at(-1)
    if (
      comment?.kind === ts.SyntaxKind.SingleLineCommentTrivia &&
      lineOf(sf, comment.pos) === line - 1
    ) {
      const text = sf.text.slice(comment.pos, comment.end)
      if (text.startsWith(TAG) && text.slice(TAG.length).trim()) return comment.pos
    }
  }
  return undefined
}

function scanSource(file: string, source: string): { count: number; firstLine: number } {
  const hasTags = source.includes(TAG)
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, hasTags, ts.ScriptKind.TS)
  const usedTags = new Set<number>()
  let count = 0
  let firstLine = 0
  const visit = (node: ts.Node): void => {
    if (isRegex(node)) {
      const line = lineOf(sf, node.getStart(sf))
      const tag = hasTags ? precedingTag(sf, node, line) : undefined
      if (tag === undefined || usedTags.has(tag)) {
        firstLine ||= line
        count += 1
      } else {
        usedTags.add(tag)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { count, firstLine }
}

function auditFiles(root: string): string[] {
  const directory = join(root, AUDIT_SOURCE_REL)
  if (!existsSync(directory)) return []
  return readdirSync(directory, { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile())
    .map(entry => relative(root, join(entry.parentPath, entry.name)).split(sep).join('/'))
    .filter(isSourceFile)
    .sort()
}

export function runAuditCodeRegexCheck(root: string, writeBaseline = false) {
  const baselinePath = join(root, AUDIT_REGEX_BASELINE_REL)
  const baseline = existsSync(baselinePath)
    ? parseBaseline(readFileSync(baselinePath, 'utf8'), baselinePath)
    : null
  if (!baseline && !writeBaseline) {
    throw new Error(`${AUDIT_REGEX_BASELINE_REL} missing (initialize with --write-baseline)`)
  }

  const files = auditFiles(root)
  const counts: Record<string, number> = {}
  const violations: AuditRegexViolation[] = []
  let hits = 0
  for (const file of files) {
    const { count, firstLine } = scanSource(file, readFileSync(join(root, file), 'utf8'))
    if (count === 0) continue
    counts[file] = count
    hits += count
    const allowed = baseline?.files[file] ?? 0
    if (baseline && count > allowed) {
      violations.push({
        invariant: AUDIT_CODE_REGEX,
        file,
        line: firstLine,
        reason: `untagged regex count rose ${allowed} -> ${count}. Use Tree-sitter for code parsing.`,
      })
    }
  }

  const nextBaseline: AuditRegexBaseline = { version: 1, files: counts }
  const gate = enforceBaseRatchet({
    root,
    baselineRel: AUDIT_REGEX_BASELINE_REL,
    candidate: writeBaseline ? nextBaseline : baseline,
    parse: parseBaseline,
    compare: (base, candidate) =>
      raisedCountTables(
        { [AUDIT_CODE_REGEX]: base.files },
        { [AUDIT_CODE_REGEX]: candidate.files },
        loadRepoMoveLedger(root),
      ),
  })
  if (gate.exitCode === 2) throw new Error(gate.messages.join('\n'))
  for (const reason of gate.messages) {
    violations.push({
      invariant: AUDIT_CODE_REGEX,
      file: AUDIT_REGEX_BASELINE_REL,
      line: 1,
      reason,
    })
  }
  if (writeBaseline && violations.length === 0) {
    mkdirSync(dirname(baselinePath), { recursive: true })
    writeFileSync(baselinePath, `${JSON.stringify(nextBaseline, null, 2)}\n`)
  }

  const lowerable = Object.entries(baseline?.files ?? {}).filter(
    ([file, allowed]) => (counts[file] ?? 0) < allowed,
  ).length
  return { filesScanned: files.length, hits, violations, lowerable }
}

const USAGE = 'Usage: node scripts/check-audit-code-regex.ts [--root <dir>] [--write-baseline]'

export function main(argv: readonly string[]): number {
  let root = KOVO_REPO_ROOT
  let writeBaseline = false
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--write-baseline') writeBaseline = true
    else if (arg === '--root' && argv[i + 1] && !argv[i + 1]!.startsWith('-')) {
      root = resolve(argv[i + 1]!)
      i += 1
    } else if (arg === '-h' || arg === '--help') {
      console.log(USAGE)
      return 0
    } else {
      console.error(`check-audit-code-regex: invalid argument ${arg}\n${USAGE}`)
      return 2
    }
  }

  const started = performance.now()
  try {
    const report = runAuditCodeRegexCheck(root, writeBaseline)
    if (report.violations.length > 0) {
      for (const { file, line, invariant, reason } of report.violations) {
        console.error(`${file}:${line} [${invariant}] ${reason}`)
      }
      console.error('check-audit-code-regex: FAIL (the baseline only moves down)')
      return 1
    }
    const summary = `${report.filesScanned} files, ${report.hits} untagged regexes, ${Math.round(performance.now() - started)}ms`
    if (writeBaseline) {
      console.log(`check-audit-code-regex: wrote ${AUDIT_REGEX_BASELINE_REL} (${summary})`)
    } else {
      const lower =
        report.lowerable > 0
          ? `, ${report.lowerable} file(s) below baseline — lower it with --write-baseline`
          : ''
      console.log(`check-audit-code-regex: PASS (${summary}${lower})`)
    }
    return 0
  } catch (err) {
    console.error(
      `check-audit-code-regex: ERROR ${err instanceof Error ? err.message : String(err)}`,
    )
    return 2
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = main(process.argv.slice(2))
}

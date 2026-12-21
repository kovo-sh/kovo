/**
 * GENERATED-BRIEF-WRITER: every generated worker brief / prompt file in `scripts/**` is written through the one
 * redacting writer `writeGeneratedBrief` (`scripts/lib/log-redact.mts`). Briefs quote raw gate / merge / dispatcher
 * log text; a direct write leaks a devbox home path (the dispatcher's `hardcoded-home-repo-path` brief lint then
 * refuses the job) or a secret (it reaches the worker's provider). Three point fixes in one class preceded this lock.
 *
 * Parser-only, one shared tree walk: a `writeFileSync` / `writeFile` call (bare or `fs.`-qualified) whose target
 * argument is an identifier / property named like a prompt or brief, or carries a path literal ending in
 * `.prompt.md`, is a violation. No exempt files.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const ROOT = 'scripts'
const SOURCE_RE = /\.(?:ts|mts|cts|js|mjs|cjs)$/
const WRITERS: ReadonlySet<string> = new Set(['writeFileSync', 'writeFile'])
const BRIEF_NAME_RE = /prompt|brief/i
const PROMPT_PATH_SUFFIX = '.prompt.md'

const calleeName = (e: ts.Expression): string | null =>
  ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : null

/** True when the write target names a prompt / brief file (by binding name or `.prompt.md` path literal). */
const isBriefTarget = (node: ts.Node): boolean => {
  if (ts.isIdentifier(node)) return BRIEF_NAME_RE.test(node.text)
  if (ts.isPropertyAccessExpression(node)) return BRIEF_NAME_RE.test(node.name.text)
  if (
    ts.isStringLiteral(node) ||
    ts.isNoSubstitutionTemplateLiteral(node) ||
    ts.isTemplateTail(node)
  )
    return node.text.endsWith(PROMPT_PATH_SUFFIX)
  return !ts.isFunctionLike(node) && ts.forEachChild(node, isBriefTarget) === true
}

export const invariant: RepoInvariant = {
  id: 'generated-brief-writer',
  description:
    'scripts/** write generated prompt / brief files only through writeGeneratedBrief (log-redact.mts)',
  check(ctx) {
    const out: string[] = []
    for (const file of ctx.files(ROOT)) {
      if (!SOURCE_RE.test(file)) continue
      const sf = ctx.sourceFile(file)
      const visit = (node: ts.Node): void => {
        if (ts.isCallExpression(node)) {
          const name = calleeName(node.expression)
          const target = node.arguments[0]
          if (name !== null && WRITERS.has(name) && target !== undefined && isBriefTarget(target)) {
            const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
            out.push(
              `${file}:${line}: ${name}(${target.getText(sf)}, ..) writes a generated brief unredacted; ` +
                'use writeGeneratedBrief from scripts/lib/log-redact.mts',
            )
          }
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: {
      'scripts/lib/brief-writer-a.mts': [
        "import { writeFileSync } from 'node:fs'",
        "import { writeGeneratedBrief } from './log-redact.mts'",
        'writeGeneratedBrief(promptFile, text)',
        "writeFileSync(join(dir, 'state.json'), json)",
        'writeFileSync(tmp, redact(text), { mode: 0o600 })',
        '',
      ].join('\n'),
    },
    violating: {
      'scripts/lib/brief-writer-a.mts': [
        "import fs, { writeFileSync } from 'node:fs'",
        'writeFileSync(promptFile, text, { mode: 0o600 })',
        'fs.writeFileSync(job.briefPath, text)',
        'await writeFile(join(dir, `${id}.prompt.md`), text)',
        '',
      ].join('\n'),
    },
  },
}

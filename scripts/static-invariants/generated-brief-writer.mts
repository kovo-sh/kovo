/**
 * GENERATED-BRIEF-WRITER: every generated worker brief / prompt file in `scripts/**` is written through the one
 * redacting writers `writeGeneratedBrief` / `writeGeneratedBriefJson` (`scripts/lib/log-redact.mts`). Briefs quote raw gate / merge / dispatcher
 * log text; a direct write leaks a devbox home path (the dispatcher's `hardcoded-home-repo-path` brief lint then
 * refuses the job) or a secret (it reaches the worker's provider). Three point fixes in one class preceded this lock.
 *
 * Parser-only, one shared tree walk: a `writeFileSync` / `writeFile` / `writeFileAtomic` (`atomic-write.mts`) call or
 * an atomic JSON writer call (`writeJsonAtomic` / `atomicWriteJsonSync` / `writeJson`; bare or member-qualified)
 * whose target argument is an identifier / property named like a prompt, brief or rework file, or carries a path literal ending in
 * `.prompt.md`, is a violation. A target also counts when it reads a binding drawn from a prompt / brief collection:
 * the `for (const p of built.prompts)` element or the `prompts.forEach((p) => ..)` / `.map` callback parameter
 * (`writeFile(join(dir, p.name), p.text)`). No exempt files.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const ROOT = 'scripts'
const SOURCE_RE = /\.(?:ts|mts|cts|js|mjs|cjs)$/
const WRITERS: ReadonlySet<string> = new Set([
  'writeFileSync',
  'writeFile',
  'writeFileAtomic',
  'writeJsonAtomic',
  'atomicWriteJsonSync',
  'writeJson',
])
const BRIEF_NAME_RE = /prompt|brief|rework/i
const PROMPT_PATH_SUFFIX = '.prompt.md'

const calleeName = (e: ts.Expression): string | null =>
  ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : null

const ITERATING_METHODS: ReadonlySet<string> = new Set(['forEach', 'map', 'flatMap'])

/** Names bound by a destructuring-free or destructuring binding (`p`, `{ name, text }`, `[a, b]`). */
const boundNames = (name: ts.BindingName, into: Set<string>): void => {
  if (ts.isIdentifier(name)) into.add(name.text)
  else for (const el of name.elements) if (!ts.isOmittedExpression(el)) boundNames(el.name, into)
}

/**
 * True when the write target names a prompt / brief / rework file (by binding name, `.prompt.md` path literal, or an
 * identifier in `briefBound`: element bindings of a loop / callback over a prompt / brief collection).
 */
const isBriefTarget = (node: ts.Node, briefBound: ReadonlySet<string>): boolean => {
  if (ts.isIdentifier(node)) return BRIEF_NAME_RE.test(node.text) || briefBound.has(node.text)
  if (ts.isPropertyAccessExpression(node))
    return BRIEF_NAME_RE.test(node.name.text) || isBriefTarget(node.expression, briefBound)
  if (
    ts.isStringLiteral(node) ||
    ts.isNoSubstitutionTemplateLiteral(node) ||
    ts.isTemplateTail(node)
  )
    return node.text.endsWith(PROMPT_PATH_SUFFIX)
  return (
    !ts.isFunctionLike(node) && ts.forEachChild(node, n => isBriefTarget(n, briefBound)) === true
  )
}

/** Element bindings this node introduces over a prompt / brief collection (for-of element, iterating callback). */
const briefElementBindings = (node: ts.Node): Set<string> => {
  const names = new Set<string>()
  if (
    ts.isForOfStatement(node) &&
    ts.isVariableDeclarationList(node.initializer) &&
    isBriefTarget(node.expression, names)
  )
    for (const d of node.initializer.declarations) boundNames(d.name, names)
  else if (
    ts.isCallExpression(node) &&
    ts.isPropertyAccessExpression(node.expression) &&
    ITERATING_METHODS.has(node.expression.name.text) &&
    isBriefTarget(node.expression.expression, names)
  ) {
    const cb = node.arguments[0]
    const param = cb !== undefined && ts.isFunctionLike(cb) ? cb.parameters[0] : undefined
    if (param !== undefined) boundNames(param.name, names)
  }
  return names
}

export const invariant: RepoInvariant = {
  id: 'generated-brief-writer',
  description:
    'scripts/** write generated prompt / brief / rework files only through writeGeneratedBrief[Json] (log-redact.mts)',
  check(ctx) {
    const out: string[] = []
    for (const file of ctx.files(ROOT)) {
      if (!SOURCE_RE.test(file)) continue
      const sf = ctx.sourceFile(file)
      const visit = (node: ts.Node, briefBound: ReadonlySet<string>): void => {
        if (ts.isCallExpression(node)) {
          const name = calleeName(node.expression)
          const target = node.arguments[0]
          if (
            name !== null &&
            WRITERS.has(name) &&
            target !== undefined &&
            isBriefTarget(target, briefBound)
          ) {
            const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
            out.push(
              `${file}:${line}: ${name}(${target.getText(sf)}, ..) writes a generated brief unredacted; ` +
                'use writeGeneratedBrief / writeGeneratedBriefJson from scripts/lib/log-redact.mts',
            )
          }
        }
        const added = briefElementBindings(node)
        const inner = added.size === 0 ? briefBound : new Set([...briefBound, ...added])
        ts.forEachChild(node, n => visit(n, inner))
      }
      visit(sf, new Set())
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
        'writeGeneratedBriefJson(join(p.briefs, `${slug}.json`), brief)',
        "writeJsonAtomic(join(dir, 'merge-queue-state.json'), state)",
        "writeFileAtomic(join(dir, 'state.json'), json)",
        'for (const p of built.prompts) writeGeneratedBrief(join(dir, p.name), p.text)',
        'for (const row of rows) writeFileSync(join(dir, row.name), row.text, { mode: 0o600 })',
        'logs.forEach((l) => writeFileSync(join(dir, l.name), l.text))',
        '',
      ].join('\n'),
    },
    violating: {
      'scripts/lib/brief-writer-a.mts': [
        "import fs, { writeFileSync } from 'node:fs'",
        'writeFileSync(promptFile, text, { mode: 0o600 })',
        'fs.writeFileSync(job.briefPath, text)',
        'await writeFile(join(dir, `${id}.prompt.md`), text)',
        'writeJsonAtomic(join(p.briefs, `${slug}.json`), brief)',
        'atomicWriteJsonSync(reworkPath, brief)',
        'writeFileAtomic(promptPath, text)',
        'for (const p of built.prompts) writeFile(join(dir, p.name), p.text, { mode: 0o600 })',
        'for (const { name, text } of prompts) writeFileSync(join(dir, name), text)',
        'briefs.forEach((b) => writeFileSync(join(dir, b.file), b.body))',
        '',
      ].join('\n'),
    },
  },
}

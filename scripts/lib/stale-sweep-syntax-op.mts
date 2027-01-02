/**
 * The parser half of scripts/stale-script-sweep.mts: what its caller rules and beacons read from one JS/TS file. Asked for
 * by stale-sweep-syntax.mts through pool-op.mts, so a host without packages gets the answer of a pool node.
 */
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join, posix } from 'node:path'
import ts from 'typescript-v6'
import { poolOpMain } from './pool-op-main.mts'
import {
  fileKind,
  isCandidate,
  LOADER_SEED,
  type Loader,
  type LoadPattern,
  tidy,
} from './stale-sweep-callers.mts'
import type { FileSyntax, SyntaxQuestion } from './stale-sweep-syntax.mts'

const LISTERS = /^(?:readdir|glob|opendir)(?:Sync)?$/
const RUNNERS = /^(?:spawn|exec|execFile|fork)(?:Sync)?$/

const calleeName = (e: ts.Expression): string =>
  ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : ''

/**
 * Every directory listing / spawn / dynamic import of a JS/TS file, as path patterns. In a file that loads anything,
 * a string naming a directory counts as a listing of it: the loader call may only see it through a parameter.
 */
function jsLoadPatterns(path: string, text: string): LoadPattern[] {
  if (!LOADER_SEED.test(text)) return []
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, false)
  const consts = new Map<string, ts.Expression>()
  const loads: { via: Loader; args: readonly ts.Expression[] }[] = []
  const collect = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer)
      consts.set(node.name.text, node.initializer)
    if (ts.isStringLiteralLike(node)) {
      if (node.text.includes('/')) loads.push({ via: 'list', args: [node] })
    } else if (ts.isCallExpression(node)) {
      const name = calleeName(node.expression)
      if (LISTERS.test(name)) loads.push({ via: 'list', args: node.arguments.slice(0, 1) })
      else if (name === 'join' || name === 'resolve') loads.push({ via: 'list', args: [node] })
      else if (RUNNERS.test(name) || node.expression.kind === ts.SyntaxKind.ImportKeyword)
        loads.push({ via: 'run', args: node.arguments })
    }
    node.forEachChild(collect)
  }
  collect(sf)

  const own = dirname(path)
  const show = (e: ts.Expression, seen: ReadonlySet<string>): string => {
    if (ts.isStringLiteralLike(e)) return e.text
    if (ts.isTemplateExpression(e))
      return (
        e.head.text + e.templateSpans.map(s => show(s.expression, seen) + s.literal.text).join('')
      )
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken)
      return show(e.left, seen) + show(e.right, seen)
    if (ts.isIdentifier(e)) {
      if (e.text === '__dirname') return own
      const init = consts.get(e.text)
      return init && !seen.has(e.text) ? show(init, new Set([...seen, e.text])) : '*'
    }
    if (ts.isPropertyAccessExpression(e)) {
      if (ts.isMetaProperty(e.expression))
        return e.name.text === 'dirname' ? own : e.name.text === 'url' ? path : '*'
      return e.name.text === 'href' || e.name.text === 'pathname' ? show(e.expression, seen) : '*'
    }
    if (ts.isNewExpression(e) && calleeName(e.expression) === 'URL' && e.arguments?.length === 2) {
      const [rel = '*', base] = e.arguments.map(a => show(a, seen))
      return base === path ? posix.join(own, rel) : '*'
    }
    if (ts.isCallExpression(e)) {
      const name = calleeName(e.expression)
      const parts = e.arguments.map(a => show(a, seen))
      if (name === 'join' || name === 'resolve') return parts.length ? posix.join(...parts) : '*'
      if (name === 'dirname') return posix.dirname(parts[0] ?? '*')
      if (name === 'fileURLToPath' || name === 'pathToFileURL' || name === 'String')
        return parts[0] ?? '*'
    }
    return '*'
  }
  const flat = (e: ts.Expression): readonly ts.Expression[] =>
    ts.isArrayLiteralExpression(e)
      ? e.elements.flatMap(flat)
      : ts.isSpreadElement(e)
        ? flat(e.expression)
        : [e]
  return loads.flatMap(({ via, args }) =>
    args.flatMap(flat).map(arg => {
      const shown = show(arg, new Set())
      const fromOwn = via === 'run' && /^\.{1,2}\//.test(shown)
      return { via, pattern: tidy(fromOwn ? posix.join(own, shown) : shown) }
    }),
  )
}

/** Every whitespace-separated word of the string literals and template texts of a file. */
function literalWords(path: string, text: string): ReadonlySet<string> {
  const words = new Set<string>()
  const visit = (node: ts.Node): void => {
    if (
      ts.isStringLiteralLike(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node)
    )
      for (const word of node.text.split(/\s+/)) words.add(word)
    node.forEachChild(visit)
  }
  visit(ts.createSourceFile(path, text, ts.ScriptTarget.Latest, false))
  return words
}

const isEsm = (path: string, text: string, sf: ts.SourceFile): boolean =>
  /\.m[jt]s$/.test(path) ||
  (ts.isExternalModule(sf) && !/\bmodule\.exports\b/.test(text)) ||
  /\bimport\.meta\b/.test(text)

/** The line a beacon import goes to, or null when the file has no safe place for one (CommonJS). */
function beaconLine(path: string, text: string): number | null {
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, false)
  if (!isEsm(path, text, sf)) return null
  const lineOf = (pos: number): number => sf.getLineAndCharacterOfPosition(pos).line
  const lastImport = sf.statements.findLast(ts.isImportDeclaration)
  const first = sf.statements[0]
  return lastImport
    ? lineOf(lastImport.end) + 1
    : first
      ? lineOf(first.getStart(sf))
      : text.split('\n').length
}

/** The syntax of `path` (`r<n>/<repo path>`, stale-sweep-syntax.mts). */
export function fileSyntax(path: string, text: string, q: SyntaxQuestion): FileSyntax {
  const own = path.slice(path.indexOf('/') + 1)
  if (fileKind(own, text) === 'test') {
    // Only a word that can name a file matters: one with a dot or slash, or a dotless file at a repo root.
    const words = [...literalWords(path, text)].filter(w => /[./]/.test(w) || q.bare.includes(w))
    return { loads: [], words, beaconLine: null }
  }
  return {
    loads: jsLoadPatterns(own, text),
    words: [],
    beaconLine: isCandidate(own) ? beaconLine(own, text) : null,
  }
}

poolOpMain(import.meta.url, (root: string, q: SyntaxQuestion): Record<string, FileSyntax> => {
  const list = execFileSync('git', ['ls-files', '-z'], { cwd: root, maxBuffer: 1 << 30 })
  const paths = list.toString('utf8').split('\0').filter(Boolean)
  return Object.fromEntries(
    paths.map(path => [path, fileSyntax(path, readFileSync(join(root, path), 'utf8'), q)]),
  )
})

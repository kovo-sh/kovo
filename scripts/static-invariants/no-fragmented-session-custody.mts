/**
 * One persona session custody: a signed-in session at rest is a `PersonaSessionSnapshot`
 * (`src/server/boundary/custody/persona-session-snapshot.ts`), and a cookie in it, in the broker jar or on its way into
 * a browser is a `CustodyCookie`. Under `src/server/**` this refuses the shapes that once let the planes drift apart:
 *
 *  - a guessed epoch unit: a comparison with `1e11` / `1e12` that divides or multiplies by 1000 (milliseconds and
 *    Unix seconds meet only in the snapshot codec, which knows which one it reads);
 *  - a second session container or cookie shape under a retired name;
 *  - a session file path spelled outside its owners (the store writes it, the legacy reader reads it).
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const DIR = 'src/server'
const CUSTODY = `${DIR}/boundary/custody`
/** The files that own the session file names: the reader, and the deletion of a project's credential files. */
const PATH_OWNERS = [`${CUSTODY}/vault-credential-files.ts`, `${DIR}/core/ports/storage-upward.ts`]
const RETIRED_SHAPES = ['BrowserStorageBundle', 'BrowserSessionBundle', 'BrowserMirrorCookie']
const EPOCH_GUESSES = [1e11, 1e12]
const COMPARISONS = [
  ts.SyntaxKind.LessThanToken,
  ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.GreaterThanToken,
  ts.SyntaxKind.GreaterThanEqualsToken,
]
const SESSION_FILE_SUFFIXES = ['.session', '.v3.session']

const numberOf = (node: ts.Node): number | null =>
  ts.isNumericLiteral(node) ? Number(node.text) : null

function guessesEpochUnit(node: ts.Node): boolean {
  if (!ts.isConditionalExpression(node)) return false
  const { condition, whenTrue, whenFalse } = node
  if (!ts.isBinaryExpression(condition)) return false
  if (!COMPARISONS.includes(condition.operatorToken.kind)) return false
  const isGuess = [condition.left, condition.right].some(side =>
    EPOCH_GUESSES.includes(numberOf(side) ?? 0),
  )
  const scales = (part: ts.Node): boolean =>
    numberOf(part) === 1000 || (ts.forEachChild(part, child => scales(child) || undefined) ?? false)
  return isGuess && (scales(whenTrue) || scales(whenFalse))
}

/** The literal text a path expression ends with: `'.session'`, or the tail of `${base}.session`. */
function pathTail(node: ts.Node): string | null {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text
  return ts.isTemplateTail(node) ? node.text : null
}

function violationOf(node: ts.Node, file: string): string | null {
  if (guessesEpochUnit(node))
    return 'guesses seconds or milliseconds from magnitude; convert in session-snapshot-codec.ts'
  if (
    (ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node)) &&
    RETIRED_SHAPES.includes(node.name.text)
  )
    return `declares \`${node.name.text}\`; use PersonaSessionSnapshot / CustodyCookie`
  const tail = pathTail(node)
  if (tail !== null && SESSION_FILE_SUFFIXES.includes(tail) && !PATH_OWNERS.includes(file))
    return 'spells a session file path; use sessionPathOf (session-snapshot-store.ts)'
  return null
}

const CLEAN = [
  "import { sessionPathOf } from './session-snapshot-store.ts'",
  'export const expired = (at: number, now: number) => at <= now',
  'export const wide = (n: number) => (n > 1e12 ? "large" : "small")',
  'export const fileOf = (credential: string) => sessionPathOf(credential)',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-fragmented-session-custody',
  description:
    'persona sessions have one snapshot shape, one cookie shape, one file owner and no guessed epoch unit',
  check(ctx) {
    const out: string[] = []
    for (const file of ctx.files(DIR)) {
      if (!file.endsWith('.ts')) continue
      const sf = ctx.sourceFile(file)
      const visit = (node: ts.Node): void => {
        const violation = violationOf(node, file)
        if (violation !== null) {
          const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf))
          out.push(`${file}:${line + 1}: ${violation}`)
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: { [`${CUSTODY}/planted.ts`]: CLEAN },
    violating: {
      [`${CUSTODY}/planted.ts`]: [
        'export interface BrowserMirrorCookie { name: string }',
        'export const seconds = (raw: number) => (raw > 1e11 ? raw / 1000 : raw)',
        'export const fileOf = (credential: string) => `${credential}.session`',
        '',
      ].join('\n'),
    },
  },
}

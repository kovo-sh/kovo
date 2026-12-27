/**
 * Main-red lock ownership, migrated from `tests/main-red-lock-delete-guard.test.ts` (failure class: a writer rewrites
 * or deletes a `main-red.lock` outside the one primitive; ci-auto-heal's HEALED path once removed manual
 * `--set-red-lock` and merge-batch main-red locks, writeMainRedLock once renamed over a foreign lock, and raw rewrites
 * changed the lock's identity mid red-revert). Every write or delete of a main-red lock under scripts/ (JS/TS and
 * shell) goes through scripts/lib/main-red-lock-ownership.mts (`stampRedLock` keeps the stable `lockId=`;
 * `clearRedLockById` / `clearOwnedRedLock` compare-and-clear). Parser-only: scans the whole scripts/ tree, no
 * allowlist.
 *
 * A write / delete call targets the red lock when its path argument contains the `main-red.lock` literal, or ends in
 * a name the same file binds to an expression containing it (`const lockFile = join(dir, 'main-red.lock')`,
 * `{ lockFile: join(..., 'main-red.lock') }`), a parameter of a `*RedLock*` function, or a `redLock` / `RED_LOCK`
 * style name. Shell: any rm / mv / cp / ln / tee / touch line or `>` redirect naming a variable assigned the
 * `main-red.lock` path (or the literal). The detector shapes are pinned in `tests/static-invariants-runner.test.ts`.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const PRIMITIVE = 'scripts/lib/main-red-lock-ownership.mts'
const LOCK_NAME = 'main-red.lock'
const DELETE_CALLEES = new Set(['rmSync', 'unlinkSync', 'rm', 'unlink'])
/** Callee -> index of the path argument it writes (rename / link / copy: the destination). */
const WRITE_CALLEES = new Map([
  ['writeFileSync', 0],
  ['writeFile', 0],
  ['appendFileSync', 0],
  ['appendFile', 0],
  ['writeFileAtomic', 0],
  ['copyFileSync', 1],
  ['copyFile', 1],
  ['renameSync', 1],
  ['rename', 1],
  ['linkSync', 1],
  ['link', 1],
  ['symlinkSync', 1],
])
/** rename moves its source away: a delete of argument 0. */
const MOVE_CALLEES = new Set(['renameSync', 'rename'])
/** Lock-binding identifier names (`redLockFile`, `writeMainRedLock`, `RED_LOCK_PATH`, `MAIN_RED_LOCK_FILE`). */
const RED_LOCK_NAME_RE = /^(?:redLock\w*|\w+RedLock\w*|(?:MAIN_)?RED_LOCK\w*)$/

const lastName = (n: ts.Node): string => {
  if (ts.isIdentifier(n)) return n.text
  if (ts.isPropertyAccessExpression(n)) return n.name.text
  if (ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression))
    return n.argumentExpression.text
  return ''
}

/** Names this file binds (variable / property / assignment) to an expression containing the lock file name. */
function redLockNames(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>()
  const visit = (n: ts.Node): void => {
    const bind = (name: ts.Node, init: ts.Node | undefined) => {
      if (init && init.getText(sf).includes(LOCK_NAME) && lastName(name)) names.add(lastName(name))
    }
    // A path parameter of a `*RedLock*` function (`writeMainRedLock(lockFile, …)`) is the lock.
    if (ts.isFunctionDeclaration(n) && n.name && /red_?lock/i.test(n.name.text))
      for (const p of n.parameters) if (ts.isIdentifier(p.name)) names.add(p.name.text)
    if (ts.isVariableDeclaration(n)) bind(n.name, n.initializer)
    else if (ts.isPropertyAssignment(n)) bind(n.name, n.initializer)
    else if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken)
      bind(n.left, n.right)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return names
}

/** Argument indexes of `call` that it deletes or writes. */
function mutatedArgs(callee: string): number[] {
  const out = new Set<number>()
  if (DELETE_CALLEES.has(callee) || MOVE_CALLEES.has(callee)) out.add(0)
  const w = WRITE_CALLEES.get(callee)
  if (w !== undefined) out.add(w)
  return [...out]
}

/** `line: call` for every delete / write call in `src` whose mutated path argument is a main-red lock. */
export function rawRedLockDeletes(src: string, fileName = 'x.mjs'): string[] {
  const sf = ts.createSourceFile(fileName, src, ts.ScriptTarget.Latest, true)
  const bound = redLockNames(sf)
  const out: string[] = []
  const isRed = (raw: ts.Expression): boolean => {
    const arg = unwrapExpression(raw)
    const name = lastName(arg)
    return (
      arg.getText(sf).includes(LOCK_NAME) ||
      (name !== '' && (bound.has(name) || RED_LOCK_NAME_RE.test(name)))
    )
  }
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const args = mutatedArgs(lastName(n.expression)).filter(i => i < n.arguments.length)
      if (args.some(i => isRed(n.arguments[i]))) {
        const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
        out.push(`${line}: ${n.getText(sf).split('\n')[0]}`)
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** `line: text` of every shell line in `src` that writes or deletes the main-red lock without the primitive's CLI. */
export function rawShellRedLockMutations(src: string): string[] {
  const vars = new Set<string>()
  for (const m of src.matchAll(/^\s*(?:local\s+|export\s+)?([A-Za-z_]\w*)=.*main-red\.lock/gm))
    vars.add(m[1])
  const refs = [...vars].map(v => `\\$\\{?${v}\\b`)
  const target = new RegExp(`(?:${[...refs, 'main-red\\.lock'].join('|')})`)
  const redirect = new RegExp(`>>?\\s*"?(?:${refs.join('|') || '(?!)'})\\}?"?(?:\\s|;|$)`)
  const out: string[] = []
  src.split('\n').forEach((line, i) => {
    const code = line.trimStart()
    if (code.startsWith('#') || !target.test(code)) return
    if (/\b(?:rm|mv|cp|ln|tee|touch|truncate)\b/.test(code) || redirect.test(code))
      out.push(`${i + 1}: ${code}`)
  })
  return out
}

const CI_AUTO_HEAL = 'scripts/ci-auto-heal.mjs'
/** ci-auto-heal's own modules (its ladder steps live there): the never-writes-a-lock rule covers them too. */
const CI_HEAL_MODULE = /^scripts\/lib\/ci-heal-[\w-]+\.mts$/
const MERGE_STREAM = 'scripts/merge-stream.sh'
const SCRIPT_FILE = /\.(mjs|mts|js|ts)$/
const DECL_FILE = /\.d\.m?ts$/

/** The primitive never mutates the lock itself: file-lock.mts judges it in place, then creates, replaces or removes. */
function primitiveViolations(src: string): string[] {
  const out: string[] = []
  const hits = rawRedLockDeletes(src.replace(/\blockFile\b/g, 'redLockFile'), PRIMITIVE)
  // A rename away or an unlink outside the guard opens a window where a red main reads green.
  for (const hit of hits) out.push(`${PRIMITIVE}:${hit} (raw lock mutation: use file-lock.mts)`)
  const bodyOf = (name: string): string => {
    const at = src.indexOf(`export function ${name}(`)
    const rest = at < 0 ? '' : src.slice(at)
    return rest.slice(0, rest.indexOf('\n}\n'))
  }
  for (const [name, via] of [
    ['clearOwnedRedLock', 'removeLockIf(lockFile, judged('],
    ['clearRedLockById', 'clearOwnedRedLock('],
    ['stampRedLock', 'replaceLockIf(lockFile, unchanged,'],
  ] as const)
    if (!bodyOf(name).includes(via)) out.push(`${PRIMITIVE}: ${name} must go through ${via}…)`)
  return out
}

function scriptViolations(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const files = ctx.files('scripts')
  const scripts = files.filter(rel => SCRIPT_FILE.test(rel) && !DECL_FILE.test(rel))
  if (!scripts.includes(PRIMITIVE) || !scripts.includes(CI_AUTO_HEAL))
    out.push(`scan must cover ${PRIMITIVE} and ${CI_AUTO_HEAL}`)
  for (const rel of scripts) {
    if (rel === PRIMITIVE) continue
    const src = ctx.read(rel)
    // A hit needs the lock file name or a red-lock style name somewhere in the file: skip parsing the rest.
    if (!src.includes(LOCK_NAME) && !/redLock|RedLock|RED_LOCK/.test(src)) continue
    for (const hit of rawRedLockDeletes(src, rel))
      out.push(`${rel}:${hit} (route it through main-red-lock-ownership)`)
  }
  const shells = files.filter(rel => rel.endsWith('.sh'))
  if (!shells.includes(MERGE_STREAM)) out.push(`scan must cover ${MERGE_STREAM}`)
  for (const rel of shells) {
    const src = ctx.read(rel)
    if (src.includes(LOCK_NAME))
      for (const hit of rawShellRedLockMutations(src))
        out.push(`${rel}:${hit} (use the main-red-lock-ownership.mts CLI)`)
  }
  return out
}

function callerViolations(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const ms = ctx.read(MERGE_STREAM)
  for (const cmd of ['hold', 'clear', 'identity'])
    if (!ms.includes(`red_lock_cli ${cmd} `))
      out.push(`${MERGE_STREAM} must call red_lock_cli ${cmd}`)
  // GitHub red never locks main (12-18): merge-stream's CI check only warns; only an operator hold writes a lock.
  if (ms.includes('red_lock_cli stamp '))
    out.push(`${MERGE_STREAM}: a GitHub CI verdict never stamps main-red.lock`)
  if (/grep[^\n]*\^reason=CI/.test(ms))
    out.push(`${MERGE_STREAM}: reason-text red-lock ownership match`)
  const heal = ctx.read(CI_AUTO_HEAL)
  // ci-auto-heal never writes a lock; its one removal is the policy retirement of a legacy CI-sourced lock.
  if (heal.split('retireCiRedLock(paths.lockFile').length - 1 !== 1)
    out.push(
      `${CI_AUTO_HEAL}: the legacy CI lock is retired once, via retireCiRedLock(paths.lockFile`,
    )
  for (const rel of [CI_AUTO_HEAL, ...ctx.files('scripts').filter(f => CI_HEAL_MODULE.test(f))]) {
    const src = ctx.read(rel)
    for (const banned of ['stampRedLock', 'clearOwnedRedLock', 'clearRedLockById'])
      if (src.includes(banned)) out.push(`${rel}: ${banned} (GitHub red never locks main)`)
    if (rel !== CI_AUTO_HEAL && src.includes('retireCiRedLock'))
      out.push(`${rel}: retireCiRedLock (only ${CI_AUTO_HEAL} retires the legacy CI lock)`)
  }
  return out
}

const PRIMITIVE_OK = `export function clearOwnedRedLock(lockFile, owns) {
  return removeLockIf(lockFile, judged(lockFile, owns)) !== null
}
export function clearRedLockById(lockFile, id) {
  return clearOwnedRedLock(lockFile, cur => cur.token === id)
}
export function stampRedLock(lockFile, text) {
  if (createLockFile(lockFile, text)) return
  replaceLockIf(lockFile, unchanged, text)
}
`
const HEAL_OK = 'const retired = retireCiRedLock(paths.lockFile, dry)\n'
const MERGE_STREAM_OK = `LOCK_FILE="\${STATE_DIR}/main-red.lock"
printf x | red_lock_cli hold --file "$LOCK_FILE"
red_lock_cli clear --file "$LOCK_FILE" --exact "$IDENT" >/dev/null
red_lock_cli identity --file "$LOCK_FILE"
`

export const invariant: RepoInvariant = {
  id: 'main-red-lock-delete-guard',
  description:
    'every scripts/ main-red.lock write or delete goes through main-red-lock-ownership.mts',
  check(ctx) {
    return [
      ...scriptViolations(ctx),
      ...primitiveViolations(ctx.read(PRIMITIVE)),
      ...callerViolations(ctx),
    ]
  },
  fixtures: {
    clean: {
      [PRIMITIVE]: PRIMITIVE_OK,
      [CI_AUTO_HEAL]: HEAL_OK,
      [MERGE_STREAM]: MERGE_STREAM_OK,
      'scripts/lib/other.mts':
        "const lockFile = join(d, 'main-red.lock')\nclearRedLockById(lockFile, id)\n",
    },
    violating: {
      [PRIMITIVE]: PRIMITIVE_OK,
      [CI_AUTO_HEAL]: `${HEAL_OK}stampRedLock(paths.lockFile, body, 'create')\n`,
      [MERGE_STREAM]: `${MERGE_STREAM_OK}printf x | red_lock_cli stamp --file "$LOCK_FILE" --mode refresh-own\nrm -f -- "$LOCK_FILE"\n`,
      'scripts/lib/ci-heal-job.mts': "stampRedLock(paths.lockFile, body, 'create')\n",
      'scripts/lib/other.mts': "const lockFile = join(d, 'main-red.lock')\nunlinkSync(lockFile)\n",
    },
  },
}

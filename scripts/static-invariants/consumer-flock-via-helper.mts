/**
 * Every consumer-flock acquire goes through scripts/lib/merge-train-consumer-flock.mts (failure class, three QA cycles:
 * 3c8bd24846, be12e5de59, then the direct `--once --branches` pass): a consumer that takes `merge-queue.lock` with a
 * raw `acquireQueueLock` never reads `fast-lane-wait.json`, so it races a waiting operator `--fast-lane` at every
 * boundary. Parser-only over the whole scripts/ tree (the helper and this rule excepted), no allowlist:
 *
 *   lock name     the `merge-queue.lock` file name is spelled in a string only by the helper (`consumerFlockPath`).
 *   raw acquire   an `acquireQueueLock(path, …)` call whose path is the consumer lock: it contains
 *                 `consumerFlockPath(` (or the file name), or ends in a name some scripts/ file binds to such a path,
 *                 directly or through an alias (`queueLock: consumerFlockPath(dir)` -> `lockPath: p.queueLock`).
 *   injected      `acquireQueueLock` handed on as a value (`{ acquireQueueLock }`, `acquire: acquireQueueLock`,
 *                 `(deps.acquireLock || acquireQueueLock)(…)`, a call argument): an injected acquirer escapes the yield.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const HELPER = 'scripts/lib/merge-train-consumer-flock.mts'
const SELF = 'scripts/static-invariants/consumer-flock-via-helper.mts'
const LOCK_NAME = 'merge-queue.lock'
const PATH_FN = 'consumerFlockPath'
const ACQUIRE = 'acquireQueueLock'
const SCRIPT_FILE = /\.(mjs|mts|js|ts)$/
const DECL_FILE = /\.d\.m?ts$/

const lastName = (n: ts.Node): string => {
  const e = ts.isExpression(n) ? unwrapExpression(n) : n
  if (ts.isIdentifier(e)) return e.text
  if (ts.isPropertyAccessExpression(e)) return e.name.text
  return ''
}

const mentionsLock = (text: string): boolean =>
  text.includes(`${PATH_FN}(`) || text.includes(LOCK_NAME)

/** `[name, initializer]` of every variable / property / assignment binding in `sf`. */
function bindings(sf: ts.SourceFile): [string, ts.Expression][] {
  const out: [string, ts.Expression][] = []
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && n.initializer && ts.isIdentifier(n.name))
      out.push([n.name.text, n.initializer])
    else if (ts.isPropertyAssignment(n) && lastName(n.name))
      out.push([lastName(n.name), n.initializer])
    else if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken)
      if (lastName(n.left)) out.push([lastName(n.left), n.right])
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** Names bound (in any file) to the consumer lock path, closed over direct aliases. */
function consumerLockNames(files: readonly ts.SourceFile[]): Set<string> {
  const all = files.flatMap(sf => bindings(sf).map(([name, init]) => ({ sf, name, init })))
  const names = new Set<string>()
  for (let grew = true; grew;) {
    grew = false
    for (const b of all) {
      if (names.has(b.name)) continue
      if (mentionsLock(b.init.getText(b.sf)) || names.has(lastName(b.init))) {
        names.add(b.name)
        grew = true
      }
    }
  }
  return names
}

/** Is `id` (an `acquireQueueLock` reference) handed on as a value rather than called or declared? */
function injected(id: ts.Identifier): boolean {
  const p = id.parent
  if (ts.isShorthandPropertyAssignment(p)) return true
  if (ts.isPropertyAssignment(p)) return p.initializer === id
  if (ts.isBinaryExpression(p)) return p.left !== id
  if (ts.isConditionalExpression(p)) return p.condition !== id
  if (ts.isCallExpression(p) || ts.isNewExpression(p)) return p.expression !== id
  return false
}

const at = (sf: ts.SourceFile, n: ts.Node): string =>
  `${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}: ${n.getText(sf).split('\n')[0]}`

/** Violations of the rule over `files` (repo-relative path -> parsed file). */
export function rawConsumerFlockAcquires(files: ReadonlyMap<string, ts.SourceFile>): string[] {
  const names = consumerLockNames([...files.values()])
  const out: string[] = []
  for (const [rel, sf] of files) {
    const visit = (n: ts.Node): void => {
      if (
        (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateHead(n)) &&
        n.text.includes(LOCK_NAME)
      )
        out.push(`${rel}:${at(sf, n)} (spell the consumer lock via ${PATH_FN} in ${HELPER})`)
      if (ts.isIdentifier(n) && n.text === ACQUIRE) {
        const call = n.parent
        if (ts.isCallExpression(call) && call.expression === n && call.arguments.length > 0) {
          const arg = call.arguments[0]
          if (mentionsLock(arg.getText(sf)) || names.has(lastName(arg)))
            out.push(`${rel}:${at(sf, call)} (acquire the consumer flock via ${HELPER})`)
        } else if (injected(n))
          out.push(`${rel}:${at(sf, n.parent)} (an injected ${ACQUIRE} bypasses ${HELPER})`)
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
  }
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const rels = ctx
    .files('scripts')
    .filter(rel => SCRIPT_FILE.test(rel) && !DECL_FILE.test(rel) && rel !== HELPER && rel !== SELF)
  if (!ctx.exists(HELPER)) return [`${HELPER} is missing: the consumer flock has no single acquire`]
  const files = new Map<string, ts.SourceFile>()
  for (const rel of rels) {
    const src = ctx.read(rel)
    if (src.includes(ACQUIRE) || src.includes(PATH_FN) || src.includes(LOCK_NAME))
      files.set(rel, ctx.sourceFile(rel))
  }
  return rawConsumerFlockAcquires(files)
}

const HELPER_OK = `import { acquireQueueLock } from './merge-train-queue.mjs'
export const consumerFlockPath = dir => join(dir, 'merge-queue.lock')
export function acquireConsumerFlock(lockPath, redLock) { return acquireQueueLock(lockPath, 0) }
`
const DAEMON_OK = `import { acquireConsumerFlock, consumerFlockPath } from './lib/merge-train-consumer-flock.mts'
import { acquireQueueLock } from './lib/merge-train-queue.mjs'
const p = { queueLock: consumerFlockPath(dir), redLock: join(dir, 'main-red.lock') }
const rolling = { lockPath: p.queueLock, redLock: p.redLock }
export function runPass() { return acquireConsumerFlock(p.queueLock, p.redLock) }
export function withQueue(file) { return acquireQueueLock(\`\${file}.lock\`, 5) }
`
const QUEUE_OK = `export function acquireQueueLock(lockPath, waitSeconds) { return null }
export function drain(deps) { return consumerFlock.acquireConsumerFlock(deps.lockPath, deps.redLock) }
`

export const invariant: RepoInvariant = {
  id: 'consumer-flock-via-helper',
  description:
    'every merge-queue.lock consumer acquire goes through merge-train-consumer-flock.mts (yields to a fast lane)',
  check,
  fixtures: {
    clean: {
      [HELPER]: HELPER_OK,
      'scripts/merge-queue-daemon.mjs': DAEMON_OK,
      'scripts/lib/merge-train-queue.mjs': QUEUE_OK,
      'scripts/kovo-housekeeping.mts':
        "import { acquireQueueLock } from './lib/merge-train-queue.mjs'\nacquireQueueLock(join(root, 'housekeeping.lock'), 0)\n",
    },
    violating: {
      [HELPER]: HELPER_OK,
      'scripts/merge-queue-daemon.mjs': `${DAEMON_OK}export function runPassRaw() { return acquireQueueLock(p.queueLock, 0) }
const io = { lockPath: p.queueLock, acquireQueueLock }
const legacy = join(dir, 'merge-queue.lock')
`,
      'scripts/lib/merge-train-queue.mjs': `${QUEUE_OK}export function drainRaw(deps) { return (deps.acquireLock || acquireQueueLock)(deps.lockPath, 0) }
export function drainDirect(deps) { return acquireQueueLock(deps.lockPath, 0) }
`,
      'scripts/kovo-housekeeping.mts':
        "import { acquireQueueLock } from './lib/merge-train-queue.mjs'\nacquireQueueLock(join(root, 'housekeeping.lock'), 0)\n",
    },
  },
}

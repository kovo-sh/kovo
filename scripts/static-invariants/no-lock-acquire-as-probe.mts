/**
 * "Is it held?" never takes the lock (QA d69101ac3, recurring class): a status probe that acquires a flock and
 * releases it at once steals the lock from a concurrent real holder (a `--status` probe of the merge-queue consumer
 * lock made a concurrent runPass return LOCK_BUSY; a probe of a repair claim rewrote the holder's `.owner` and made a
 * concurrent wait=0 claim log REPAIR_SKIPPED_OWNED). Held/free is read through the read-only `/proc/locks` probe
 * `flockHeld` (scripts/lib/kovo-dispatch-repair-claim.mts).
 *
 * Detector (parser-only, whole scripts/ tree): `const x = <acquire>(…)` where <acquire> is a lock acquirer
 * (`acquireQueueLock`, `acquireRepairClaim`, or an injected `acquireLock` / `acquire`), and `x.release()` runs before
 * any other call: every statement between the acquire and the release is call-free (`if (!x) return true`), and the
 * release is a bare `x.release()` statement or the whole branch of an `if` (`if (x) x.release()`). Real acquisitions
 * do work before releasing (`try { work() } finally { x.release() }`), so they never match.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ACQUIRERS: ReadonlySet<string> = new Set([
  'acquireQueueLock',
  'acquireRepairClaim',
  'acquireLock',
  'acquire',
])
const SCRIPT_FILE = /\.(mjs|mts|js|ts)$/
const DECL_FILE = /\.d\.m?ts$/

const calleeName = (e: ts.Expression): string => {
  const n = unwrapExpression(e)
  if (ts.isIdentifier(n)) return n.text
  if (ts.isPropertyAccessExpression(n)) return n.name.text
  return ''
}

/** `x.release()` (optionally `x?.release()`). */
const isRelease = (n: ts.Node, name: string): boolean =>
  ts.isCallExpression(n) &&
  ts.isPropertyAccessExpression(n.expression) &&
  n.expression.name.text === 'release' &&
  ts.isIdentifier(n.expression.expression) &&
  n.expression.expression.text === name

function containsCall(n: ts.Node): boolean {
  let found = false
  const visit = (c: ts.Node): void => {
    if (found) return
    if (ts.isCallExpression(c) || ts.isNewExpression(c)) found = true
    else ts.forEachChild(c, visit)
  }
  visit(n)
  return found
}

/** A statement that is exactly `x.release()` (or a block holding only that). */
function isBareRelease(s: ts.Statement | undefined, name: string): boolean {
  if (!s) return false
  if (ts.isBlock(s)) return s.statements.length === 1 && isBareRelease(s.statements[0], name)
  return ts.isExpressionStatement(s) && isRelease(s.expression, name)
}

/** Is the acquire bound to `name` (declared in `stmts[at]`) released before any other call runs? */
function releasedBeforeWork(stmts: readonly ts.Statement[], at: number, name: string): boolean {
  for (const s of stmts.slice(at + 1)) {
    if (isBareRelease(s, name)) return true
    if (
      ts.isIfStatement(s) &&
      !containsCall(s.expression) &&
      (isBareRelease(s.thenStatement, name) || isBareRelease(s.elseStatement, name))
    )
      return true
    if (containsCall(s)) return false
  }
  return false
}

/** `line: text` of every acquire-and-release-at-once lock probe in `src`. */
export function lockAcquireProbes(src: string, fileName = 'x.mts'): string[] {
  const sf = ts.createSourceFile(fileName, src, ts.ScriptTarget.Latest, true)
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    if (
      ts.isVariableStatement(n) &&
      (ts.isBlock(n.parent) || ts.isSourceFile(n.parent) || ts.isCaseClause(n.parent))
    ) {
      const stmts = n.parent.statements
      const at = stmts.indexOf(n)
      for (const d of n.declarationList.declarations) {
        const init = d.initializer
        if (!ts.isIdentifier(d.name) || !init || !ts.isCallExpression(init)) continue
        if (!ACQUIRERS.has(calleeName(init.expression))) continue
        if (releasedBeforeWork(stmts, at, d.name.text)) {
          const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
          out.push(`${line}: ${n.getText(sf).split('\n')[0]}`)
        }
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function violations(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of ctx.files('scripts')) {
    if (!SCRIPT_FILE.test(rel) || DECL_FILE.test(rel)) continue
    const src = ctx.read(rel)
    if (!src.includes('.release(') || ![...ACQUIRERS].some(a => src.includes(`${a}(`))) continue
    for (const hit of lockAcquireProbes(src, rel))
      out.push(
        `${rel}:${hit} (probe held/free with the read-only flockHeld, never acquire-and-release)`,
      )
  }
  return out
}

export const invariant: RepoInvariant = {
  id: 'no-lock-acquire-as-probe',
  description:
    'a held/free lock probe reads /proc/locks (flockHeld), never acquires and releases the lock',
  check: violations,
  fixtures: {
    clean: {
      'scripts/lib/status.mts': `export function status(path) {
  return foldInfraVerdict(flockHeld(path), { conclusive: busy => busy, inconclusive: () => true })
}
export function pass(path) {
  const lock = acquireQueueLock(path, 0)
  if (!lock) return 'LOCK_BUSY'
  try {
    return drain()
  } finally {
    lock.release()
  }
}
`,
    },
    violating: {
      'scripts/lib/status.mts': `export function status(path) {
  const probe = acquireQueueLock(path, 0)
  if (probe) probe.release()
  else return readOwner(path)
}
export function claimHeld(o, stream) {
  const lock = o.acquireLock(repairClaimPath(stream), 0)
  if (!lock) return true
  lock.release()
  return false
}
`,
    },
  },
}

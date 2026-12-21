/**
 * A persisted pid is judged through its boot-safe owner identity, never a bare `kill(pid, 0)` (QA bug-hunt fdafcba4b,
 * recurring class): after a reboot or power cut the kernel recycles PIDs, so a lock / claim / ledger row whose holder
 * died keeps looking "alive" while an unrelated process carries its pid (a full sweep coalesced forever, parked
 * reservations never pruned, a dead dispatcher's park holding release slots). Records carry `owner: bootIdentity(pid)`
 * and liveness is `ownerAlive` / `sameOwner` (scripts/lib/boot-safe-lock.mts).
 *
 * Detector (parser-only, whole scripts/ tree): a file that persists a pid record — a disk write call
 * (`writeFileSync`, `appendFileSync`, `createLockFile`, …) whose arguments carry an object literal with a `pid`
 * property, directly or through a variable it initializes — must not hold a bare `process.kill(<x>, 0)` liveness
 * probe. The two primitives that implement the probe are exempt:
 * scripts/lib/boot-safe-lock.mts and scripts/lib/file-lock.mts (`pidSignalable`).
 *
 * `MIGRATION_PENDING` is shrink-only: the pid writers found when this rule landed, each owed a move onto
 * boot-safe-lock.mts by its own stream. A listed file that no longer holds a bare probe is itself a violation (drop the
 * entry), so the list can only shrink; never add to it.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const EXEMPT: ReadonlySet<string> = new Set([
  'scripts/lib/boot-safe-lock.mts',
  'scripts/lib/file-lock.mts',
])
/** Shrink-only: pid writers that still probe with a bare kill(pid, 0) (each owed its own migration stream). */
const MIGRATION_PENDING: ReadonlySet<string> = new Set([
  'scripts/lib/merge-train-standing-consumer.mts',
  'scripts/lib/psi-burst-gate.mts',
  'scripts/lib/run-batch-admission.mjs',
  'scripts/lib/subsystem-bot-lock.mts',
  'scripts/recall-feeder.mjs',
])
/** Calls that put text on disk (node:fs and the repo's lock / atomic-write helpers). */
const DISK_WRITERS: ReadonlySet<string> = new Set([
  'writeFileSync',
  'appendFileSync',
  'writeFile',
  'appendFile',
  'createLockFile',
  'replaceLockIf',
  'atomicWriteJsonSync',
  'writeFileAtomic',
  'atomicWriteFile',
])
const SCRIPT_FILE = /\.(mjs|mts|js|ts)$/
const DECL_FILE = /\.d\.m?ts$/

const calleeName = (e: ts.Expression): string => {
  const n = unwrapExpression(e)
  if (ts.isIdentifier(n)) return n.text
  if (ts.isPropertyAccessExpression(n)) return n.name.text
  return ''
}

/** `process.kill(<x>, 0)`: the signal-0 existence probe. */
function isBareKillProbe(n: ts.CallExpression): boolean {
  const callee = unwrapExpression(n.expression)
  if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'kill') return false
  const target = unwrapExpression(callee.expression)
  if (!ts.isIdentifier(target) || target.text !== 'process') return false
  const sig = n.arguments[1]
  return (
    n.arguments.length === 2 && sig !== undefined && ts.isNumericLiteral(sig) && sig.text === '0'
  )
}

const isPidProperty = (p: ts.ObjectLiteralElementLike): boolean =>
  (ts.isShorthandPropertyAssignment(p) && p.name.text === 'pid') ||
  (ts.isPropertyAssignment(p) &&
    (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) &&
    p.name.text === 'pid')

const containsPidRecord = (root: ts.Node): boolean => {
  let found = false
  const visit = (n: ts.Node): void => {
    if (found) return
    if (ts.isObjectLiteralExpression(n) && n.properties.some(isPidProperty)) found = true
    else ts.forEachChild(n, visit)
  }
  visit(root)
  return found
}

function identifiersIn(root: ts.Node, into: Set<string>): void {
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n)) into.add(n.text)
    ts.forEachChild(n, visit)
  }
  visit(root)
}

/**
 * `line: text` of each bare probe in `sf` when the file also persists a pid record, else none. A pid record is
 * persisted when a disk write's arguments hold an object literal with a `pid` property (`JSON.stringify({ pid })`),
 * or name a variable initialized with one (`const rec = { pid, … }; writeFileSync(f, JSON.stringify(rec))`).
 */
function bareProbesInPidWriter(sf: ts.SourceFile): string[] {
  const probes: string[] = []
  const pidVars = new Set<string>()
  const written = new Set<string>()
  let writesPidLiteral = false
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      if (isBareKillProbe(n)) {
        const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
        probes.push(`${line}: ${n.getText(sf)}`)
      } else if (DISK_WRITERS.has(calleeName(n.expression))) {
        for (const a of n.arguments) {
          if (containsPidRecord(a)) writesPidLiteral = true
          identifiersIn(a, written)
        }
      }
    } else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      if (containsPidRecord(n.initializer)) pidVars.add(n.name.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  const persists = writesPidLiteral || [...pidVars].some(v => written.has(v))
  return persists ? probes : []
}

function violations(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of ctx.files('scripts')) {
    if (!SCRIPT_FILE.test(rel) || DECL_FILE.test(rel) || EXEMPT.has(rel)) continue
    const src = ctx.read(rel)
    const hits =
      src.includes('process.kill(') && src.includes('pid')
        ? bareProbesInPidWriter(ctx.sourceFile(rel))
        : []
    if (MIGRATION_PENDING.has(rel)) {
      if (hits.length === 0)
        out.push(
          `${rel}: holds no bare pid probe any more: drop it from MIGRATION_PENDING (shrink-only)`,
        )
      continue
    }
    for (const hit of hits)
      out.push(
        `${rel}:${hit} (this file persists a pid record: record owner: bootIdentity(pid) and judge it with ownerAlive)`,
      )
  }
  return out
}

export const invariant: RepoInvariant = {
  id: 'no-bare-pid-liveness',
  description:
    'a script that persists a pid record judges its liveness by the boot-safe owner identity, never a bare kill(pid, 0)',
  check: violations,
  fixtures: {
    clean: {
      'scripts/lib/holder.mts': `import { writeFileSync } from 'node:fs'
import { bootIdentity, ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
export function claim(file) {
  writeFileSync(file, JSON.stringify({ pid: process.pid, owner: bootIdentity(process.pid) }))
}
export function holderAlive(rec) {
  return ownerAlive(rec.pid, parseBootIdentity(rec.owner))
}
`,
      'scripts/lib/signal.mts': `export function stop(pid) {
  process.kill(pid, 'SIGTERM')
}
export function probe(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}
`,
      'scripts/lib/boot-safe-lock.mts': `import { writeFileSync } from 'node:fs'
export function write(file, pid) {
  writeFileSync(file, JSON.stringify({ pid }))
}
export function signalable(pid) {
  process.kill(pid, 0)
}
`,
    },
    violating: {
      'scripts/lib/holder.mts': `import { writeFileSync } from 'node:fs'
export function claim(file) {
  writeFileSync(file, JSON.stringify({ pid: process.pid }))
}
export function holderAlive(rec) {
  try {
    process.kill(rec.pid, 0)
    return true
  } catch (err) {
    return err.code === 'EPERM'
  }
}
`,
    },
  },
}

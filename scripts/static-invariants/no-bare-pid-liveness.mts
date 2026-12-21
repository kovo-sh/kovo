/**
 * A persisted pid is judged through its boot-safe owner identity, never a bare `kill(pid, 0)` (QA bug-hunt fdafcba4b,
 * recurring class): after a reboot or power cut the kernel recycles PIDs, so a lock / claim / ledger row whose holder
 * died keeps looking "alive" while an unrelated process carries its pid (a full sweep coalesced forever, parked
 * reservations never pruned, a dead dispatcher's park holding release slots). Records carry `owner: bootIdentity(pid)`
 * and liveness is `ownerAlive` / `sameOwner` (scripts/lib/boot-safe-lock.mts).
 *
 * Detector (parser-only, whole scripts/ tree), keyed on the liveness READ, never on how the record was written (a
 * local atomic-write helper hides any write-side shape): a `process.kill(<x>, 0)` probe whose target is a `pid`
 * property read off a record (`rec.pid`, `meta?.pid`, `entry['pid']`; `process.pid` is the caller itself) is a
 * violation, and so is a call of a same-file probe wrapper (`function pidAlive(pid) { process.kill(pid, 0) … }`, an
 * arrow bound to a const) with such a read in the probed parameter's slot (`pidAlive(meta.pid)`). The two primitives
 * that implement the probe are exempt: scripts/lib/boot-safe-lock.mts and scripts/lib/file-lock.mts
 * (`pidSignalable`). There are no other exceptions.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const EXEMPT: ReadonlySet<string> = new Set([
  'scripts/lib/boot-safe-lock.mts',
  'scripts/lib/file-lock.mts',
])
const SCRIPT_FILE = /\.(mjs|mts|js|ts)$/
const DECL_FILE = /\.d\.m?ts$/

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

/** `rec.pid` / `rec?.pid` / `rec['pid']`, wrappers peeled; `process.pid` (the caller itself) is no record read. */
function isRecordPidRead(e: ts.Expression | undefined): boolean {
  if (e === undefined) return false
  const n = unwrapExpression(e)
  const named =
    (ts.isPropertyAccessExpression(n) && n.name.text === 'pid') ||
    (ts.isElementAccessExpression(n) &&
      ts.isStringLiteralLike(n.argumentExpression) &&
      n.argumentExpression.text === 'pid')
  if (!named) return false
  const owner = unwrapExpression(n.expression)
  return !(ts.isIdentifier(owner) && owner.text === 'process')
}

type FunctionLike = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction

/** Index of the parameter `fn` hands to a bare `process.kill(<param>, 0)` probe, or -1. */
function probedParamIndex(fn: FunctionLike): number {
  const names = fn.parameters.map(p => (ts.isIdentifier(p.name) ? p.name.text : null))
  let index = -1
  const visit = (n: ts.Node): void => {
    if (index >= 0) return
    if (ts.isCallExpression(n) && isBareKillProbe(n)) {
      const target = unwrapExpression(n.arguments[0]!)
      if (ts.isIdentifier(target)) index = names.indexOf(target.text)
    }
    if (index < 0) ts.forEachChild(n, visit)
  }
  if (fn.body) visit(fn.body)
  return index
}

/** Same-file probe wrappers: function name -> index of the parameter it probes with `kill(<param>, 0)`. */
function probeWrappers(sf: ts.SourceFile): Map<string, number> {
  const out = new Map<string, number>()
  const note = (name: ts.Node | undefined, fn: FunctionLike): void => {
    if (!name || !ts.isIdentifier(name)) return
    const index = probedParamIndex(fn)
    if (index >= 0) out.set(name.text, index)
  }
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionDeclaration(n)) note(n.name, n)
    else if (ts.isVariableDeclaration(n) && n.initializer) {
      const init = unwrapExpression(n.initializer)
      if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) note(n.name, init)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** `line: text` of each bare liveness probe of a record's pid in `sf` (direct, or through a same-file wrapper). */
function recordPidProbes(sf: ts.SourceFile): string[] {
  const wrappers = probeWrappers(sf)
  const probes: string[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const callee = unwrapExpression(n.expression)
      const slot = ts.isIdentifier(callee) ? wrappers.get(callee.text) : undefined
      const hit =
        (isBareKillProbe(n) && isRecordPidRead(n.arguments[0])) ||
        (slot !== undefined && isRecordPidRead(n.arguments[slot]))
      if (hit) {
        const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
        probes.push(`${line}: ${n.getText(sf)}`)
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return probes
}

function violations(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of ctx.files('scripts')) {
    if (!SCRIPT_FILE.test(rel) || DECL_FILE.test(rel) || EXEMPT.has(rel)) continue
    const src = ctx.read(rel)
    const hits =
      src.includes('process.kill(') && src.includes('pid')
        ? recordPidProbes(ctx.sourceFile(rel))
        : []
    for (const hit of hits)
      out.push(
        `${rel}:${hit} (a persisted pid judged by a bare kill(pid, 0): record owner: bootIdentity(pid) and judge it with ownerAlive)`,
      )
  }
  return out
}

export const invariant: RepoInvariant = {
  id: 'no-bare-pid-liveness',
  description:
    'a pid read off a record is judged by its boot-safe owner identity (ownerAlive), never a bare kill(pid, 0)',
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
export function selfAlive() {
  return probe(process.pid)
}
export function childAlive(pid) {
  return probe(pid)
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
      'scripts/lib/run-meta.mts': `import { readFileSync, renameSync, writeFileSync } from 'node:fs'
function writeJsonAtomic(path, value) {
  writeFileSync(path + '.tmp', JSON.stringify(value))
  renameSync(path + '.tmp', path)
}
export function open(file) {
  writeJsonAtomic(file, { version: 1, pid: process.pid })
}
const pidAlive = pid => {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err.code === 'EPERM'
  }
}
export function runLive(file) {
  const meta = JSON.parse(readFileSync(file, 'utf8'))
  return pidAlive(meta.pid)
}
`,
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

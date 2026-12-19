/**
 * check-pool-lease-held — every pool lease a script picks is held for the life of its work (QA bug-hunt f25ef5ceb).
 *
 * A pool pick records a lease with its job kind's TTL; work that outlives the TTL without a renew loses its node to
 * another job (an expired lease is dead even with a live owner). The one way a script holds a lease for its work is
 * pool-lease-hold `holdLeaseForWork`. This parser-only check (`ts.createSourceFile`, no typecheck, no prose regex)
 * scans every `scripts/**` source file for:
 *   - lease acquisitions: a `transactPlacement(...)` / `pickWithLeases(...)` call, or a pool-scheduler argv array
 *     literal holding the string literals `'pick'` and `'--job'` (a `'--dry-run'` pick records no lease);
 *   - lease releases: a `releasePlacementLease(...)` call, or an argv array literal holding `'release'` and
 *     `'--lease-id'`.
 * Outside the reviewed allowlist (`ALLOWLIST`, shrink-only: an entry whose file no longer acquires or releases fails
 * as stale) it fails on:
 *   1. `unheld_acquire`: a file that acquires a lease but never calls `holdLeaseForWork`;
 *   2. `manual_release`: a release that is not part of a PoolLeaseHold `release` transport, i.e. not lexically
 *      inside the `release` property of an object literal that also declares `leaseId` and `jobKind`, nor inside a
 *      named function every reference of which is (transitively) inside such a property. A hand-rolled
 *      `finally { release }` is exactly the shape that let leases lapse mid-work.
 *
 *   node scripts/check-pool-lease-held.mts [--root <dir>] [--json]
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { extname, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'

const TAG = 'check-pool-lease-held'
const SCAN_DIR = 'scripts'
const SOURCE_EXTS: ReadonlySet<string> = new Set(['.mts', '.mjs', '.ts', '.js'])
const ACQUIRE_CALLS: ReadonlySet<string> = new Set(['transactPlacement', 'pickWithLeases'])
const RELEASE_CALL = 'releasePlacementLease'
const HOLD_CALL = 'holdLeaseForWork'
const HOLD_SHAPE_KEYS = ['leaseId', 'jobKind'] as const

/**
 * Reviewed exemptions (repo-relative path -> why the file's leases are not routed through `holdLeaseForWork`).
 * Shrink-only: route a file through pool-lease-hold and delete its entry; never add one without review.
 */
export const ALLOWLIST: ReadonlyMap<string, string> = new Map([
  [
    'scripts/pool-scheduler.mjs',
    'the `pick` / `release` / `renew` CLI primitive; callers hold the lease',
  ],
  [
    'scripts/pool-daemon.mjs',
    'the ledger daemon: clients renew via /heartbeat and release via /release',
  ],
  [
    'scripts/lib/pool-headroom.mjs',
    'the local-gate `pick` primitive (pickWithLeases); callers hold it',
  ],
  [
    'scripts/lib/agy-local-lease.mts',
    'own startLeaseHeartbeat (holdLease) until release in finally',
  ],
  [
    'scripts/lib/merge-batch-default-gate.mts',
    'own startLeaseHeartbeat on remote / held local picks',
  ],
  [
    'scripts/lib/merge-batch-landing.mts',
    'own startLeaseHeartbeat around runRemoteJob, released in finally',
  ],
  ['scripts/lib/merge-gate-local-lease.mts', 'own startLeaseHeartbeat on the forced local lease'],
  [
    'scripts/lib/pool-lease-rehome.mts',
    'forceLocalLease helper: both callers heartbeat the returned lease',
  ],
  [
    'scripts/lib/run-batch-leases.mjs',
    'own setInterval heartbeat (renewPlacementLease) per tracked lease',
  ],
  ['scripts/lib/warm-farm-placement.mjs', 'own startLeaseRenewal heartbeat per warm-farm slot'],
  ['scripts/lib/remote-sharded-gate.mts', 'own startLeaseHeartbeat per shard / pool tip run'],
  [
    'scripts/lib/kovo-dispatch-helpers.mjs',
    'post-job cooldown marker: its TTL IS the intended window',
  ],
])

export type ViolationKind = 'unheld_acquire' | 'manual_release' | 'stale_allowlist'
export interface LeaseHeldViolation {
  readonly kind: ViolationKind
  readonly file: string
  readonly line: number
  readonly detail: string
}
export interface FileScan {
  readonly acquires: readonly number[]
  readonly releases: readonly number[]
  readonly violations: readonly LeaseHeldViolation[]
}

function calleeName(call: ts.CallExpression): string | null {
  const e = call.expression
  if (ts.isIdentifier(e)) return e.text
  if (ts.isPropertyAccessExpression(e)) return e.name.text
  return null
}

function stringElements(arr: ts.ArrayLiteralExpression): ReadonlySet<string> {
  const out = new Set<string>()
  for (const el of arr.elements) if (ts.isStringLiteralLike(el)) out.add(el.text)
  return out
}

function propertyName(p: ts.ObjectLiteralElementLike): string | null {
  if (p.name === undefined) return null
  if (ts.isIdentifier(p.name) || ts.isStringLiteralLike(p.name)) return p.name.text
  return null
}

/** `node` is the `release` property of an object literal shaped like a PoolLeaseHold. */
function isHoldReleaseProperty(node: ts.Node): boolean {
  if (!ts.isPropertyAssignment(node) && !ts.isMethodDeclaration(node)) return false
  if (propertyName(node) !== 'release' || !ts.isObjectLiteralExpression(node.parent)) return false
  const keys = new Set(node.parent.properties.map(propertyName))
  return HOLD_SHAPE_KEYS.every(k => keys.has(k))
}

/** The declared name of a function-like node (`function f`, `const f = () =>`), else null. */
function functionName(node: ts.Node): string | null {
  if (ts.isFunctionDeclaration(node)) return node.name?.text ?? null
  if ((ts.isArrowFunction(node) || ts.isFunctionExpression(node)) && node.parent) {
    const v = node.parent
    if (ts.isVariableDeclaration(v) && ts.isIdentifier(v.name)) return v.name.text
  }
  return null
}

const isFunctionLike = (n: ts.Node): boolean =>
  ts.isFunctionDeclaration(n) || ts.isArrowFunction(n) || ts.isFunctionExpression(n)

function identifierRefs(sf: ts.SourceFile, name: string): ts.Identifier[] {
  const refs: ts.Identifier[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) && n.text === name) {
      const p = n.parent
      const declares = (ts.isFunctionDeclaration(p) || ts.isVariableDeclaration(p)) && p.name === n
      const member = ts.isPropertyAccessExpression(p) && p.name === n
      if (!declares && !member && !(ts.isPropertyAssignment(p) && p.name === n)) refs.push(n)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return refs
}

/**
 * `node` runs only as part of a PoolLeaseHold `release` transport: inside one, or inside a named function whose
 * every reference is (transitively) inside one. An unreferenced or top-level-reachable release is manual.
 */
function insideHoldRelease(node: ts.Node, sf: ts.SourceFile, seen: Set<string>): boolean {
  for (let n: ts.Node | undefined = node; n !== undefined && n !== sf; n = n.parent) {
    if (isHoldReleaseProperty(n)) return true
    if (!isFunctionLike(n)) continue
    const name = functionName(n)
    if (name === null) continue
    if (seen.has(name)) return true // a recursive cycle adds no new caller
    const refs = identifierRefs(sf, name)
    const next = new Set(seen).add(name)
    return refs.length > 0 && refs.every(r => insideHoldRelease(r, sf, next))
  }
  return false
}

function scriptKind(rel: string): ts.ScriptKind {
  const ext = extname(rel)
  return ext === '.mjs' || ext === '.js' ? ts.ScriptKind.JS : ts.ScriptKind.TS
}

/** Lease acquisitions, releases, and (when `rel` is not allowlisted) violations in one source file. */
export function scanSource(rel: string, text: string): FileScan {
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, scriptKind(rel))
  const lineOf = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const acquires: number[] = []
  const releases: ts.Node[] = []
  let holds = false
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const name = calleeName(n)
      if (name !== null && ACQUIRE_CALLS.has(name)) acquires.push(lineOf(n))
      if (name === RELEASE_CALL) releases.push(n)
      if (name === HOLD_CALL) holds = true
    }
    if (ts.isArrayLiteralExpression(n)) {
      const s = stringElements(n)
      if (s.has('pick') && s.has('--job') && !s.has('--dry-run')) acquires.push(lineOf(n))
      if (s.has('release') && s.has('--lease-id')) releases.push(n)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  const violations: LeaseHeldViolation[] = []
  if (!ALLOWLIST.has(rel)) {
    if (acquires.length > 0 && !holds)
      violations.push({
        kind: 'unheld_acquire',
        file: rel,
        line: acquires[0]!,
        detail: `acquires a pool lease but never hands it to ${HOLD_CALL} (pool-lease-hold)`,
      })
    for (const r of releases)
      if (!insideHoldRelease(r, sf, new Set()))
        violations.push({
          kind: 'manual_release',
          file: rel,
          line: lineOf(r),
          detail: 'releases a pool lease outside a PoolLeaseHold `release` transport',
        })
  }
  return { acquires, releases: releases.map(lineOf), violations }
}

function listSources(root: string): string[] {
  const out: string[] = []
  const walk = (dir: string): void => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      if (e.name === 'node_modules' || e.name.startsWith('.')) continue
      const abs = join(dir, e.name)
      if (e.isDirectory()) walk(abs)
      else if (SOURCE_EXTS.has(extname(e.name)) && !e.name.endsWith('.d.mts'))
        out.push(relative(root, abs).split('\\').join('/'))
    }
  }
  const scan = join(root, SCAN_DIR)
  if (existsSync(scan)) walk(scan)
  return out.sort()
}

/** Every violation under `root`'s scripts/, plus allowlist entries whose file no longer acquires or releases. */
export function runCheck(root: string): readonly LeaseHeldViolation[] {
  const violations: LeaseHeldViolation[] = []
  const active = new Set<string>()
  for (const rel of listSources(root)) {
    const scan = scanSource(rel, readFileSync(join(root, rel), 'utf8'))
    if (scan.acquires.length + scan.releases.length > 0) active.add(rel)
    violations.push(...scan.violations)
  }
  for (const rel of ALLOWLIST.keys())
    if (!active.has(rel))
      violations.push({
        kind: 'stale_allowlist',
        file: rel,
        line: 0,
        detail: 'allowlisted but no longer acquires or releases a pool lease: delete the entry',
      })
  return violations
}

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  const i = argv.indexOf('--root')
  const root = resolve(i >= 0 ? argv[i + 1]! : fileURLToPath(new URL('..', import.meta.url)))
  const violations = runCheck(root)
  if (argv.includes('--json')) process.stdout.write(`${JSON.stringify({ violations })}\n`)
  for (const v of violations)
    process.stderr.write(`${TAG}: ${v.kind} ${v.file}:${v.line} ${v.detail}\n`)
  if (violations.length === 0) process.stdout.write(`${TAG}: PASS\n`)
  return violations.length === 0 ? 0 : 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main(process.argv.slice(2))

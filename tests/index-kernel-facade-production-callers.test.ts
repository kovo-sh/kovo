/**
 * pmr-aa8b87870580: a `createKernel()` facade binding is a production entry point only when a production module
 * outside `src/server/kernel/` calls it. A binding that has no caller is hollow wiring. It also hides the primitives
 * behind it from `check-unwired`: a live `kernel/index.ts` import counts as wiring, so this guard fails a NEW
 * binding that has no production member-access caller.
 * `UNCALLED_BASELINE` holds the bindings that already had no caller. It can only shrink: a baselined binding that
 * gains a caller must leave the baseline.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, sep } from 'node:path'
import { test } from 'node:test'
import ts from 'typescript-v6'
import { createKernel } from '../src/server/kernel/index.ts'

const ROOT = join(import.meta.dirname, '..')
const KERNEL_DIR = join('src', 'server', 'kernel') + sep
const PROD_SOURCE = /\.(?:m?ts|tsx)$/
const TEST_SOURCE = /\.test\.(?:m?ts|tsx)$/

const UNCALLED_BASELINE: ReadonlySet<string> = new Set([
  'classifyTerminalEffect',
  'evaluateScaCorroboratedCve',
  // Its only facade caller was the deleted xff_ratelimit_bypass projector; `terminal-oracle-registry.ts` calls the
  // oracle module directly. Leaves with the facade binding itself (a kernel edit).
  'evaluateXffRateLimitBypass',
  'listTerminalOracleClasses',
  'resolveTerminalOracle',
])

function productionSources(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(join(ROOT, dir), { withFileTypes: true })) {
    const rel = join(dir, entry.name)
    if (entry.name === 'node_modules' || entry.isSymbolicLink()) continue
    if (entry.isDirectory()) out.push(...productionSources(rel))
    else if (
      PROD_SOURCE.test(entry.name) &&
      !TEST_SOURCE.test(entry.name) &&
      !rel.startsWith(KERNEL_DIR)
    )
      out.push(rel)
  }
  return out
}

/** Facade binding name -> production files that read it as a member (`x.name`) or destructure it (`{ name }`). */
function memberCallers(bindings: readonly string[]): Map<string, Set<string>> {
  const callers = new Map(bindings.map(b => [b, new Set<string>()]))
  for (const rel of [...productionSources('src'), ...productionSources('worker')]) {
    const text = readFileSync(join(ROOT, rel), 'utf8')
    if (!bindings.some(b => text.includes(b))) continue
    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)
    const visit = (n: ts.Node): void => {
      const name = ts.isPropertyAccessExpression(n)
        ? n.name.text
        : ts.isBindingElement(n)
          ? (n.propertyName ?? n.name).getText(sf)
          : null
      if (name !== null) callers.get(name)?.add(rel)
      ts.forEachChild(n, visit)
    }
    visit(sf)
  }
  return callers
}

test('every createKernel() facade binding outside the frozen baseline has a production caller', () => {
  const bindings = Object.entries(createKernel())
    .filter(([, v]) => typeof v === 'function')
    .map(([k]) => k)
  const callers = memberCallers(bindings)
  const orphans = bindings.filter(b => callers.get(b)?.size === 0 && !UNCALLED_BASELINE.has(b))
  assert.deepEqual(
    orphans,
    [],
    `facade bindings without a production caller: ${orphans.join(', ')}`,
  )
  const stale = [...UNCALLED_BASELINE].filter(
    b => !bindings.includes(b) || (callers.get(b)?.size ?? 0) > 0,
  )
  assert.deepEqual(
    stale,
    [],
    `prune these from UNCALLED_BASELINE (wired or removed): ${stale.join(', ')}`,
  )
})

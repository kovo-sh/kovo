/**
 * The ONE resolver for `check-kis-flips`' default input: the most recently modified `~/runs/org-bench/*-canary*`
 * directory, or `null` when none exists. `check-kis-flips` fails closed (exit 2) on `null`; the golden-arch
 * scorecard reads `null` as "no KIS data" for its mission tenet instead of blanking the whole tenet.
 */
import { lstatSync, readdirSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

const CANARY_DIR_RE = /-canary/

export function latestCanaryRunsDir(
  benchRoot = join(homedir(), 'runs', 'org-bench'),
): string | null {
  if (!lstatSync(benchRoot, { throwIfNoEntry: false })?.isDirectory()) return null
  const dirs = readdirSync(benchRoot, { withFileTypes: true })
    .filter(e => e.isDirectory() && CANARY_DIR_RE.test(e.name))
    .map(e => join(benchRoot, e.name))
    .map(p => ({ p, m: statSync(p).mtimeMs }))
    .sort((a, b) => b.m - a.m || a.p.localeCompare(b.p))
  return dirs[0]?.p ?? null
}

/**
 * NO-SCRIPT-BLOAT (b): structural, load-independent per-check guards for `scripts/run-static-checks.ts`.
 *
 *   - Spawn meter. Every `node:child_process` launcher (`spawn`, `spawnSync`, `exec`, `execSync`, `execFile`,
 *     `execFileSync`, `fork`) is wrapped once on the shared builtin module and the ESM named-export bindings are
 *     re-synced (`syncBuiltinESMExports`), so a check's live `import { spawnSync } from 'node:child_process'` binding
 *     counts too. The runner reads the count per in-process check: a pure AST check spawns 0 processes; a git-diff
 *     check spawns a small constant, never one process per commit or per file. The count is a fact of the code path,
 *     never of machine load, so the guard is deterministic where a wall-clock threshold would flake.
 *   - Parse-key divergence. Two checks that parse the same file with different `setParentNodes` /
 *     `jsDocParsingMode` / target / script kind miss the shared parse cache (a second full parse); the monitor
 *     names the checks that diverged from the options the file was first parsed with.
 */
import { createRequire, syncBuiltinESMExports } from 'node:module'
import { resolve } from 'node:path'
import type ts from 'typescript-v6'
import { inferScriptKind, type CreateSourceFile } from './static-typescript-hook.mts'

/**
 * Operator-approved (`NO-SCRIPT-BLOAT: a + b`) structural bound on child processes one static check may launch: a
 * git-diff check resolves its base and reads one diff (a handful of `git` calls); anything above it scales with
 * commits or files and must batch into one call instead.
 */
const STATIC_CHECK_SPAWN_CEILING = 4

/**
 * Shrink-only (entry ceiling in `scripts/check-zero-contention-registries.ts`): registered checks that spawn per
 * commit or per file on main today (measured with this meter). They still report their count; an entry leaves when
 * the check batches its calls (one `git log` / `git cat-file --batch` / one `oxfmt` over every file). Measure every
 * scope mode's registry (`full`, `scripts-only`, `docs-only`): `check-kernel-review.ts` only registers outside `full`.
 */
const SPAWN_CEILING_DEBT: readonly string[] = [
  'scripts/check-contract-change.ts',
  'scripts/check-kernel-review.ts',
  'scripts/check-layer-boundaries.ts',
  'scripts/check-no-oss-vuln-leaks.mts',
  'scripts/check-oxfmt-changed.mjs',
  'scripts/check-quirk-ratchet.ts',
  'scripts/check-test-signal.ts',
  'scripts/check-verdict-flip.ts',
  'scripts/check-zero-contention-registries.ts',
]

const LAUNCHERS = [
  'spawn',
  'spawnSync',
  'exec',
  'execSync',
  'execFile',
  'execFileSync',
  'fork',
] as const

export interface SpawnMeter {
  /** Child processes launched since the previous `take()` (the counter resets). */
  take(): number
}

const METER_KEY = Symbol.for('kovo.run-static-checks.spawn-meter')

/** Wrap every child-process launcher once per process (idempotent: a second install shares the first counter). */
export function installSpawnMeter(): SpawnMeter {
  const g = globalThis as Record<symbol, unknown>
  const existing = g[METER_KEY] as SpawnMeter | undefined
  if (existing) return existing
  const cp = createRequire(import.meta.url)('node:child_process') as Record<
    (typeof LAUNCHERS)[number],
    (...args: unknown[]) => unknown
  >
  let count = 0
  for (const name of LAUNCHERS) {
    const real = cp[name]
    cp[name] = function metered(this: unknown, ...args: unknown[]): unknown {
      count += 1
      return real.apply(this, args)
    }
  }
  syncBuiltinESMExports()
  const meter: SpawnMeter = {
    take() {
      const n = count
      count = 0
      return n
    },
  }
  g[METER_KEY] = meter
  return meter
}

/** A check's spawn verdict: `null` when within the ceiling, else the failure note appended to its output. */
export function spawnCeilingBreach(script: string, spawns: number): string | null {
  if (spawns <= STATIC_CHECK_SPAWN_CEILING || SPAWN_CEILING_DEBT.includes(script)) return null
  return (
    `\nrun-static-checks: SPAWN-CEILING ${script} launched ${spawns} child processes ` +
    `(structural ceiling ${STATIC_CHECK_SPAWN_CEILING}: 0 for a pure AST check, a small constant for a git-diff ` +
    `check); batch per-commit / per-file git, oxfmt or node calls into one call, or read the shared ctx\n`
  )
}

export interface ParseKeyDivergence {
  readonly check: string
  readonly file: string
  /** The parse key of the file's first request and of the diverging one. */
  readonly first: string
  readonly now: string
}

/**
 * Wrap the shared `createSourceFile` so every request records its parse key; a later request for the same file with
 * another key (target, `jsDocParsingMode`, script kind), or one that wants parent pointers the first parse lacked, is
 * a shared-cache miss attributed to the check running at that moment (`setCheck`).
 */
export function createParseKeyMonitor(
  inner: CreateSourceFile,
  cwd: string,
): {
  createSourceFile: CreateSourceFile
  setCheck(label: string): void
  divergences(): readonly ParseKeyDivergence[]
} {
  const firstKey = new Map<string, { readonly key: string; readonly parents: boolean }>()
  const out: ParseKeyDivergence[] = []
  const reported = new Set<string>()
  let check = ''
  const createSourceFile = ((
    fileName: string,
    text: string,
    target: ts.ScriptTarget | ts.CreateSourceFileOptions,
    parents?: boolean,
    kind?: ts.ScriptKind,
  ) => {
    const o = typeof target === 'number' ? { languageVersion: target } : target
    const key =
      `target=${o.languageVersion} jsDoc=${o.jsDocParsingMode ?? 'default'} ` +
      `kind=${inferScriptKind(fileName, kind)}`
    const wantParents = parents === true
    const file = resolve(cwd, fileName)
    const first = firstKey.get(file)
    if (first === undefined) firstKey.set(file, { key, parents: wantParents })
    else if (
      (first.key !== key || (wantParents && !first.parents)) &&
      !reported.has(`${check}\0${file}`)
    ) {
      reported.add(`${check}\0${file}`)
      const show = (k: string, p: boolean): string => `${k} parents=${p}`
      out.push({ check, file, first: show(first.key, first.parents), now: show(key, wantParents) })
    }
    return inner(fileName, text, target, parents, kind)
  }) as CreateSourceFile
  return {
    createSourceFile,
    setCheck: label => {
      check = label
    },
    divergences: () => out,
  }
}

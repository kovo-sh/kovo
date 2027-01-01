/**
 * flash-dx-eval discovery (`scripts/flash-dx-eval.mts`):
 *   - `discoverDecisionPoints`: one decision point is ONE file, `<dir>/<id>.mts`, exporting `scenario`; there is no hub to
 *     edit. A malformed export, or an id that is not its file's name (so no two files share one), throws at load;
 *   - `modelFacingFiles`: the repo paths whose change can alter an eval, for `--if-changed`.
 */
import { execFileSync } from 'node:child_process'
import { readdirSync } from 'node:fs'
import { join, relative } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  type CustomGrader,
  DECISION_POLARITIES,
  DECISION_ROLES,
  type DecisionPolarity,
  type DecisionRole,
  isRecord,
  SpecError,
} from './flash-dx-eval-spec.mts'
import { extractResolvedImports, loadResolverConfig, toPosix } from './ts-imports.ts'

/** A decision point as its file writes it: the raw spec scenario (`parseSpec` validates it) and its own grader. */
export interface DecisionPoint {
  readonly id: string
  readonly role: DecisionRole
  readonly polarity: DecisionPolarity
  /** The system prompt, when the scenario and not its role's arm decides it. */
  readonly systemPrompt?: string
  readonly prompt: string
  /** Raw `CheckSpec`s (`[]`: `grade` alone decides). */
  readonly checks: readonly object[]
  readonly grade: CustomGrader
}

const isDecisionPoint = (v: unknown): v is DecisionPoint =>
  isRecord(v) &&
  typeof v.id === 'string' &&
  DECISION_ROLES.some(r => r === v.role) &&
  DECISION_POLARITIES.some(p => p === v.polarity) &&
  typeof v.prompt === 'string' &&
  Array.isArray(v.checks) &&
  typeof v.grade === 'function'

/** Every decision point under `dir`, by file name, with the module paths it came from. */
export async function discoverDecisionPoints(
  dir: string,
): Promise<{ readonly points: readonly DecisionPoint[]; readonly modules: readonly string[] }> {
  const names = readdirSync(dir)
    .filter(n => n.endsWith('.mts'))
    .sort()
  if (names.length === 0) throw new SpecError([`${dir}: no decision points`])
  const modules = names.map(n => join(dir, n))
  const points = await Promise.all(
    modules.map(async (file, i) => {
      const { scenario } = (await import(pathToFileURL(file).href)) as { scenario?: unknown }
      if (!isDecisionPoint(scenario))
        throw new SpecError([
          `${file}: \`scenario\` is not a { id, role, polarity, prompt, checks, grade } decision point`,
        ])
      if (`${scenario.id}.mts` !== names[i])
        throw new SpecError([`${file}: id ${JSON.stringify(scenario.id)} is not the file name`])
      return scenario
    }),
  )
  return { points, modules }
}

/**
 * The transitive static import closure (`ts-imports.ts`: static/dynamic `import`, `export … from`, `require`) of
 * `entries`, plus each of `dirs` as a `<dir>/` prefix, all repo-relative. An unresolvable local specifier throws: an
 * incomplete closure must never read as "nothing changed".
 */
export function modelFacingFiles(
  root: string,
  entries: readonly string[],
  dirs: readonly string[],
): ReadonlySet<string> {
  const config = loadResolverConfig(root)
  const rel = (abs: string): string => toPosix(relative(root, abs))
  const queue = entries.map(rel)
  const seen = new Set<string>()
  for (let file = queue.pop(); file !== undefined; file = queue.pop()) {
    if (seen.has(file)) continue
    seen.add(file)
    if (!/\.[cm]?[jt]sx?$/.test(file)) continue // .json specs / assets are leaves
    for (const edge of extractResolvedImports(file, config)) {
      if (edge.resolved !== null) queue.push(edge.resolved)
      else if (edge.isLocal)
        throw new SpecError([
          `--if-changed: ${file} imports unresolvable ${edge.specifier} (closure incomplete)`,
        ])
    }
  }
  return new Set([...seen, ...dirs.map(d => `${rel(d)}/`)])
}

/**
 * `git diff --name-only <base>...HEAD` in `cwd` under `env`;
 * a git failure throws (an unknown base never reads as unchanged).
 */
export function changedPathsSince(
  base: string,
  { cwd, env }: { readonly cwd: string; readonly env: NodeJS.ProcessEnv },
): string[] {
  let out: string
  try {
    out = execFileSync('git', ['diff', '--name-only', `${base}...HEAD`, '--'], {
      cwd,
      env,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
  } catch (err) {
    const stderr = (err as { stderr?: unknown }).stderr
    const why = typeof stderr === 'string' && stderr.trim() !== '' ? stderr.trim() : String(err)
    throw new SpecError([`--if-changed ${base}: git diff failed: ${why}`])
  }
  return out.split('\n').filter(l => l !== '')
}

/** The changed paths (git `--name-only` output) inside the spec's model-facing files and directories. */
export function modelFacingChanges(
  changed: readonly string[],
  closure: ReadonlySet<string>,
): string[] {
  const dirs = [...closure].filter(f => f.endsWith('/'))
  return changed.filter(path => closure.has(path) || dirs.some(d => path.startsWith(d)))
}

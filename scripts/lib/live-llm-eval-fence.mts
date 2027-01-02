/**
 * The live-LLM merge-gate fence (DJ-5 S4), shared by the static invariant
 * (scripts/static-invariants/no-live-llm-in-merge-gate.mts) and the Deliverable Check `exit_commands` lint
 * (cutover-manifest-check.mts `findDuplicateGateExitCommands`). No script is listed here:
 *  - a script is live-capable when its runtime import closure loads a live provider module (`isLiveProvider`);
 *  - a live-capable script may run in a merge gate only with the `$0` arguments its own header declares:
 *
 *      @merge-gate-offline-argv --mode smoke     these flags (a repeated flag keeps its LAST value, as the CLIs read it)
 *      @merge-gate-offline-argv default          any arguments
 *
 *    `--live` is refused whatever it declares, and without a declaration every invocation is refused (fail closed);
 *  - everything else (targeted tests, offline scripts) is not this fence's business.
 */
import { existsSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'

const LIVE_PROVIDERS: ReadonlySet<string> = new Set([
  'scripts/lib/open-live-eval-provider.mts',
  'src/server/runtime/llm/provider.ts',
])
/** Is repo file `rel` a module that opens a live model provider? */
export const isLiveProvider = (rel: string): boolean => LIVE_PROVIDERS.has(rel)

/** The tree an argv's scripts are read from. */
export interface LiveEvalTree {
  exists(rel: string): boolean
  read(rel: string): string
  /** Does the runtime import closure of `rel` load a live provider? */
  reachesProvider(rel: string): boolean
}

const SCRIPTS = 'scripts/'
const SCRIPT_RE = /\.[cm]?[jt]s$/
const OFFLINE_ARGV_RE = /^ \* @merge-gate-offline-argv (.+)$/m
const ANY_ARGV = 'default'
const LIVE = '--live'

/** The file under `scripts/` an argv word runs, however its path is spelled (`null`: none). */
function scriptOf(word: string, tree: LiveEvalTree): string | null {
  if (!SCRIPT_RE.test(word)) return null
  const at = word.lastIndexOf(SCRIPTS)
  const rel = at < 0 ? SCRIPTS + word.slice(word.lastIndexOf('/') + 1) : word.slice(at)
  return tree.exists(rel) ? rel : null
}

/** The live-capable script an argv word runs (`null`: none). */
export function liveScriptOf(word: string, tree: LiveEvalTree): string | null {
  const rel = scriptOf(word, tree)
  return rel !== null && tree.reachesProvider(rel) ? rel : null
}

/** The value `flag` ends up with: every `flag` consumes the next token, and the LAST one wins. */
function lastValueOf(args: readonly string[], flag: string): string | undefined {
  let value: string | undefined
  for (let i = 0; i < args.length; i += 1) if (args[i] === flag) value = args[++i]
  return value
}

/** Why live-capable script `rel` run with `args` may spend a live call (`null`: it declares them `$0`). */
function liveInvocationWhy(
  rel: string,
  args: readonly string[],
  tree: LiveEvalTree,
): string | null {
  const declared = OFFLINE_ARGV_RE.exec(tree.read(rel))?.[1]?.trim()
  if (declared === undefined)
    return `runs live-LLM ${rel} (its header declares no $0 @merge-gate-offline-argv: never in a merge gate)`
  if (args.includes(LIVE)) return `runs live-LLM ${rel} ${LIVE} (never $0 in a merge gate)`
  if (declared === ANY_ARGV) return null
  const only = `(only ${declared} is $0 in a merge gate)`
  const words = declared.split(/\s+/)
  for (const [i, flag] of words.entries()) {
    if (!flag.startsWith('--')) continue
    const want = words[i + 1]
    if (want === undefined || want.startsWith('--')) {
      if (!args.includes(flag)) return `runs live-LLM ${rel} without ${flag} ${only}`
      continue
    }
    const value = lastValueOf(args, flag)
    if (value !== want) return `runs ${rel} ${flag} ${value ?? '<missing>'} ${only}`
  }
  return null
}

/** This checkout. The closure loads the TypeScript parser, which only a caller that names a script pays for. */
let checkout: LiveEvalTree | null = null
function checkoutTree(): LiveEvalTree {
  if (checkout !== null) return checkout
  const root = join(import.meta.dirname, '..', '..')
  const load = (): { reaches(rel: string): boolean } => {
    const lib = createRequire(import.meta.url)(
      './runtime-import-closure.mts',
    ) as typeof import('./runtime-import-closure.mts')
    return lib.runtimeClosure(lib.diskModuleView(root), isLiveProvider)
  }
  let closure: ReturnType<typeof load> | null = null
  checkout = {
    exists: rel => existsSync(join(root, rel)),
    read: rel => readFileSync(join(root, rel), 'utf8'),
    reachesProvider: rel => (closure ??= load()).reaches(rel),
  }
  return checkout
}

/**
 * The fence's refusal of one argv (`null`: no live-LLM eval). Every live-capable script opens its own invocation that
 * runs to the next one, so a second `flash-gauntlet.mts --mode live` never hides behind an earlier `--mode smoke`.
 */
export function liveLlmEvalWhy(
  argv: readonly string[],
  tree: LiveEvalTree = checkoutTree(),
): string | null {
  const starts = argv.flatMap((word, at) => {
    const rel = liveScriptOf(word, tree)
    return rel === null ? [] : [{ rel, at }]
  })
  for (const [k, { rel, at }] of starts.entries()) {
    const why = liveInvocationWhy(rel, argv.slice(at + 1, starts[k + 1]?.at), tree)
    if (why !== null) return why
  }
  return null
}

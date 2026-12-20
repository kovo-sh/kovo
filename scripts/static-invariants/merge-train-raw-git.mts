/**
 * Every guarded merge-infra module (scripts/lib/merge-train-*, post-merge-p0-*, ratchet-base-compare*,
 * kernel-review-repro-gate* as `.mts` / `.ts`) runs git only through scripts/lib/merge-infra-git.mts (`trainGit`,
 * `gitVerdict`, `gitOut`, `gitStepFault`, `blobAt`): a typed `exited | fault` run where only the exit codes git
 * documents as a verdict for that command are read as one. A raw `spawnSync('git', …)` / `execFileSync('git', …)` /
 * `spawn('git', …)` in a merge-train module is the bug class of four QA bug hunts in a row: any non-zero exit (missing
 * object, ENOBUFS, stale index.lock, a killed child) read as a conflict / violation / "base lacks the file" / "not an
 * ancestor" verdict; the same class recurred in the ratchet base read, the P0-stall progress read and the kernel-review base
 * tree. AST check on string-literal `'git'`.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const LIB = 'scripts/lib'
/** Guarded module-name prefixes under scripts/lib (each auto-discovers its family, so a new module is covered). */
const PREFIXES: readonly string[] = [
  'merge-train-',
  'post-merge-p0-',
  'ratchet-base-compare',
  'kernel-review-repro-gate',
]
const EXTS: readonly string[] = ['.mts', '.ts']

/** Every guarded module: scripts/lib/<prefix>*.{mts,ts} (auto-discovered, so a new module is covered on creation). */
const guarded = (ctx: { exists(rel: string): boolean; list(dirRel: string): readonly string[] }) =>
  ctx.exists(LIB)
    ? ctx
        .list(LIB)
        .filter(name => PREFIXES.some(p => name.startsWith(p)) && EXTS.some(e => name.endsWith(e)))
        .map(name => `${LIB}/${name}`)
    : []

const CLEAN_FILE = `${LIB}/merge-train-plans-append.mts`
const VIOLATING_FILE = `${LIB}/merge-train-sibling-rebase.mts`

const SPAWNERS: ReadonlySet<string> = new Set([
  'spawnSync',
  'spawn',
  'execFileSync',
  'execFile',
  'execSync',
  'exec',
])

const calleeName = (call: ts.CallExpression): string | null => {
  const callee = call.expression
  if (ts.isIdentifier(callee)) return callee.text
  if (ts.isPropertyAccessExpression(callee)) return callee.name.text
  return null
}

const isRawGit = (call: ts.CallExpression): string | null => {
  const name = calleeName(call)
  const first = call.arguments[0]
  if (name === null || !SPAWNERS.has(name) || first === undefined) return null
  const lit = ts.isStringLiteral(first) || ts.isNoSubstitutionTemplateLiteral(first)
  return lit && first.text === 'git' ? name : null
}

const CLEAN = [
  "import { spawnSync } from 'node:child_process'",
  "import { gitStepFault, trainGit } from './merge-infra-git.mts'",
  'export function stage(wt, path, env) {',
  "  return gitStepFault(trainGit(wt, ['add', '--', path], env), 'git add')",
  '}',
  'export function tool(cmd, cwd) {',
  "  return spawnSync(cmd[0], cmd.slice(1), { cwd, encoding: 'utf8' })",
  '}',
  '',
].join('\n')

const VIOLATING = [
  "import { spawnSync } from 'node:child_process'",
  'export function stageText(wt, stage, path) {',
  "  const r = spawnSync('git', ['show', `:${stage}:${path}`], { cwd: wt, encoding: 'utf8' })",
  "  if (r.status !== 0) throw new Error('stage unavailable')",
  '  return r.stdout',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'merge-train-raw-git',
  description:
    'scripts/lib/{merge-train-,post-merge-p0-,ratchet-base-compare,kernel-review-repro-gate}* run git only through scripts/lib/merge-infra-git.mts (no raw spawnSync / execFileSync / spawn of git)',
  check(ctx) {
    const out: string[] = []
    for (const file of guarded(ctx)) {
      const sf = ctx.sourceFile(file)
      const visit = (node: ts.Node): void => {
        if (ts.isCallExpression(node)) {
          const name = isRawGit(node)
          if (name !== null) {
            const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
            out.push(
              `${file}:${line}: raw \`${name}('git', …)\`; run git through scripts/lib/merge-infra-git.mts ` +
                '(trainGit / gitVerdict / gitOut / gitStepFault / blobAt) so a git fault is never read as a verdict',
            )
          }
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: { [CLEAN_FILE]: CLEAN },
    violating: { [CLEAN_FILE]: CLEAN, [VIOLATING_FILE]: VIOLATING },
  },
}

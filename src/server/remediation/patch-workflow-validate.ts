/**
 * Patch validation (Gate 1): static post-patch AST/syntax checks and patch applicability against an
 * isolated copy of the repository.
 *
 * Split from `patch-workflow.ts` (Council 15); public symbols are re-exported unchanged by the facade.
 */
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { extname, join } from 'node:path'
import { runtimeConfigEnv } from '../core/config/index.ts'
import { resolveKovoPaths } from '../core/config/kovo-paths.ts'
import { applyUnifiedDiffToDirectory } from '../lab-runner.ts'
import { resolveKovoTmpDir } from '../runtime/lab/lab-runner-repo-sandbox.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import { assertNever } from '../run-status.ts'
import { parseUnifiedDiff } from '../unified-diff.ts'
import { execInPatchedRepo, type RegistryPolicy, type RepoExecResult } from './repo-exec.ts'
import { REPO_EXEC_PREINSTALLED_DEP_DIRS } from './repo-exec-policy.ts'
import { isSensitiveRepoRelativePath } from '../safety-primitives.ts'
import {
  copyRepoTreeWithoutSymlinks,
  isFixAfterInChangedHunks,
  normalizeRepoRelPath,
  safeReadRepoFile,
} from './patch-workflow-git.ts'
import type {
  PatchApplicabilityResult,
  PatchCodeLocation,
  PatchSyntaxCheckResult,
} from './patch-workflow-types.ts'

const requireFromHere = createRequire(import.meta.url)
let cachedTsMod: typeof import('typescript') | null | undefined

function loadTypeScriptSync(): typeof import('typescript') | null {
  if (cachedTsMod !== undefined) return cachedTsMod
  try {
    const loaded = requireFromHere('typescript') as typeof import('typescript') & {
      default?: typeof import('typescript')
    }
    cachedTsMod = loaded.default ?? loaded
  } catch {
    cachedTsMod = null
  }
  return cachedTsMod
}

function checkTsSyntaxSync(
  tsMod: typeof import('typescript'),
  fileName: string,
  source: string,
): string | null {
  const res = tsMod.transpileModule(source, {
    fileName,
    reportDiagnostics: true,
    compilerOptions: {
      allowJs: true,
      jsx: tsMod.JsxEmit.Preserve,
      target: tsMod.ScriptTarget.ESNext,
      module: tsMod.ModuleKind.ESNext,
    },
  })
  const errs = (res.diagnostics ?? []).filter(d => d.category === tsMod.DiagnosticCategory.Error)
  return errs.length > 0
    ? errs.map(d => tsMod.flattenDiagnosticMessageText(d.messageText, '\n')).join('; ')
    : null
}

/**
 * A full git conflict hunk (`<<<<<<<` opener, `=======` separator, `>>>>>>>` closer, in order). Structural, so a lone
 * markdown/reST `=======` underline never trips it.
 */
const CONFLICT_HUNK_RE = /^<{7}(?:[ \t][^\n]*)?\r?\n[\s\S]*?^={7}\r?\n[\s\S]*?^>{7}(?:[ \t]|\r?$)/m

/** Persistent toolchain-deps cache for `kovo.repoExec`: the canonical `<cacheDir>/repo-exec` (never `/tmp`). */
function repoExecCacheDir(): string {
  return join(resolveKovoPaths(runtimeConfigEnv()).cacheDir, 'repo-exec')
}
/** Files a host-local native parser checks in Gate 1: TS/JS (TypeScript / `node --check`), Python, JSON. */
const HOST_JS_LIKE_RE = /\.(?:[cm]?js|[cm]?ts|jsx|tsx)$/i
const HOST_PY_RE = /\.py$/i
const HOST_JSON_RE = /\.json$/i
const hasHostLocalParser = (rel: string): boolean =>
  HOST_JS_LIKE_RE.test(rel) || HOST_PY_RE.test(rel) || HOST_JSON_RE.test(rel)

/**
 * Deterministic post-patch static sanity check with native parsers only: TS/JS parse (TypeScript compiler), JSON parse,
 * and unresolved git conflict hunks in any modified file. Every other file (any language) is verified only by the
 * authoritative repo build/test run (`execInPatchedRepo`), never by a hand-written lexer.
 */
export function verifyStaticAstPostPatch(
  workDir: string,
  filesModified: readonly string[],
): { ok: boolean; issues: string[] } {
  const issues: string[] = []
  const tsMod = loadTypeScriptSync()
  for (const rel of filesModified) {
    let content = ''
    try {
      content = readFileSync(join(workDir, rel), 'utf8')
    } catch (err) {
      issues.push(
        `${rel}: unreadable after patch (${err instanceof Error ? err.message : String(err)})`,
      )
      continue
    }
    if (CONFLICT_HUNK_RE.test(content)) issues.push(`${rel}: unresolved merge-conflict marker`)
    if (HOST_JSON_RE.test(rel)) {
      try {
        JSON.parse(content)
      } catch (err) {
        issues.push(`${rel}: invalid JSON (${err instanceof Error ? err.message : String(err)})`)
      }
    } else if (tsMod && /\.(?:[cm]?[jt]sx?)$/i.test(rel)) {
      const err = checkTsSyntaxSync(tsMod, rel, content)
      if (err) issues.push(`${rel}: syntax error (${err})`)
    }
  }
  return { ok: issues.length === 0, issues }
}

/** Raw facts from the host-local syntax toolchains; `decidePatchSyntaxCheck` folds them into one verdict. */
interface OfflineSyntaxTally {
  ran: boolean
  failed: boolean
  unavailable: string[]
  outputs: string[]
}

const OFFLINE_SYNTAX_COMMAND = 'offline syntax check (ts/node/py_compile) + static AST sanity'
const boundSyntaxOutput = (lines: readonly string[]): string =>
  lines.filter(Boolean).join('\n').slice(0, 2000)

async function runLocalOfflineSyntaxCheck(
  workDir: string,
  jsLike: string[],
  pyLike: string[],
): Promise<OfflineSyntaxTally> {
  const tally: OfflineSyntaxTally = { ran: false, failed: false, unavailable: [], outputs: [] }
  const fail = (rel: string, err: unknown) => {
    tally.ran = true
    tally.failed = true
    tally.outputs.push(
      `FAIL: ${rel}: ${((err as { stderr?: Buffer }).stderr?.toString('utf8') ?? String(err)).trim()}`,
    )
  }
  const unavailable = (tool: string, rel: string) => {
    tally.unavailable.push(`${tool} (${rel})`)
    tally.outputs.push(`toolchain_unavailable: ${tool} (${rel})`)
  }
  let tsMod = loadTypeScriptSync()
  if (jsLike.length > 0 && !tsMod) {
    try {
      const imp = await import('typescript')
      tsMod = imp.default ?? imp
    } catch {
      tsMod = null
    }
  }
  for (const rel of jsLike) {
    const fullPath = join(workDir, rel)
    if (tsMod) {
      tally.ran = true
      const err = checkTsSyntaxSync(tsMod, rel, readFileSync(fullPath, 'utf8'))
      if (!err) tally.outputs.push(`OK: ts syntax check ${rel}`)
      else {
        tally.failed = true
        tally.outputs.push(`FAIL: ${rel}: ${err}`)
      }
    } else if (!/\.(?:[cm]?ts|tsx|jsx)$/i.test(rel)) {
      try {
        execFileSync(process.execPath, ['--check', fullPath], { stdio: 'pipe', timeout: 10_000 })
        tally.ran = true
        tally.outputs.push(`OK: node --check ${rel}`)
      } catch (err) {
        fail(rel, err)
      }
    } else unavailable('typescript', rel)
  }
  for (const rel of pyLike) {
    try {
      execFileSync('python3', ['-m', 'py_compile', join(workDir, rel)], {
        stdio: 'pipe',
        timeout: 10_000,
      })
      tally.ran = true
      tally.outputs.push(`OK: py_compile ${rel}`)
    } catch (err) {
      if ((err as { code?: string })?.code === 'ENOENT') unavailable('python3', rel)
      else fail(rel, err)
    }
  }
  return tally
}

/**
 * Fold host syntax facts into the `PatchSyntaxCheckResult` verdict (fail closed): a definite syntax / static-AST failure
 * beats a missing toolchain, and a missing toolchain (incl. any source without a host-local parser that no passing repo
 * build verified) is never reported as a pass.
 */
function decidePatchSyntaxCheck(
  local: OfflineSyntaxTally,
  staticAstIssues: readonly string[],
  unverifiedSources: readonly string[],
  repoExecPassed: boolean,
): PatchSyntaxCheckResult {
  if (staticAstIssues.length > 0 || local.failed) {
    const output = boundSyntaxOutput([
      ...local.outputs,
      ...staticAstIssues.map(i => `FAIL: static AST: ${i}`),
    ])
    return { kind: 'failed', command: OFFLINE_SYNTAX_COMMAND, output }
  }
  const missing = [...unverifiedSources, ...local.unavailable]
  if (missing.length > 0) {
    const hint =
      unverifiedSources.length > 0
        ? ' (no host-local parser; supply a repo build/test command)'
        : ''
    const reason = `toolchain_unavailable: ${missing.join(', ')}${hint}`
    return {
      kind: 'toolchain_unavailable',
      reason,
      output: boundSyntaxOutput([reason, ...local.outputs]),
    }
  }
  if (local.ran)
    return {
      kind: 'passed',
      command: OFFLINE_SYNTAX_COMMAND,
      output: boundSyntaxOutput(local.outputs),
    }
  return {
    kind: 'passed',
    command: repoExecPassed ? 'repo build/test command' : 'offline static AST sanity',
    output: 'OK: static AST sanity check',
  }
}

/** Gate-1 applicability error for a non-passing syntax verdict (`null` = syntax passed). */
function syntaxCheckError(check: PatchSyntaxCheckResult): string | null {
  switch (check.kind) {
    case 'passed':
      return null
    case 'failed':
      return `Offline syntax check failed: ${check.output}`
    case 'toolchain_unavailable':
      return `Syntax toolchain unavailable (refusing false-green pass): ${check.output ?? check.reason}`
    case 'not_applicable':
      return `Syntax check not applicable: ${check.reason}`
    default:
      return assertNever(check, 'Unhandled PatchSyntaxCheckResult kind')
  }
}

const failApplicability = (error: string, output?: string): PatchApplicabilityResult => ({
  applicable: false,
  filesModified: [],
  syntaxCheck: { kind: 'not_applicable', reason: output ? `${error} (${output})` : error },
  hasSubstantiveDiffChange: false,
  citedFileModified: false,
  fixAppliedToCitedFile: false,
  error,
})

export async function verifyPatchApplicability(params: {
  repoRoot: string
  repo: string
  diff: string
  fixBefore: string
  fixAfter?: string
  codeLocations: readonly PatchCodeLocation[]
  /** Supplies the `kovo.repoExec` toolchain image (`workerImage`). */
  backend?: WorkerBackend
  signal?: AbortSignal
  testCommand?: string
  /** `kovo.repoExec` Tier-2 public-registry install policy (required; never defaulted). */
  registryPolicy: RegistryPolicy
  onCounter?: (name: string) => void
}): Promise<PatchApplicabilityResult> {
  const { repoRoot, repo, diff, fixBefore, fixAfter, codeLocations, backend, signal } = params
  const primaryRelFile =
    codeLocations.length > 0 ? normalizeRepoRelPath(codeLocations[0]!.file) : null
  if (primaryRelFile && isSensitiveRepoRelativePath(primaryRelFile)) {
    return failApplicability(
      `Refusing access to sensitive repository path: ${primaryRelFile}.`,
      `Sensitive path denied: ${primaryRelFile}`,
    )
  }
  const originalCitedContent = primaryRelFile ? safeReadRepoFile(repoRoot, primaryRelFile) : null
  if (fixBefore.trim() && codeLocations.length > 0) {
    const primary = codeLocations[0]!
    if (originalCitedContent === null)
      return failApplicability(
        `Referenced file ${primary.file} does not exist in ${repo}.`,
        `File not found: ${primary.file}`,
      )
    if (!originalCitedContent.includes(fixBefore))
      return failApplicability(
        `fixBefore does not match ${primary.file} verbatim.`,
        'fixBefore mismatch',
      )
  }

  const workDir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-patch-check-'))
  try {
    const parsedPatches = parseUnifiedDiff(diff)
    const sensitiveTarget = parsedPatches.find(fp => isSensitiveRepoRelativePath(fp.normalizedPath))
    if (sensitiveTarget) {
      return failApplicability(
        `Refusing patch targeting sensitive repository path: ${sensitiveTarget.normalizedPath}.`,
        `Sensitive path denied: ${sensitiveTarget.normalizedPath}`,
      )
    }
    const hasSubstantiveDiffChange = parsedPatches.some(fp =>
      fp.hunks.some(h => h.entries.some(e => e.kind === 'add' || e.kind === 'remove')),
    )
    // Dep dirs stay out of the validate copy: `repoExec` copies them verbatim (symlinks intact) from `repoRoot`.
    copyRepoTreeWithoutSymlinks(repoRoot, workDir, {
      excludeSensitive: true,
      skipRootDirs: REPO_EXEC_PREINSTALLED_DEP_DIRS,
    })
    const { filesModified } = applyUnifiedDiffToDirectory(workDir, diff)

    const deletedPaths = new Set(
      parsedPatches.filter(fp => fp.isDelete).map(fp => normalizeRepoRelPath(fp.normalizedPath)),
    )
    const survivingFiles = filesModified.filter(f => !deletedPaths.has(normalizeRepoRelPath(f)))
    const normalizedModified = new Set(filesModified.map(normalizeRepoRelPath))
    const citedFileModified = primaryRelFile
      ? normalizedModified.has(primaryRelFile)
      : filesModified.length > 0

    let fixAppliedToCitedFile = false
    if (primaryRelFile && citedFileModified) {
      if (deletedPaths.has(primaryRelFile)) {
        fixAppliedToCitedFile = fixAfter !== undefined && fixAfter.trim() === ''
      } else {
        const patched = safeReadRepoFile(workDir, primaryRelFile)
        if (
          patched !== null &&
          originalCitedContent !== null &&
          patched.replace(/\r\n/g, '\n') !== originalCitedContent.replace(/\r\n/g, '\n')
        ) {
          fixAppliedToCitedFile =
            fixAfter !== undefined
              ? isFixAfterInChangedHunks(
                  parsedPatches,
                  primaryRelFile,
                  patched.replace(/\r\n/g, '\n'),
                  fixBefore.replace(/\r\n/g, '\n'),
                  fixAfter.replace(/\r\n/g, '\n'),
                )
              : true
        }
      }
    } else if (!primaryRelFile && hasSubstantiveDiffChange && filesModified.length > 0) {
      fixAppliedToCitedFile = true
    }

    const jsLike = survivingFiles.filter(f => HOST_JS_LIKE_RE.test(f))
    const pyLike = survivingFiles.filter(f => HOST_PY_RE.test(f))
    // Fail closed by inversion: every surviving file no host-local parser covers (any language, listed or not) is
    // unverified until the repo's own build/test run passes — never a false-green `passed`.
    const hostUnparsed = survivingFiles.filter(f => !hasHostLocalParser(f))
    const localSyntax = await runLocalOfflineSyntaxCheck(workDir, jsLike, pyLike)

    // The repository's own toolchain (author `testCommand` via `kovo.repoExec`) is the authoritative compile/test check.
    const repoExec = params.testCommand
      ? await execInPatchedRepo({
          repoDir: workDir,
          depsSourceDir: repoRoot,
          command: params.testCommand,
          image: backend?.workerImage ?? '',
          cacheDir: repoExecCacheDir(),
          registryPolicy: params.registryPolicy,
          ...(signal ? { signal } : {}),
          ...(params.onCounter ? { onCounter: params.onCounter } : {}),
        })
      : undefined
    const repoExecPassed = repoExec?.status === 'passed'
    const unverifiedSources = repoExecPassed
      ? []
      : hostUnparsed.map(f => `${extname(f).slice(1) || 'file'}:${f}`)

    const staticAst = verifyStaticAstPostPatch(workDir, survivingFiles)
    const syntaxCheck = decidePatchSyntaxCheck(
      localSyntax,
      staticAst.issues,
      unverifiedSources,
      repoExecPassed,
    )
    // Definite failures outrank "unverified": a syntax failure first, then a red repo run (`failed` always carries a real
    // exit code; timeout/abort is `toolchain_unavailable`), and only then a missing-toolchain refusal.
    const syntaxError = syntaxCheckError(syntaxCheck)
    const error =
      syntaxCheck.kind !== 'failed' && repoExec?.status === 'failed'
        ? `Repo tests failed on the patched copy (exit ${repoExec.exitCode}).`
        : syntaxError

    return {
      applicable: true,
      filesModified,
      syntaxCheck,
      hasSubstantiveDiffChange,
      citedFileModified,
      fixAppliedToCitedFile,
      ...(repoExec ? { repoExec } : {}),
      ...(error ? { error } : {}),
    }
  } catch (err) {
    return failApplicability(err instanceof Error ? err.message : String(err))
  } finally {
    rmSync(workDir, { recursive: true, force: true })
  }
}

/**
 * `kovo.repoExec` against `repoRoot` with `diff` applied (empty diff = the unpatched checkout): the patch author's `exec`
 * tool. The staged copy skips installed-dependency dirs, which `execInPatchedRepo` copies verbatim from `repoRoot`.
 */
export async function execOnPatchedRepoCopy(params: {
  repoRoot: string
  diff: string
  command: string
  image: string
  registryPolicy: RegistryPolicy
  signal?: AbortSignal
  onCounter?: (name: string) => void
}): Promise<RepoExecResult> {
  const workDir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-patch-exec-'))
  try {
    copyRepoTreeWithoutSymlinks(params.repoRoot, workDir, {
      excludeSensitive: true,
      skipRootDirs: REPO_EXEC_PREINSTALLED_DEP_DIRS,
    })
    if (params.diff.trim()) applyUnifiedDiffToDirectory(workDir, params.diff)
    return await execInPatchedRepo({
      repoDir: workDir,
      depsSourceDir: params.repoRoot,
      command: params.command,
      image: params.image,
      cacheDir: repoExecCacheDir(),
      registryPolicy: params.registryPolicy,
      ...(params.signal ? { signal: params.signal } : {}),
      ...(params.onCounter ? { onCounter: params.onCounter } : {}),
    })
  } finally {
    rmSync(workDir, { recursive: true, force: true })
  }
}

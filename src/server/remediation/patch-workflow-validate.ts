/**
 * Patch validation (Gate 1): static post-patch AST/syntax checks and patch applicability against an
 * isolated copy of the repository.
 *
 * Split from `patch-workflow.ts` (Council 15); public symbols are re-exported unchanged by the facade.
 */
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { extname, join } from 'node:path'
import { applyUnifiedDiffToDirectory } from '../lab-runner.ts'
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

function checkBalancedDelimiters(content: string, isPython: boolean): string | null {
  const stack: string[] = []
  const pairs: Record<string, string> = { '(': ')', '[': ']', '{': '}' }
  let mode: '' | "'" | '"' | '`' | "'''" | '"""' | 'line' | 'block' = ''
  for (let i = 0; i < content.length; i += 1) {
    const ch = content[i]!,
      next = content[i + 1] ?? '',
      tri = content.slice(i, i + 3)
    if (mode === 'line') {
      if (ch === '\n') mode = ''
      continue
    }
    if (mode === 'block') {
      if (ch === '*' && next === '/') {
        mode = ''
        i += 1
      }
      continue
    }
    if (mode === "'''" || mode === '"""') {
      if (ch === '\\') {
        i += 1
        continue
      }
      if (tri === mode) {
        mode = ''
        i += 2
      }
      continue
    }
    if (mode === "'" || mode === '"' || mode === '`') {
      if (ch === '\\') {
        i += 1
        continue
      }
      if (ch === mode || (mode !== '`' && ch === '\n')) mode = ''
      continue
    }
    if (isPython && ch === '#') {
      mode = 'line'
      continue
    }
    if (!isPython && ch === '/' && next === '/') {
      mode = 'line'
      i += 1
      continue
    }
    if (!isPython && ch === '/' && next === '*') {
      mode = 'block'
      i += 1
      continue
    }
    if (isPython && (tri === "'''" || tri === '"""')) {
      mode = tri
      i += 2
      continue
    }
    if (ch === "'" || ch === '"' || (!isPython && ch === '`')) {
      mode = ch
      continue
    }
    if (pairs[ch]) stack.push(pairs[ch]!)
    else if (ch === ')' || ch === ']' || ch === '}') {
      const exp = stack.pop()
      if (exp !== ch) return `unbalanced delimiter "${ch}"${exp ? ` (expected "${exp}")` : ''}`
    }
  }
  return stack.length > 0 ? `unclosed delimiter(s): expected ${stack.reverse().join('')}` : null
}

/** Deterministic post-patch static AST sanity check (TS/JS parse, JSON parse, conflict markers, balanced delimiters). */
export function verifyStaticAstPostPatch(
  workDir: string,
  filesModified: readonly string[],
): { ok: boolean; issues: string[] } {
  const issues: string[] = []
  const tsMod = loadTypeScriptSync()
  for (const rel of filesModified) {
    const isJsTs = /\.(?:[cm]?[jt]sx?)$/i.test(rel),
      isJson = /\.json$/i.test(rel)
    const isOtherCode = /\.(?:py|go|java|kt|rb|php|rs|cs|c|cc|cpp|h|hpp)$/i.test(rel)
    if (!isJsTs && !isJson && !isOtherCode) continue
    let content = ''
    try {
      content = readFileSync(join(workDir, rel), 'utf8')
    } catch {
      issues.push(`${rel}: unreadable after patch`)
      continue
    }
    if (/^(?:<{7}|={7}|>{7})/m.test(content))
      issues.push(`${rel}: unresolved merge-conflict marker`)
    if (isJson) {
      try {
        JSON.parse(content)
      } catch (err) {
        issues.push(`${rel}: invalid JSON (${err instanceof Error ? err.message : String(err)})`)
      }
      continue
    }
    if (isJsTs && tsMod) {
      const err = checkTsSyntaxSync(tsMod, rel, content)
      if (err) issues.push(`${rel}: syntax error (${err})`)
      continue
    }
    const delimErr = checkBalancedDelimiters(content, /\.py$/i.test(rel))
    if (delimErr) issues.push(`${rel}: ${delimErr}`)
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
 * beats a missing toolchain, and a missing toolchain (incl. compiled sources no passing repo build verified) is never
 * reported as a pass.
 */
function decidePatchSyntaxCheck(
  local: OfflineSyntaxTally,
  staticAstIssues: readonly string[],
  unverifiedCompiled: readonly string[],
  repoExecPassed: boolean,
): PatchSyntaxCheckResult {
  if (staticAstIssues.length > 0 || local.failed) {
    const output = boundSyntaxOutput([
      ...local.outputs,
      ...staticAstIssues.map(i => `FAIL: static AST: ${i}`),
    ])
    return { kind: 'failed', command: OFFLINE_SYNTAX_COMMAND, output }
  }
  const missing = [...unverifiedCompiled, ...local.unavailable]
  if (missing.length > 0) {
    const reason = `toolchain_unavailable: ${missing.join(', ')}${unverifiedCompiled.length > 0 ? ' (supply a repo build/test command)' : ''}`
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

  const workDir = mkdtempSync(join(tmpdir(), 'kovo-patch-check-'))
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

    const jsLike = survivingFiles.filter(f => /\.(?:[cm]?js|[cm]?ts|jsx|tsx)$/i.test(f))
    const pyLike = survivingFiles.filter(f => /\.py$/i.test(f))
    const compiledExternal = survivingFiles.filter(f => /\.(?:go|java|kt)$/i.test(f))
    const localSyntax = await runLocalOfflineSyntaxCheck(workDir, jsLike, pyLike)

    // The repository's own toolchain (author `testCommand` via `kovo.repoExec`) is the authoritative compile/test check.
    const repoExec = params.testCommand
      ? await execInPatchedRepo({
          repoDir: workDir,
          depsSourceDir: repoRoot,
          command: params.testCommand,
          image: backend?.workerImage ?? '',
          cacheDir: join(tmpdir(), 'kovo-repo-exec-cache'),
          registryPolicy: params.registryPolicy,
          ...(signal ? { signal } : {}),
          ...(params.onCounter ? { onCounter: params.onCounter } : {}),
        })
      : undefined
    // Compiled sources have no host-local parser: only a repo build/test run that passed verifies them (never green).
    const repoExecPassed = repoExec?.status === 'passed'
    const unverifiedCompiled = repoExecPassed
      ? []
      : compiledExternal.map(f => `${extname(f).slice(1)}:${f}`)

    const staticAst = verifyStaticAstPostPatch(workDir, survivingFiles)
    const syntaxCheck = decidePatchSyntaxCheck(
      localSyntax,
      staticAst.issues,
      unverifiedCompiled,
      repoExecPassed,
    )
    const syntaxError = syntaxCheckError(syntaxCheck)

    return {
      applicable: true,
      filesModified,
      syntaxCheck,
      hasSubstantiveDiffChange,
      citedFileModified,
      fixAppliedToCitedFile,
      ...(repoExec ? { repoExec } : {}),
      ...(syntaxError
        ? { error: syntaxError }
        : repoExec?.status === 'failed'
          ? {
              error: `Repo tests failed on the patched copy (exit ${repoExec.exitCode ?? 'timeout'}).`,
            }
          : {}),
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
  const workDir = mkdtempSync(join(tmpdir(), 'kovo-patch-exec-'))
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
      cacheDir: join(tmpdir(), 'kovo-repo-exec-cache'),
      registryPolicy: params.registryPolicy,
      ...(params.signal ? { signal: params.signal } : {}),
      ...(params.onCounter ? { onCounter: params.onCounter } : {}),
    })
  } finally {
    rmSync(workDir, { recursive: true, force: true })
  }
}

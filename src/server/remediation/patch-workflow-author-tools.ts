/**
 * The Patch Author's universal tools (`RETIRE-PATCH-REVIEWER: a`): `read` (the exact requested lines), `rg` (ripgrep over
 * the checkout), and `exec` (`kovo.repoExec` against the checkout with the author's latest diff applied). Every tool
 * goes through the same jailed, H-39-filtered primitives the host gates use; results return verbatim up to the
 * registered `PATCH_AUTHOR_BUDGETS.toolOutputBytes` ceiling (head kept, `truncated` marked, counter bumped).
 */
import { spawn } from 'node:child_process'
import { z } from 'zod'
import { PATCH_AUTHOR_BUDGETS } from '../core/budgets/run-safety-budgets-patch-author.ts'
import { assertNever } from '../run-status.ts'
import { isPatchWithheldPath } from './patch-path-custody.ts'
import { parseRipgrepJsonRecords } from './patch-search-records.ts'
import { mapResult, type Result } from '../core/fx/result.ts'
import { safeReadRepoFile, type RepoReadFailure } from './patch-workflow-git.ts'
import { admitRawRepoRelPath, type RepoRelPath } from './patch-workflow-types.ts'
import { execOnPatchedRepoCopy } from './patch-workflow-validate.ts'
import type { RegistryPolicy } from './repo-exec.ts'

export const PATCH_AUTHOR_TOOL_TRUNCATED_COUNTER = 'remediation.patch_author.tool_output_truncated'

export const authorToolRequestSchema = z.discriminatedUnion('tool', [
  z.object({
    tool: z.literal('read'),
    file: z.string().min(1),
    startLine: z.number().int().positive().exactOptional(),
    endLine: z.number().int().positive().exactOptional(),
  }),
  z.object({
    tool: z.literal('rg'),
    pattern: z.string().min(1),
    glob: z.string().min(1).optional(),
  }),
  z.object({ tool: z.literal('exec'), command: z.string().min(1) }),
])
export type AuthorToolRequest = z.output<typeof authorToolRequestSchema>

/** What the tools act on: the jailed checkout, the author's latest diff, and the repo-exec wiring. */
export interface AuthorToolContext {
  readonly repoRoot: string
  readonly currentDiff: () => string
  readonly image: string
  readonly registryPolicy: RegistryPolicy
  readonly signal?: AbortSignal
  readonly onCounter?: (name: string) => void
}

/** Bound one tool result to the registered inline byte ceiling (head kept), surfacing truncation. */
function boundToolText(
  text: string,
  onCounter?: (name: string) => void,
): { text: string; truncated: boolean } {
  const bytes = Buffer.from(text, 'utf8')
  if (bytes.length <= PATCH_AUTHOR_BUDGETS.toolOutputBytes) return { text, truncated: false }
  onCounter?.(PATCH_AUTHOR_TOOL_TRUNCATED_COUNTER)
  return {
    text: bytes.subarray(0, PATCH_AUTHOR_BUDGETS.toolOutputBytes).toString('utf8'),
    truncated: true,
  }
}

/** Lines `startLine`..`endLine` (1-based, inclusive; default the whole file) of one repo file, byte-verbatim. */
export interface RepoFileLines {
  readonly file: string
  readonly totalLines: number
  readonly startLine: number
  readonly endLine: number
  /** The registered byte ceiling cut `content` (head kept). */
  readonly truncated: boolean
  readonly content: string
}

/** Read exactly the requested lines through the repo jail. */
export function readRepoFileLines(
  ctx: Pick<AuthorToolContext, 'repoRoot' | 'onCounter'>,
  file: RepoRelPath,
  range: { startLine?: number; endLine?: number } = {},
): Result<RepoFileLines, RepoReadFailure> {
  return mapResult(safeReadRepoFile(ctx.repoRoot, file), raw => {
    const rows = raw.split('\n')
    const startLine = range.startLine ?? 1
    const endLine = Math.min(range.endLine ?? rows.length, rows.length)
    const bounded = boundToolText(rows.slice(startLine - 1, endLine).join('\n'), ctx.onCounter)
    return {
      file,
      totalLines: rows.length,
      startLine,
      endLine,
      truncated: bounded.truncated,
      content: bounded.text,
    }
  })
}

function readToolError(failure: RepoReadFailure): string {
  switch (failure) {
    case 'absent':
    case 'not_regular':
      return 'file not found or not a regular file'
    case 'unreadable':
      return 'file could not be read'
    default:
      return assertNever(failure, 'Unhandled RepoReadFailure in the author read tool')
  }
}

/** Spawn ripgrep, collecting stdout up to the registered byte ceiling (the process is stopped past it). */
function runRipgrep(
  repoRoot: string,
  pattern: string,
  glob: string | undefined,
  signal?: AbortSignal,
): Promise<{ exitCode: number | null; stdout: string; stderr: string; overflow: boolean }> {
  const args = ['--json', ...(glob ? ['--glob', glob] : []), '-e', pattern, '--', '.']
  return new Promise(resolve => {
    const child = spawn('rg', args, {
      cwd: repoRoot,
      stdio: ['ignore', 'pipe', 'pipe'],
      ...(signal ? { signal } : {}),
    })
    const out: Buffer[] = []
    const err: Buffer[] = []
    let held = 0
    let overflow = false
    child.stdout.on('data', (chunk: Buffer) => {
      if (overflow) return
      out.push(chunk)
      held += chunk.length
      if (held > PATCH_AUTHOR_BUDGETS.toolOutputBytes) {
        overflow = true
        child.kill('SIGTERM')
      }
    })
    child.stderr.on('data', (chunk: Buffer) => err.push(chunk))
    child.once('error', e =>
      resolve({ exitCode: null, stdout: '', stderr: e.message, overflow: false }),
    )
    child.once('close', code =>
      resolve({
        exitCode: overflow ? 0 : code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
        overflow,
      }),
    )
  })
}

/** Execute one author tool request; failures are returned to the author as results, never swallowed. */
export async function runAuthorTool(
  ctx: AuthorToolContext,
  req: AuthorToolRequest,
): Promise<string> {
  if (req.tool === 'read') {
    const admission = admitRawRepoRelPath(req.file)
    if (admission.kind === 'refused')
      return JSON.stringify({ tool: 'read', file: req.file, error: admission.reason })
    const file = admission.path
    if (isPatchWithheldPath(file)) {
      return JSON.stringify({ tool: 'read', file: req.file, error: 'path refused (sensitive)' })
    }
    const lines = readRepoFileLines(ctx, file, req)
    return JSON.stringify(
      lines.ok
        ? { tool: 'read', ...lines.value }
        : { tool: 'read', file, error: readToolError(lines.error) },
    )
  }
  if (req.tool === 'rg') {
    const res = await runRipgrep(ctx.repoRoot, req.pattern, req.glob, ctx.signal)
    const records = parseRipgrepJsonRecords(res.stdout, res.overflow)
    const bounded = boundToolText(records.matches.join('\n'), ctx.onCounter)
    if (records.truncated && !bounded.truncated)
      ctx.onCounter?.(PATCH_AUTHOR_TOOL_TRUNCATED_COUNTER)
    return JSON.stringify({
      tool: 'rg',
      pattern: req.pattern,
      exitCode: res.exitCode,
      matches: bounded.text,
      truncated: bounded.truncated || records.truncated,
      ...(records.refusedByteRecords > 0
        ? { refusedNonUtf8Records: records.refusedByteRecords }
        : {}),
      ...(records.malformedRecords > 0 ? { malformedRecords: records.malformedRecords } : {}),
      ...(res.exitCode !== 0 && res.exitCode !== 1 ? { error: res.stderr } : {}),
    })
  }
  const exec = await execOnPatchedRepoCopy({
    repoRoot: ctx.repoRoot,
    diff: ctx.currentDiff(),
    command: req.command,
    image: ctx.image,
    registryPolicy: ctx.registryPolicy,
    ...(ctx.signal ? { signal: ctx.signal } : {}),
    ...(ctx.onCounter ? { onCounter: ctx.onCounter } : {}),
  })
  const stdout = boundToolText(exec.stdout, ctx.onCounter)
  const stderr = boundToolText(exec.stderr, ctx.onCounter)
  return JSON.stringify({
    tool: 'exec',
    command: req.command,
    patched: ctx.currentDiff().trim() !== '',
    status: exec.status,
    tier: exec.tier,
    ...(exec.reason ? { reason: exec.reason } : {}),
    exitCode: exec.exitCode,
    stdout: stdout.text,
    stderr: stderr.text,
    truncated: exec.outputTruncated || stdout.truncated || stderr.truncated,
  })
}

/**
 * Shared git-read primitive for the governance gates (`check-verdict-flip`, `check-contract-change`,
 * `check-kernel-review`).
 *
 * A read the verdict depends on goes through `gateGitRead`: it returns the FULL stdout or throws
 * `GateGitReadError` (non-zero git exit, spawn failure, or stdout past `GATE_GIT_MAX_BUFFER_BYTES`).
 * It never degrades to an empty string, so an oversized or failed diff can no longer scan as "no edits".
 * `gateGitProbe` is the soft variant, only for optional existence probes ("does main resolve?") whose
 * caller explicitly treats absence as "no base" and never as an empty diff.
 */
import { execFileSync } from 'node:child_process'

/** stdout ceiling per git read (scripts-side module constant); exceeding it fails the gate closed. */
export const GATE_GIT_MAX_BUFFER_BYTES = 16 * 1024 * 1024

/** Process exit code for a gate whose verdict-bearing git read failed (1 = violations, 2 = usage). */
export const GATE_GIT_READ_FAILED_EXIT = 3

export class GateGitReadError extends Error {
  readonly gitArgs: readonly string[]
  readonly reason: string

  constructor(gitArgs: readonly string[], reason: string) {
    super(`git read failed: git ${gitArgs.join(' ')}: ${reason}`)
    this.name = 'GateGitReadError'
    this.gitArgs = gitArgs
    this.reason = reason
  }
}

function describeGitFailure(err: unknown): string {
  const e = err as { code?: unknown; status?: unknown; stderr?: unknown; message?: unknown }
  if (e.code === 'ENOBUFS') {
    return `stdout exceeded GATE_GIT_MAX_BUFFER_BYTES (${GATE_GIT_MAX_BUFFER_BYTES} bytes)`
  }
  const stderr = typeof e.stderr === 'string' ? (e.stderr.trim().split(/\r?\n/)[0] ?? '') : ''
  if (typeof e.status === 'number') return `exit ${e.status}${stderr ? ` (${stderr})` : ''}`
  return typeof e.message === 'string' && e.message ? e.message : String(err)
}

/** Verdict-bearing git read: full stdout or `GateGitReadError`. `input` is what git reads on stdin. */
export function gateGitRead(rootDir: string, args: readonly string[], input = ''): string {
  try {
    return execFileSync('git', args, {
      cwd: rootDir,
      encoding: 'utf8',
      input,
      stdio: ['pipe', 'pipe', 'pipe'],
      maxBuffer: GATE_GIT_MAX_BUFFER_BYTES,
    })
  } catch (err) {
    throw new GateGitReadError(args, describeGitFailure(err))
  }
}

/** Optional existence probe: `ok: false` means "absent", never "empty diff". */
export function gateGitProbe(
  rootDir: string,
  args: readonly string[],
): { ok: boolean; stdout: string } {
  try {
    return { ok: true, stdout: gateGitRead(rootDir, args) }
  } catch (err) {
    if (err instanceof GateGitReadError) return { ok: false, stdout: '' }
    throw err
  }
}

/**
 * Text of every `<ref>:<path>` spec in ONE `git cat-file --batch` pass (input order); a missing object or a
 * non-blob is `null`. A failed or truncated batch throws `GateGitReadError` (callers decide fail-closed policy).
 */
export function catFileBlobs(rootDir: string, specs: readonly string[]): Array<string | null> {
  if (specs.length === 0) return []
  const args = ['cat-file', '--batch']
  let out: Buffer
  try {
    out = execFileSync('git', args, {
      cwd: rootDir,
      input: specs.map(s => `${s}\n`).join(''),
      stdio: ['pipe', 'pipe', 'pipe'],
      maxBuffer: Infinity, // the whole parity corpus in one read; truncation would hide closures
    })
  } catch (err) {
    throw new GateGitReadError(args, err instanceof Error ? err.message : String(err))
  }
  const texts: Array<string | null> = []
  let offset = 0
  for (const spec of specs) {
    const headerEnd = out.indexOf(0x0a, offset)
    if (headerEnd < 0) throw new GateGitReadError(args, `truncated batch output at ${spec}`)
    const [, type, sizeText] = out.subarray(offset, headerEnd).toString('utf8').split(' ')
    offset = headerEnd + 1
    if (sizeText === undefined) {
      texts.push(null) // `<spec> missing` / `<spec> ambiguous`: no content follows
      continue
    }
    const size = Number(sizeText)
    if (!Number.isSafeInteger(size) || offset + size > out.length) {
      throw new GateGitReadError(args, `truncated blob for ${spec}`)
    }
    texts.push(type === 'blob' ? out.subarray(offset, offset + size).toString('utf8') : null)
    offset += size + 1
  }
  return texts
}

/**
 * The full commit sha behind each of `shas` (hex object names), read by one `git cat-file --batch-check`. A sha that is
 * missing, ambiguous or not a commit has no entry.
 */
export function gateGitCommits(rootDir: string, shas: Iterable<string>): Map<string, string> {
  const asked = [...new Set(shas)]
  if (asked.length === 0) return new Map()
  const args = ['cat-file', '--batch-check=%(objectname)']
  const lines = gateGitRead(rootDir, args, asked.map(s => `${s}^{commit}\n`).join('')).split('\n')
  if (lines.length !== asked.length + 1)
    throw new GateGitReadError(args, `${lines.length - 1} answers for ${asked.length} objects`)
  return new Map(
    asked.flatMap((sha, i) => (/^[0-9a-f]+$/.test(lines[i]!) ? [[sha, lines[i]!] as const] : [])),
  )
}

/** Runs a gate CLI body; a `GateGitReadError` becomes a clear FAIL line + `GATE_GIT_READ_FAILED_EXIT`. */
export function runGateFailingClosedOnGitRead(
  gate: string,
  json: boolean,
  body: () => number,
): number {
  try {
    return body()
  } catch (err) {
    if (!(err instanceof GateGitReadError)) throw err
    if (json)
      process.stdout.write(`${JSON.stringify({ ok: false, error: err.message }, null, 2)}\n`)
    process.stderr.write(
      `${gate}: FAIL ${err.message} (the verdict depends on this read; gate fails closed)\n`,
    )
    return GATE_GIT_READ_FAILED_EXIT
  }
}

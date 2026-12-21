/**
 * Node-side driver of one pool-placed R3-05 reviewer session (kernel-post-review-pool-session.mts ships this file,
 * with kernel-review-dispatch-process.mts and merge-infra-verdict.mts, to the placed node; it never runs on the dispatch
 * host). It runs the dispatch-worker argv after `--` in the node's remote worktree under the SAME runner the local
 * loop uses (`runProcess`: process group, wall clock, verdict-file reap), reaps worktree orphans, then prints the
 * session's files as nonce-framed part lines and, LAST, one small result frame naming each file's size and digest:
 *   KOVO_R305_SESSION_PART <nonce> <file> <index> <base64 of SESSION_PART_BYTES raw bytes>   (per file, in order)
 *   KOVO_R305_SESSION <nonce> <base64 JSON { code, timedOut, ended, files: { <file>: { bytes, parts, sha256 } | null } }>
 * No line grows with the session's output (a multi-MB transcript is more part lines, never a longer line), and the
 * host checks every file against the frame's byte count and sha256: a lost, cut or garbled part is a typed infra fault.
 * The prompt was built on the host and names the host's verdict path; the driver points it at the node's verdict file.
 * Exit 0 once the frame is printed; any other exit (usage, unreadable prompt) is an infra fault on the host.
 *
 *   node kernel-post-review-node-session.mts --dir <d> --nonce <n> --prompt <file> --timeout-ms <n>
 *     [--verdict-file <path> --prompt-verdict-path <host path> --grace-ms <n>] -- <command> [args...]
 */
import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { redact, writeGeneratedBrief } from './log-redact.mts'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { reapWorktreeOrphans, runProcess } from './kernel-review-dispatch-process.mts'

/** The result frame's marker (the host parses `<marker> <nonce> <base64>`; the nonce makes it unforgeable). */
export const SESSION_FRAME = 'KOVO_R305_SESSION'
/** One part line of a session file (`<marker> <nonce> <file> <index> <base64>`). */
export const SESSION_PART = 'KOVO_R305_SESSION_PART'
/** The files a session sends back; `stdout` always (empty when the run wrote none), the others when they exist. */
export const SESSION_FILES = ['stdout', 'dispatchLog', 'verdict'] as const
export type SessionFileName = (typeof SESSION_FILES)[number]
/**
 * Raw bytes per part line (4 KiB of base64): the encoding's line width, not a ceiling. A file of any size travels
 * whole as ceil(bytes / width) lines.
 */
const SESSION_PART_BYTES = 3 * 1024

/** The frame's record of one sent file: the host rebuilds `parts` lines and checks `bytes` + `sha256`. */
export interface SessionFileDigest {
  readonly bytes: number
  readonly parts: number
  readonly sha256: string
}

export const sha256Hex = (b: Buffer): string => createHash('sha256').update(b).digest('hex')

/** A file's part lines (newline-terminated) and its digest for the frame. */
function fileParts(
  nonce: string,
  name: SessionFileName,
  data: Buffer,
): { text: string; digest: SessionFileDigest } {
  const lines: string[] = []
  for (let at = 0, i = 0; at < data.length; at += SESSION_PART_BYTES, i += 1) {
    const b64 = data.subarray(at, at + SESSION_PART_BYTES).toString('base64')
    lines.push(`${SESSION_PART} ${nonce} ${name} ${i} ${b64}\n`)
  }
  return {
    text: lines.join(''),
    digest: { bytes: data.length, parts: lines.length, sha256: sha256Hex(data) },
  }
}

/** The verdict file is complete once it parses to an APPROVED / REJECTED verdict (the loop's verdict-file rule). */
function verdictComplete(text: string): boolean {
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch {
    return false // mid-write: the next poll re-reads it
  }
  const v = typeof doc === 'object' && doc !== null ? (doc as { verdict?: unknown }).verdict : null
  const verdict = String(v ?? '')
    .trim()
    .toUpperCase()
  return verdict === 'APPROVED' || verdict === 'REJECTED'
}

const readIf = (file: string): Buffer | null => (existsSync(file) ? readFileSync(file) : null)

async function main(argv: readonly string[]): Promise<number> {
  const split = argv.indexOf('--')
  if (split < 0 || split === argv.length - 1) {
    process.stderr.write('[r305-node-session] usage: ... -- <command> [args...]\n')
    return 2
  }
  const { values: v } = parseArgs({
    args: argv.slice(0, split),
    options: Object.fromEntries(
      [
        'dir',
        'nonce',
        'prompt',
        'timeout-ms',
        'verdict-file',
        'prompt-verdict-path',
        'grace-ms',
      ].map(k => [k, { type: 'string' as const }]),
    ),
    strict: true,
  })
  const [command, ...args] = argv.slice(split + 1)
  const dir = v.dir
  const nonce = v.nonce
  const promptFile = v.prompt
  const timeoutMs = Number(v['timeout-ms'])
  if (
    !dir ||
    !nonce ||
    !promptFile ||
    !command ||
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs < 1
  ) {
    process.stderr.write(
      '[r305-node-session] --dir, --nonce, --prompt and --timeout-ms are required\n',
    )
    return 2
  }
  const verdictFile = v['verdict-file'] ?? null
  const hostVerdict = v['prompt-verdict-path'] ?? null
  const graceMs = Number(v['grace-ms'] ?? '0')
  if ((verdictFile === null) !== (hostVerdict === null) || !Number.isSafeInteger(graceMs)) {
    process.stderr.write(
      '[r305-node-session] --verdict-file needs --prompt-verdict-path (and an integer --grace-ms)\n',
    )
    return 2
  }
  if (verdictFile !== null && hostVerdict !== null) {
    const prompt = readFileSync(promptFile, 'utf8')
    writeGeneratedBrief(promptFile, prompt.split(redact(hostVerdict)).join(verdictFile))
  }
  const worktree = process.cwd()
  const stdoutLog = join(dir, 'stdout.log')
  const res = await runProcess(command, args, {
    cwd: worktree,
    env: process.env,
    logPath: stdoutLog,
    timeoutMs,
    processGroup: true,
    doneFile: verdictFile === null ? null : { path: verdictFile, graceMs, isDone: verdictComplete },
  })
  const reap = await reapWorktreeOrphans(resolve(worktree))
  if (reap.kind !== 'reaped' || reap.pids.length > 0)
    process.stderr.write(`[r305-node-session] reap ${JSON.stringify(reap)}\n`)
  const data: Record<SessionFileName, Buffer | null> = {
    stdout: readIf(stdoutLog) ?? Buffer.alloc(0),
    dispatchLog: readIf(join(dir, 'dispatch.log')),
    verdict: verdictFile === null ? null : readIf(verdictFile),
  }
  const files: Partial<Record<SessionFileName, SessionFileDigest | null>> = {}
  process.stdout.write('\n') // a session line left without its newline never glues onto the first part
  for (const name of SESSION_FILES) {
    const bytes = data[name]
    if (bytes === null) files[name] = null
    else {
      const sent = fileParts(nonce, name, bytes)
      process.stdout.write(sent.text)
      files[name] = sent.digest
    }
  }
  const result = { code: res.code, timedOut: res.timedOut, ended: res.ended, files }
  const b64 = Buffer.from(JSON.stringify(result), 'utf8').toString('base64')
  process.stdout.write(`${SESSION_FRAME} ${nonce} ${b64}\n`)
  return 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    err => {
      process.stderr.write(`[r305-node-session] fatal: ${(err as Error).stack ?? err}\n`)
      process.exitCode = 2
    },
  )
}

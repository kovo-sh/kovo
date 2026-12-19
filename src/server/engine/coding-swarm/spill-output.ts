/**
 * Host-side spill of an oversized tool result into worker scratch (spill-before-append), shared by the worker and
 * Coordinator loops.
 *
 * The scratch tree is shared with the workspace container: `worker/shell-exec.ts` spills its own oversized command
 * output to `<scratch>/outputs/turn-<seq>.txt` under the container UID (mode 0600), and any model command can create
 * files anywhere under `/kovo-scratch`. The host therefore (a) names its spills in a namespace disjoint from the
 * container's (chosen by the caller), (b) opens them exclusively (`wx`: never truncates a file another UID owns), and
 * (c) reports any filesystem refusal (EEXIST, EACCES, EPERM, ENOSPC, …) as a `failed` outcome carrying the errno: the
 * inline head + tail preview still reaches the model, the caller counts the failure, and an EACCES never kills the cell.
 * Non-filesystem errors (e.g. the scratch-mount escape guard in `shareWithWorker`) still throw.
 *
 * The omission marker names the exact omitted byte range and line range (`sed -n 'X,Yp'` reads precisely the gap).
 */
import { writeFile } from 'node:fs/promises'

/** The `WorkerScratch` surface a spill needs. */
export interface SpillScratch {
  shareWithWorker(...hostPaths: readonly string[]): void
  shown(hostPath: string): string
}

export interface SpillRequest {
  readonly buf: Buffer
  /** Registered in-context bound: head + tail preview together stay within it. */
  readonly inlineMax: number
  /** Host path of the spill file; must be unique per call and outside the container's spill namespace. */
  readonly path: string
  /** Host dirs to (re)share with the container alongside the spill file (e.g. the `outputs/` dir). */
  readonly shareDirs: readonly string[]
  readonly scratch: SpillScratch
}

/** `lead` is the parenthesized status line; `preview` is head + omission marker + tail. */
export type SpillOutcome =
  | { readonly kind: 'written'; readonly lead: string; readonly preview: string }
  | {
      readonly kind: 'failed'
      readonly code: string
      readonly lead: string
      readonly preview: string
    }

function errnoCode(error: unknown): string | null {
  if (!(error instanceof Error) || !('code' in error)) return null
  return typeof error.code === 'string' ? error.code : null
}

/**
 * Exact preview cuts: the head is `buf[0, headEnd)` and the tail `buf[tailStart, n)`, together within `inlineMax`.
 * Each cut snaps inward to a line boundary when its half holds one (whole lines, no split UTF-8 sequence); a half
 * without a newline is cut at its exact byte budget. `buf` is longer than `inlineMax`, so `headEnd < tailStart`.
 */
function previewCuts(buf: Buffer, inlineMax: number): { headEnd: number; tailStart: number } {
  const headBudget = Math.floor(inlineMax / 2)
  const byteTail = buf.byteLength - (inlineMax - headBudget)
  // A negative `byteOffset` would search from the buffer's end: an empty head budget has no newline to snap to.
  const headNl = headBudget > 0 ? buf.lastIndexOf(0x0a, headBudget - 1) : -1
  const tailNl =
    byteTail > 0 && buf[byteTail - 1] === 0x0a ? byteTail - 1 : buf.indexOf(0x0a, byteTail)
  return {
    headEnd: headNl === -1 ? headBudget : headNl + 1,
    tailStart: tailNl === -1 || tailNl + 1 >= buf.byteLength ? byteTail : tailNl + 1,
  }
}

/** 1-based line number of the line holding byte `offset` (the count of newlines before it, plus one). */
function lineAt(buf: Buffer, offset: number): number {
  let line = 1
  for (let i = buf.indexOf(0x0a); i !== -1 && i < offset; i = buf.indexOf(0x0a, i + 1)) line += 1
  return line
}

export async function spillOversizedOutput(req: SpillRequest): Promise<SpillOutcome> {
  const { buf, inlineMax, path, scratch } = req
  const shown = scratch.shown(path)
  let code: string | null = null
  try {
    await writeFile(path, buf, { flag: 'wx', mode: 0o600 })
    scratch.shareWithWorker(...req.shareDirs, path)
  } catch (error) {
    code = errnoCode(error)
    if (code === null) throw error
  }
  const { headEnd, tailStart } = previewCuts(buf, inlineMax)
  const firstLine = lineAt(buf, headEnd)
  const lastLine = lineAt(buf, tailStart - 1)
  const range = `bytes ${headEnd}-${tailStart - 1}, lines ${firstLine}-${lastLine}`
  const where =
    code === null
      ? `full output: ${shown}; omitted ${range}: sed -n '${firstLine},${lastLine}p' ${shown}`
      : `full output not saved (omitted ${range})`
  const head = buf.subarray(0, headEnd).toString('utf8')
  const preview = [
    head.endsWith('\n') ? head.slice(0, -1) : head,
    `… [${tailStart - headEnd} bytes omitted — ${where}] …`,
    buf.subarray(tailStart).toString('utf8'),
  ].join('\n')
  if (code === null) {
    return { kind: 'written', lead: `output ${buf.byteLength} bytes spilled to ${shown}`, preview }
  }
  const lead = `output ${buf.byteLength} bytes; spill to ${shown} failed (${code}), only head + tail kept`
  return { kind: 'failed', code, lead, preview }
}

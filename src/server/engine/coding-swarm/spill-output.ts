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
  const headBytes = Math.floor(inlineMax / 2)
  const tailBytes = inlineMax - headBytes
  const omitted = buf.byteLength - headBytes - tailBytes
  const where =
    code === null ? `full output: ${shown}; read ranges with sed -n` : 'full output not saved'
  const preview = [
    buf.subarray(0, headBytes).toString('utf8'),
    `… [${omitted} bytes omitted — ${where}] …`,
    buf.subarray(buf.byteLength - tailBytes).toString('utf8'),
  ].join('\n')
  if (code === null) {
    return { kind: 'written', lead: `output ${buf.byteLength} bytes spilled to ${shown}`, preview }
  }
  const lead = `output ${buf.byteLength} bytes; spill to ${shown} failed (${code}), only head + tail kept`
  return { kind: 'failed', code, lead, preview }
}

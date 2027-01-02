/**
 * Reads of a recorded exchange's JSON response plane (pure). Structural parameter types only: no kernel file-SCC member
 * is imported (value or type), so this module stays a leaf of that SCC.
 */
import { leafVisitor, walkJsonBounded, type BoundedJsonWalk } from './bounded-json-walk.ts'
import { readBodyJson, type StepJsonReading } from './json-leaves.ts'

/** The recorded response plane a helper reads (a `HostTranscriptEntry` is assignable). */
export interface ResponsePlane {
  readonly step: {
    readonly json?: unknown
    readonly body?: string
    readonly responseHeaders?: Readonly<Record<string, string>> | null
  }
  readonly entityId?: string
}

/**
 * c60-2ad13e4832: a JSON object / array text through the sealed wire codec (`readBodyJson`); `undefined` when it is no
 * container or the codec refuses it (a repeated key, malformed or cut): never a last-wins `JSON.parse` fold.
 */
export const jsonText = (text: string): unknown => {
  const t = text.trim()
  if (!t.startsWith('{') && !t.startsWith('[')) return undefined
  const reading = readBodyJson({ body: text })
  return reading.kind === 'parsed' ? reading.value : undefined
}

/** Budgeted leaf walk (`walkJsonBounded`): a `budget_exhausted` walk never proves a value unseen. */
export function walkJson(
  node: unknown,
  onLeaf: (val: string | number | boolean, key: string) => void,
  opts: {
    skipObj?: (obj: Record<string, unknown>) => boolean
    skipKey?: (key: string) => boolean
  } = {},
): BoundedJsonWalk['kind'] {
  const { skipObj, skipKey } = opts
  return walkJsonBounded(
    node,
    leafVisitor(onLeaf, {
      ...(skipObj ? { skipObject: skipObj } : {}),
      ...(skipKey ? { onEntry: (k: string) => (skipKey(k) ? 'skip' : 'descend') } : {}),
    }),
  ).kind
}

/**
 * c60-2ad13e4832: the host decoder's three-state reading of the response (`readBodyJson`, headers included so the broker
 * cut mark reads `unread`); each caller picks its own fail-closed polarity for `unread`.
 */
export const readResponseJson = (e: ResponsePlane): StepJsonReading => readBodyJson(e.step)
/** The `parsed` value of a reading; `undefined` for `absent` and `unread` (callers gate `unread` first). */
export const parsedOrUndefined = (r: StepJsonReading): unknown =>
  r.kind === 'parsed' ? r.value : undefined

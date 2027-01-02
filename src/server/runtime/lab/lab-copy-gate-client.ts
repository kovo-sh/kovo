/**
 * The server's side of the lab copy gate (`layer: runtime`): one request of the contract (`src/domain/lab-copies.ts`), one
 * answer. It sets no time limit of its own and hangs up when its signal fires, which ends the request at the gate too.
 */
import { request } from 'node:http'
import type { IncomingMessage } from 'node:http'
import { z } from 'zod'
import type {
  CopyId,
  FrozenId,
  LabCopyAnswer,
  LabCopyRefusal,
  LabCopyRefusalKind,
  LabCopyRequest,
} from '../../../domain/lab-copies.ts'
import { isCopyId, isFrozenId } from '../../../domain/lab-copies.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { err, isErr, ok, tryResultAsync } from '../../core/fx/result.ts'
import type { Err, Result } from '../../core/fx/result.ts'

/** Why there is no answer to a request. What the gate says no to is no fault: it is an answer, and names its reason itself. */
export interface LabCopyGateFault {
  readonly kind:
    /** Nobody took the request, so nothing of it is done. */
    | 'unreachable'
    /** The gate went away before it was done: what it was asked may be done or not. */
    | 'no_answer'
    /** The gate runs and did answer, and Kovo cannot read what: it may be done or not. */
    | 'unreadable'
    /** This server could not keep what came. The gate did nothing wrong. */
    | 'not_kept'
  /** One sentence for the run. */
  readonly reason: string
  /** What lies under it, for the log of the server. */
  readonly cause: unknown
}

const noAnswer = (kind: 'unreachable' | 'no_answer', cause: unknown): LabCopyGateFault => ({
  ...{ kind, cause },
  reason: 'The part of Kovo that makes private copies of a lab does not answer.',
})

/** `what` never quotes the answer: it may hold rows. */
export const unreadable = (what: string): LabCopyGateFault => ({
  kind: 'unreadable',
  reason: 'The part of Kovo that makes private copies of a lab gave an answer Kovo cannot read.',
  cause: new Error(what),
})

/** A fault for a caller whose own contract is to reject, and for the log. */
export const labCopyGateError = ({
  reason,
  cause,
}: Pick<LabCopyGateFault, 'reason' | 'cause'>): Error => new Error(reason, { cause })

/** Every way the gate says no (a kind without an entry fails `tsc`). */
const REFUSALS = Object.keys({
  malformed_request: true,
  record_unreadable: true,
  lab_not_recorded: true,
  unknown_frozen: true,
  unknown_copy: true,
  lab_not_running: true,
  other_service: true,
  no_database_on_disk: true,
  data_in_memory: true,
  data_on_host_path: true,
  shared_with_another_container: true,
  setting_not_copied: true,
  unsafe_name: true,
  database_not_answering: true,
  data_not_all_visible: true,
  data_locked: true,
  data_unsafe_to_copy: true,
  pause_broken: true,
  copy_differs: true,
  copy_did_not_start: true,
  too_little_memory: true,
  too_little_disk: true,
  out_of_memory: true,
  network_not_closed: true,
  engine_error: true,
} satisfies Record<LabCopyRefusalKind, true>) as [LabCopyRefusalKind, ...LabCopyRefusalKind[]]

const answer: z.ZodType<LabCopyAnswer> = z.union([
  z.discriminatedUnion('kind', [
    z.object({
      kind: z.literal('frozen'),
      frozen: z.custom<FrozenId>(isFrozenId),
      pausedMs: z.number(),
      copiedBytes: z.number(),
      startsEmpty: z.array(z.string()),
      leftOut: z.array(z.string()),
      notChecked: z.array(z.string()),
    }),
    z.object({
      kind: z.literal('copied'),
      copy: z.custom<CopyId>(isCopyId),
      reach: z.object({ host: z.string().min(1), port: z.number().int().min(1).max(65_535) }),
    }),
    z.object({ kind: z.literal('rows'), everyDatabase: z.boolean() }),
    z.object({ kind: z.literal('removed') }),
    z.object({ kind: z.literal('not_known') }),
  ]),
  z.object({ kind: z.enum(REFUSALS), reason: z.string() }),
])

/** What the gate answers to each request that it did. */
interface Done {
  readonly freeze: 'frozen'
  readonly copy: 'copied'
  readonly read: 'rows'
  readonly lost: 'not_known'
  readonly remove: 'removed'
}
type Asked = LabCopyRequest['kind']
/** What the gate may answer to a request of kind `K`. */
export type LabCopyAnswerTo<K extends Asked> =
  | Extract<LabCopyAnswer, { readonly kind: Done[K] }>
  | LabCopyRefusal
export type LabCopyAsked<K extends Asked> = Promise<Result<LabCopyAnswerTo<K>, LabCopyGateFault>>

/** The request that `given` says is done. */
function doneBy(given: Exclude<LabCopyAnswer, LabCopyRefusal>): Asked {
  switch (given.kind) {
    case 'frozen':
      return 'freeze'
    case 'copied':
      return 'copy'
    case 'rows':
      return 'read'
    case 'not_known':
      return 'lost'
    case 'removed':
      return 'remove'
    default:
      return assertNever(given)
  }
}
const isAnswerTo = <K extends Asked>(asked: K, given: LabCopyAnswer): given is LabCopyAnswerTo<K> =>
  'reason' in given || doneBy(given) === asked

/** Takes an answer while it comes. `end`: the last line, which is the answer itself and has no end of its own. */
export interface AnswerLines {
  take(piece: Buffer): Promise<Result<void, LabCopyGateFault>>
  end(): string
}

/** The answer to everything but a `read` is one line. */
function oneLine(): AnswerLines {
  const pieces: Buffer[] = []
  return {
    take: async piece => {
      pieces.push(piece)
      return ok(undefined)
    },
    end: () => Buffer.concat(pieces).toString('utf8'),
  }
}

function responseOf(
  gate: string,
  body: string,
  signal: AbortSignal,
  interim: () => void,
): Promise<Result<IncomingMessage, LabCopyGateFault>> {
  return new Promise(resolve => {
    let reached: 'unreachable' | 'no_answer' = 'unreachable'
    const failed = (cause: unknown): void => resolve(err(noAnswer(reached, cause)))
    try {
      const asked = request(gate, { method: 'POST', signal, agent: false }, got => resolve(ok(got)))
      asked.on('socket', socket => socket.once('connect', () => (reached = 'no_answer')))
      asked.on('information', ({ statusCode }) => {
        if (statusCode === 102) interim()
      })
      asked.on('error', failed)
      asked.end(body)
    } catch (cause) {
      failed(cause) // The setting names no address.
    }
  })
}

function answerIn<K extends Asked>(
  asked: K,
  text: string,
): Result<LabCopyAnswerTo<K>, LabCopyGateFault> {
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch {
    return err(unreadable('it is not JSON'))
  }
  const read = answer.safeParse(raw)
  if (!read.success) {
    const faults = read.error.issues.map(({ code, path }) => `${code} at /${path.join('/')}`)
    return err(unreadable(`it is not in the form of an answer: ${faults.join(', ')}`))
  }
  const given: LabCopyAnswer = read.data
  if (isAnswerTo(asked, given)) return ok(given)
  const reason = `The gate answered ${given.kind}, which is no answer to this.`
  return err({ ...unreadable(`it is no answer to ${asked}`), reason })
}

/**
 * What the gate at `gate` answers, or why there is no answer; `interim` is called at each interim answer: the first says that
 * the request has its turn there. What an answer has before its last line goes to `lines`. Rejects with the signal's reason when
 * nobody waits any more.
 */
export async function askLabCopyGate<K extends Asked>(
  gate: string,
  asked: LabCopyRequest & { readonly kind: K },
  signal: AbortSignal,
  interim: () => void,
  lines: AnswerLines = oneLine(),
): LabCopyAsked<K> {
  signal.throwIfAborted()
  const failed = (fault: LabCopyGateFault): Err<LabCopyGateFault> => {
    signal.throwIfAborted()
    return err(fault)
  }
  const response = await responseOf(gate, JSON.stringify(asked), signal, interim)
  if (isErr(response)) return failed(response.error)
  const pieces = response.value[Symbol.asyncIterator]()
  try {
    for (;;) {
      const next = await tryResultAsync(
        () => pieces.next(),
        cause => noAnswer('no_answer', cause),
      )
      if (isErr(next)) return failed(next.error)
      if (next.value.done === true) return answerIn(asked.kind, lines.end())
      const taken = await lines.take(next.value.value as Buffer)
      if (isErr(taken)) return failed(taken.error)
    }
  } finally {
    response.value.destroy()
  }
}

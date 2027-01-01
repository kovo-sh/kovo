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
  LabCopyRefusalKind,
  LabCopyRequest,
} from '../../../domain/lab-copies.ts'
import { isCopyId, isFrozenId } from '../../../domain/lab-copies.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

/** The gate gave no answer: it does not run, or it went away before it was done. */
export class LabCopyGateAway extends Error {
  static {
    brandAcrossModuleCopies(this, 'LabCopyGateAway')
  }

  constructor(cause: unknown) {
    super('The part of Kovo that makes private copies of a lab does not answer.', { cause })
    this.name = 'LabCopyGateAway'
  }
}

/** The gate runs and did answer, so what it was asked may be done or not. `what` never quotes the answer: it may hold rows. */
export class LabCopyAnswerUnreadable extends Error {
  constructor(what: string) {
    super('The part of Kovo that makes private copies of a lab gave an answer Kovo cannot read.', {
      cause: new Error(what),
    })
    this.name = 'LabCopyAnswerUnreadable'
  }
}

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

/** Takes an answer while it comes. `end`: the last line, which is the answer itself and has no end of its own. */
export interface AnswerLines {
  take(piece: Buffer): Promise<void>
  end(): string
}

/** The answer to everything but a `read` is one line. */
function oneLine(): AnswerLines {
  const pieces: Buffer[] = []
  return {
    take: async piece => void pieces.push(piece),
    end: () => Buffer.concat(pieces).toString('utf8'),
  }
}

/** What went wrong on this side while an answer came: the gate did nothing wrong. */
class NotTaken extends Error {}

function responseOf(
  gate: string,
  body: string,
  signal: AbortSignal,
  interim: () => void,
): Promise<IncomingMessage> {
  return new Promise((resolve, reject) => {
    const asked = request(gate, { method: 'POST', signal, agent: false }, resolve)
    asked.on('information', ({ statusCode }) => {
      if (statusCode === 102) interim()
    })
    asked.on('error', reject)
    asked.end(body)
  })
}

function answerIn(text: string): LabCopyAnswer {
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch {
    throw new LabCopyAnswerUnreadable('it is not JSON')
  }
  const read = answer.safeParse(raw)
  if (read.success) return read.data
  const faults = read.error.issues.map(({ code, path }) => `${code} at /${path.join('/')}`)
  throw new LabCopyAnswerUnreadable(`it is not in the form of an answer: ${faults.join(', ')}`)
}

/**
 * What the gate at `gate` answers; `interim` is called at each interim answer: the first says that the request has its
 * turn there. What an answer has before its last line goes to `lines`. Rejects with {@link LabCopyGateAway} when no
 * whole answer came, with {@link LabCopyAnswerUnreadable} when one came that is none, with what `lines` rejects with,
 * and with the signal's reason when nobody waits any more.
 */
export async function askLabCopyGate(
  gate: string,
  asked: LabCopyRequest,
  signal: AbortSignal,
  interim: () => void,
  lines: AnswerLines = oneLine(),
): Promise<LabCopyAnswer> {
  signal.throwIfAborted()
  try {
    const response = await responseOf(gate, JSON.stringify(asked), signal, interim)
    for await (const piece of response)
      await lines.take(piece as Buffer).catch((cause: unknown) => {
        throw new NotTaken('an answer of the gate was not taken', { cause })
      })
  } catch (err) {
    signal.throwIfAborted()
    throw err instanceof NotTaken ? err.cause : new LabCopyGateAway(err)
  }
  return answerIn(lines.end())
}

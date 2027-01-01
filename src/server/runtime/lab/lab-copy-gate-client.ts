/**
 * The server's side of the lab copy gate (`layer: runtime`): one request of the contract (`src/domain/lab-copies.ts`), one
 * answer. It sets no time limit of its own and hangs up when its signal fires, which ends the request at the gate too.
 */
import { request } from 'node:http'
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

const catalogRows = z.array(z.record(z.string(), z.string().nullable()))
const database = z.object({
  engine: z.enum(['postgres', 'mysql', 'mariadb', 'sqlite']),
  name: z.string(),
  catalog: z.object({
    ...{ columns: catalogRows, primaryKeys: catalogRows },
    ...{ foreignKeys: catalogRows, uniqueKeys: catalogRows },
  }),
  tables: z.array(
    z.object({
      name: z.string(),
      columns: z.array(z.string()),
      rows: z.array(z.array(z.string().nullable())),
    }),
  ),
  unreadable: z.array(z.string()),
})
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
    z.object({
      ...{ kind: z.literal('rows'), databases: z.array(database), everyDatabase: z.boolean() },
    }),
    z.object({ kind: z.literal('removed') }),
    z.object({ kind: z.literal('not_known') }),
  ]),
  z.object({ kind: z.enum(REFUSALS), reason: z.string() }),
])

function bodyOf(
  gate: string,
  body: string,
  signal: AbortSignal,
  begins: () => void,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const asked = request(gate, { method: 'POST', signal, agent: false }, response => {
      const chunks: Buffer[] = []
      response.on('data', (chunk: Buffer) => chunks.push(chunk))
      response.on('error', reject)
      response.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    })
    asked.on('information', ({ statusCode }) => {
      if (statusCode === 102) begins()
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
 * What the gate at `gate` answers; `begins` is called when the request has its turn there. Rejects with
 * {@link LabCopyGateAway} when no whole answer came, with {@link LabCopyAnswerUnreadable} when one came that is none, and
 * with the signal's reason when nobody waits any more.
 */
export async function askLabCopyGate(
  gate: string,
  asked: LabCopyRequest,
  signal: AbortSignal,
  begins: () => void,
): Promise<LabCopyAnswer> {
  signal.throwIfAborted()
  let text: string
  try {
    text = await bodyOf(gate, JSON.stringify(asked), signal, begins)
  } catch (err) {
    signal.throwIfAborted()
    throw new LabCopyGateAway(err)
  }
  return answerIn(text)
}

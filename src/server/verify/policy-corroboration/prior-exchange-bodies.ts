/**
 * How a `prior` row of the case file (a run-wide state change that may be the grant behind the access) and an
 * identity read show their recorded bodies. A run can seal hundreds of whole HTML pages beside one claim, so a body longer than the name of a file is put
 * on the pass's read-only `/kovo-shared` plane, whole, and the row names that file; a shorter one (most grant requests)
 * stays in the row. Nothing is cut either way.
 *
 * Blindness: every lead of the pass can list the directory, so a file is the redacted recorded body and nothing else, and
 * its name is the SHA-256 of its bytes: no lead, persona, step or verdict is written there, and a body several leads share
 * is one file.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import type { CaseBody, WithholdsPriorJudgment } from './blindness.ts'

/** The directory on the pass's shared plane. */
export const PRIOR_EXCHANGES_DIRNAME = 'prior-exchanges'

/** One recorded body as a file of `PRIOR_EXCHANGES_DIRNAME`. */
export type PriorExchangeBody = {
  /** SHA-256 of the file's bytes. */
  readonly name: string
  readonly text: string
} & WithholdsPriorJudgment

/** Where a reviewer's container reads the file. */
export const priorBodyPathOf = (name: string): string =>
  `/kovo-shared/${PRIOR_EXCHANGES_DIRNAME}/${name}`

/** The body as a file, or `null` when naming one would take no less room than the body itself. */
function spilledBodyOf(body: CaseBody): PriorExchangeBody | null {
  switch (body.kind) {
    case 'none':
    case 'binary':
      return null
    case 'full':
    case 'cut': {
      const { text } = body
      const name = createHash('sha256').update(text).digest('hex')
      return JSON.stringify(text).length > priorBodyPathOf(name).length ? { name, text } : null
    }
    default:
      return assertNever(body, 'CaseBody')
  }
}

interface RecordedBodies {
  readonly request: CaseBody
  readonly response: CaseBody
}

/** The files the `prior` rows and the identity reads of one case name, each once. */
export function priorExchangeBodiesOf({
  exchanges,
  actorIdentity,
  ownerIdentity,
}: {
  readonly exchanges: readonly (RecordedBodies & { readonly slot: string })[]
  readonly actorIdentity: readonly RecordedBodies[]
  readonly ownerIdentity: readonly RecordedBodies[]
}): readonly PriorExchangeBody[] {
  const files = new Map<string, PriorExchangeBody>()
  for (const { request, response } of [
    ...exchanges.filter(({ slot }) => slot === 'prior'),
    ...actorIdentity,
    ...ownerIdentity,
  ])
    for (const file of [spilledBodyOf(request), spilledBodyOf(response)])
      if (file !== null) files.set(file.name, file)
  return [...files.values()]
}

/** One side of a `prior` row or an identity read: what was recorded, then the body itself or the file that holds it. */
export function priorBodyLine(
  side: 'request' | 'response',
  body: CaseBody,
  contentType: string | null,
): string {
  const type = contentType === null ? '(none recorded)' : JSON.stringify(contentType)
  const head = `    ${side} content_type=${type}`
  switch (body.kind) {
    case 'none':
      return `${head}: (none recorded)`
    case 'binary':
      return `${head}: (binary; its bytes are not shown)`
    case 'full':
    case 'cut': {
      const cut = body.kind === 'cut' ? ' (cut; only this prefix was recorded)' : ''
      const file = spilledBodyOf(body)
      const shown = file === null ? JSON.stringify(body.text) : `file ${priorBodyPathOf(file.name)}`
      return `${head} bytes=${Buffer.byteLength(body.text)}${cut}: ${shown}`
    }
    default:
      return assertNever(body, 'CaseBody')
  }
}

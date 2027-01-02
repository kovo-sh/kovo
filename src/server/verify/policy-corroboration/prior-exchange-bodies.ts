/**
 * How the case file shows recorded bodies: in the row, or as a file on the pass's read-only `/kovo-shared` plane, whole,
 * that the row names. Nothing is cut either way.
 *
 * A run can seal hundreds of whole HTML pages beside one claim, so a body of a `prior` row (a run-wide state change that may
 * be the grant behind the access), of an `other` row (the attempt's remaining transcript) or of an identity read is a file as
 * soon as it is longer than the name of one. A body the claim itself cites stays in the row unless it is larger than one
 * inline shell reply, or unless the cited bodies together are larger than the largest one (`exchangeBodySpillPolicyOf`).
 *
 * Blindness: every lead of the pass can list the directory, so a file is the redacted recorded body and nothing else, and
 * its name is the SHA-256 of its bytes: no lead, persona, step or verdict is written there, and a body several leads share
 * is one file.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import {
  DEFAULT_SHELL_INLINE_BYTES,
  MAX_SHELL_INLINE_BYTES,
} from '../../core/budgets/run-safety-budgets-shell.ts'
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

type SlottedBodies = RecordedBodies & { readonly slot: string }

/** What the body takes in the case file when its row shows it. */
function inlineBytesOf(body: CaseBody): number {
  switch (body.kind) {
    case 'none':
    case 'binary':
      return 0
    case 'full':
    case 'cut':
      return Buffer.byteLength(JSON.stringify(body.text))
    default:
      return assertNever(body, 'CaseBody')
  }
}

/** The file that holds a body of an exchange row, or `null` when the row shows the body itself. */
export type ExchangeBodySpillPolicy = (slot: string, body: CaseBody) => PriorExchangeBody | null

/**
 * Which bodies of these rows are files. It rests on sizes and slots alone, never on row order, so every host draw of one
 * case names the same files. The probe is the exchange under review: only its own size moves a body of it out of the row.
 */
export function exchangeBodySpillPolicyOf(
  exchanges: readonly SlottedBodies[],
): ExchangeBodySpillPolicy {
  const isUncited = (slot: string): boolean => slot === 'prior' || slot === 'other'
  const citedInlineBytes = exchanges
    .filter(({ slot }) => !isUncited(slot))
    .flatMap(({ request, response }) => [inlineBytesOf(request), inlineBytesOf(response)])
    .filter(bytes => bytes <= DEFAULT_SHELL_INLINE_BYTES)
    .reduce((sum, bytes) => sum + bytes, 0)
  const citedOverflow = citedInlineBytes > MAX_SHELL_INLINE_BYTES
  return (slot, body) =>
    isUncited(slot) ||
    (citedOverflow && slot !== 'probe') ||
    inlineBytesOf(body) > DEFAULT_SHELL_INLINE_BYTES
      ? spilledBodyOf(body)
      : null
}

/** The files the exchange rows and the identity reads of one case name, each once. */
export function priorExchangeBodiesOf({
  exchanges,
  actorIdentity,
  ownerIdentity,
}: {
  readonly exchanges: readonly SlottedBodies[]
  readonly actorIdentity: readonly RecordedBodies[]
  readonly ownerIdentity: readonly RecordedBodies[]
}): readonly PriorExchangeBody[] {
  const spillOf = exchangeBodySpillPolicyOf(exchanges)
  const named = [
    ...exchanges.flatMap(r => [spillOf(r.slot, r.request), spillOf(r.slot, r.response)]),
    ...[...actorIdentity, ...ownerIdentity].flatMap(r => [
      spilledBodyOf(r.request),
      spilledBodyOf(r.response),
    ]),
  ]
  const files = new Map<string, PriorExchangeBody>()
  for (const file of named) if (file !== null) files.set(file.name, file)
  return [...files.values()]
}

/** One side of a `prior` row or an identity read, or a side of any row that names a file: what was recorded, then the body itself or the file that holds it. */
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

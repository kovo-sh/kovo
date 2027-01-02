/**
 * Makes, checks and prints the sealed ids of a lab (`layer: core`). To the compiler a sealed id is no text, so it cannot
 * be mixed up with a scan id or a container name; at run time it is an ordinary string.
 *
 *   - `LabRunId`: the id a lab was started under. A scan that adopted the lab has another id, and keeps it as text.
 *   - `LabForkId`: the id of one private copy of a lab.
 *
 * Another id takes its type in `src/shared/brands.ts`, its owner in `scripts/brand-registry.json` and one line below.
 */
import { randomBytes } from 'node:crypto'
import type { LabForkId, LabRunId } from '../../../shared/brands.ts'
import { err, ok, unwrapOrThrow } from '../fx/result.ts'
import type { Result } from '../fx/result.ts'

type LabId = LabRunId | LabForkId

/** Why a text is no id of its kind: it is empty, or not spelled like one. */
export interface MalformedLabId {
  readonly kind: 'malformed_lab_id'
  readonly message: string
}

interface LabIdKind<Id extends LabId> {
  /** The id that outside text names. */
  read(raw: unknown): Result<Id, MalformedLabId>
  /** As `read`, where a malformed id is a fault: it throws. */
  of(raw: unknown): Id
  /** A new id, which nobody can guess: `<prefix>-<16 hex digits>`. */
  fresh(prefix: string): Id
}

function labIds<Id extends LabId>(
  shape: RegExp,
  refusal: (shown: string) => string,
): LabIdKind<Id> {
  const isId = (raw: unknown): raw is Id => typeof raw === 'string' && shape.test(raw)
  const read = (raw: unknown): Result<Id, MalformedLabId> =>
    isId(raw)
      ? ok(raw)
      : err({ kind: 'malformed_lab_id', message: refusal(String(raw).slice(0, 64)) })
  const of = (raw: unknown): Id => unwrapOrThrow(read(raw), ({ message }) => new Error(message))
  return { read, of, fresh: prefix => of(`${prefix}-${randomBytes(8).toString('hex')}`) }
}

// @syntactic-regex: canary `LAB_RUN_ID` — the alphabet of a container label that is also a file name, not a semantic classifier.
const LAB_RUN_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/
export const labRunIds = labIds<LabRunId>(
  LAB_RUN_ID,
  shown => `Invalid lab run id "${shown}": must match [A-Za-z0-9][A-Za-z0-9._:-]{0,127}.`,
)
// @syntactic-regex: canary `SAFE_LAB_FORK_ID` — host-minted fork id alphabet `[a-z0-9_-]`, not a semantic classifier.
const SAFE_LAB_FORK_ID = /^[a-z0-9][a-z0-9_-]{0,63}$/
export const labForkIds = labIds<LabForkId>(
  SAFE_LAB_FORK_ID,
  shown => `Unsafe lab fork id "${shown}" rejected.`,
)

/** The text of a sealed id, for what leaves the program: a label, a file name, a database column, a message. */
export const textOf = (id: LabId): string => String(id)

/**
 * What a run event says of a thrown review step, and how a fault of one lead stays that lead's own: its siblings are still
 * read, settled and argued, by the streaming review and by the close alike.
 */
import { ContractViolationError } from '../core/contracts/index.ts'
import type { NamedSecret } from '../core/redact/redact-types.ts'
import { redact } from '../redact.ts'
import { TURN_ERROR_REASON_MAX_CHARS } from '../run-safety-budgets.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import { reviewEvent } from './pinned-repo-reviewer.ts'
import type { RunEvidence } from './run-evidence.ts'

/** A step of the Tier 2 review failed: `{ step, leadId?, errorName, errorMessage, errorFrame, ciExitPolicy }`. */
export const TIER2_STREAM_FAULT_EVENT = 'policy.tier2_stream.fault'

type FaultSession = Parameters<typeof reviewEvent>[0] & { readonly secrets: readonly NamedSecret[] }

/** Receives a lead whose own step threw. It rethrows what no lead may absorb. */
export type OnLeadFault = (lead: StoredVerificationLead, error: unknown) => void

/** `src/a.ts:12` of a stack line's `file:line:column`, never a host directory. `null`: a native frame, which names no line. */
function locationOf(frame: string): string | null {
  const open = frame.lastIndexOf('(')
  const place = open < 0 ? frame.slice('at '.length) : frame.slice(open + 1, frame.lastIndexOf(')'))
  const parts = place.split(':')
  const [line, column] = parts.slice(-2)
  if (parts.length < 3 || !Number.isInteger(Number(line)) || !Number.isInteger(Number(column)))
    return null
  const file = parts.slice(0, -2).join(':')
  const source = file.lastIndexOf('/src/')
  return `${file.slice((source < 0 ? file.lastIndexOf('/') : source) + 1)}:${line}`
}

function topFrameOf({ stack = '', message }: Error): string | null {
  // The header repeats the message, whose own lines are no frames.
  const at = message === '' ? -1 : stack.indexOf(message)
  for (const line of stack.slice(at < 0 ? 0 : at + message.length).split('\n')) {
    const frame = line.trim()
    const location = frame.startsWith('at ') ? locationOf(frame) : null
    if (location !== null) return location
  }
  return null
}

/** A parser's `SyntaxError` quotes the text it could not read, which may be a recorded body. */
function messageOf(error: unknown, secrets: readonly NamedSecret[]): Record<string, unknown> {
  if (error instanceof SyntaxError) return { errorMessage: null, errorMessageWithheld: true }
  const message = redact(error instanceof Error ? error.message : String(error), secrets)
  if (message.length <= TURN_ERROR_REASON_MAX_CHARS) return { errorMessage: message }
  return {
    errorMessage: message.slice(0, TURN_ERROR_REASON_MAX_CHARS),
    ...{ truncated: true, detailChars: message.length },
    detailBudget: 'TURN_ERROR_REASON_MAX_CHARS',
  }
}

/** Records the fault of `step`. A store error's own text repeats the whole row, so its cause is named instead. */
export function reportReviewFault(
  session: FaultSession,
  step: string,
  error: unknown,
  about: { readonly leadId?: string } = {},
): void {
  const root = error instanceof Error && error.cause instanceof Error ? error.cause : error
  reviewEvent(session, TIER2_STREAM_FAULT_EVENT, `Streaming Tier 2 review: ${step} failed.`, {
    ...{ step, ...about },
    errorName: error instanceof Error ? error.name : typeof error,
    ...messageOf(root, session.secrets),
    errorFrame: root instanceof Error ? topFrameOf(root) : null,
    ciExitPolicy: 0,
  })
}

/** Records the fault of one lead, so its siblings go on. A broken runtime contract is the run's own fault: rethrown. */
export function reportLeadFault(
  session: FaultSession,
  step: string,
  { id }: StoredVerificationLead,
  error: unknown,
): void {
  if (error instanceof ContractViolationError) throw error
  reportReviewFault(session, step, error, { leadId: id })
}

/** Reads back every witness of `leads`, one capsule per step; returns the leads whose witnesses did not throw. */
export function* readWitnessesOf(
  evidence: Pick<RunEvidence, 'readWitnessesInSteps'>,
  leads: readonly StoredVerificationLead[],
  onLeadFault: OnLeadFault,
): Generator<void, readonly StoredVerificationLead[]> {
  const read: StoredVerificationLead[] = []
  for (const lead of leads)
    try {
      yield* evidence.readWitnessesInSteps([lead])
      read.push(lead)
    } catch (error) {
      onLeadFault(lead, error)
    }
  return read
}

/** What "Copy prompt" says of a failed step, a rejected proof attempt and a review, loaded when the button is clicked. */
import type { RunTimeline } from '../../../../src/actions/run-timeline.ts'
import {
  argumentsPreview,
  type FileContent,
  type FoldedText,
  type LongText,
  sizeText,
  type WholeText,
} from '../../shared.ts'
import type { PromptPage } from '../copy-prompt-button.tsx'
import type { CopyPromptSubject, PromptAgent, Recorded, ReviewerIssue } from '../copy-prompt.ts'
import { dropSentence, rejectSentence, type Attempt } from './attempt-reasons.ts'
import { words } from './post-loop-rows.ts'
import type { AgentChat, LoopStepPage, ReviewOutline, TimelineStepPage } from './shown-answers.ts'

async function ask<T>(path: string, signal: AbortSignal): Promise<T> {
  const response = await fetch(path, { signal, cache: 'no-store' })
  if (!response.ok) throw new Error(`The server answered ${response.status}.`)
  return (await response.json()) as T
}
const runPath = (runId: string, ...rest: readonly string[]): string =>
  `/api/runs/${[runId, ...rest].map(encodeURIComponent).join('/')}`

const wholeOf = async (text: LongText, signal: AbortSignal): Promise<string> =>
  typeof text === 'string' ? text : (await ask<WholeText>(text.href, signal)).text

// --- A failed step ---------------------------------------------------------------------------------------------------

type StepError = Extract<TimelineStepPage['row']['state'], { kind: 'failed' }>['error']

function phaseOf(page: TimelineStepPage): string {
  if (!('phase' in page)) return 'Turn-0'
  return page.phase === 'end_the_loop' ? 'End the loop' : 'Tier 2 policy reviewer'
}

export function failedStepSubject(page: TimelineStepPage, error: StepError): CopyPromptSubject {
  const { row, parent, detail } = page
  return {
    ...{ kind: 'failed_step', stepId: row.stepId, error },
    path: [phaseOf(page), parent.name, row.name],
    details: detail === null ? null : { text: detailLines(detail).join('\n'), file: null },
  }
}

const isFolded = (value: object): value is FoldedText => 'preview' in value && 'href' in value

/** A step's details as `name: value` lines, without what was not recorded. */
function detailLines(value: unknown): string[] {
  if (value === null || value === undefined) return []
  if (typeof value !== 'object') return String(value).split('\n')
  if (isFolded(value))
    return [
      ...value.preview.split('\n'),
      `[only its start: ${sizeText(value.bytes)} in all, on the step's page]`,
    ]
  const under = (name: string, item: unknown): string[] => {
    const lines = detailLines(item)
    if (lines.length === 0) return []
    return lines.length === 1 && typeof item !== 'object'
      ? [`${name} ${lines[0]}`]
      : [name, ...lines.map(line => `  ${line}`)]
  }
  return Array.isArray(value)
    ? value.flatMap(item => under('-', item))
    : Object.entries(value).flatMap(([name, item]) => under(`${name}:`, item))
}

// --- A rejected proof attempt ----------------------------------------------------------------------------------------

type About = Extract<TimelineStepPage, { about: unknown }>['about']
type ProofFacts = Extract<
  NonNullable<Extract<LoopStepPage['detail'], { kind: 'tool_called' }>['facts']>,
  { kind: 'proof' }
>
type Rejected = Extract<LoopStepPage['row']['result'], { kind: 'rejected' }>
type ProofRequest = Extract<ProofFacts['requests'], { kind: 'recorded' }>['round1'][number]

interface FoundProof {
  readonly facts: ProofFacts
  readonly result: Rejected
  readonly turn: PromptAgent['turn']
}

const requestsOf = ({ requests }: ProofFacts): readonly ProofRequest[] =>
  requests.kind === 'recorded' ? [...requests.round1, ...requests.round2] : []

/** The one proof call that sent the attempt's request. Null when the records do not say which it was. */
async function proofOf(
  runId: string,
  agentId: string,
  { probeExchangeId, reasonCode }: Attempt,
  signal: AbortSignal,
): Promise<FoundProof | null> {
  const { turns, turnCount } = await ask<AgentChat>(
    runPath(runId, 'timeline', 'agents', agentId),
    signal,
  )
  const calls = turns.flatMap(({ position, state, steps }) =>
    steps.flatMap(({ row: { stepId, result } }) =>
      result?.kind === 'rejected' && result.reasonCode === reasonCode
        ? [{ stepId, result, position, at: state.kind === 'recorded' ? state.startedAt : null }]
        : [],
    ),
  )
  const read = await Promise.all(
    calls.map(async ({ stepId, result, position, at }): Promise<FoundProof[]> => {
      const { detail } = await ask<LoopStepPage>(runPath(runId, 'timeline', stepId), signal)
      const facts = 'facts' in detail ? detail.facts : null
      if (facts?.kind !== 'proof') return []
      if (!requestsOf(facts).some(({ exchangeId }) => exchangeId === probeExchangeId)) return []
      return [{ facts, result, turn: { position, count: turnCount, at } }]
    }),
  )
  const [found, ...others] = read.flat()
  return found && others.length === 0 ? found : null
}

/** A script Kovo saved among the run's files. */
async function scriptOf(
  runId: string,
  script: ProofFacts['script'],
  signal: AbortSignal,
): Promise<Recorded | null> {
  if (script === null) return null
  const file = `scratch/${runId}/${script.path}`
  const path = `${runPath(runId, 'files')}?${new URLSearchParams({ path: file })}`
  const content = await ask<FileContent>(path, signal)
  return content.kind === 'text' ? { text: content.text, file } : null
}

function decisionOf(attempt: Attempt): string {
  switch (attempt.disposition) {
    case 'kept':
      return 'kept as a lead'
    case 'alternate':
      return 'kept beside another attempt on the same lead'
    case 'dropped': {
      const { dropReason, unregisteredCode } = attempt
      const code = [dropReason, unregisteredCode].filter(Boolean).join(': ')
      const text = dropSentence(dropReason)
      return `dropped: ${text === null ? code : `${text} (${code})`}`
    }
  }
}

const requestLine = ({ method, path, persona, status, exchangeId }: ProofRequest): string =>
  `${method} ${path} · ${persona} · ${status} · request ${exchangeId}`

function requestLines({ requests }: ProofFacts): string | null {
  if (requests.kind !== 'recorded') return null
  const round = (name: string, own: readonly ProofRequest[]) =>
    own.length ? [`${name}:`, ...own.map(request => `- ${requestLine(request)}`)] : []
  return [...round('Round 1', requests.round1), ...round('Round 2', requests.round2)].join('\n')
}

function kernelText({ kisSnapshotId, reasonCode }: Attempt, result: Rejected | null): string {
  const witness = result?.witness
  return [
    reasonCode ? `rejected: ${reasonCode}` : 'rejected',
    ...(witness
      ? [
          `round ${witness.round}${witness.stage === null ? '' : `, stage ${witness.stage}`}`,
          `host witness: ${witness.kind}`,
        ]
      : []),
    `snapshot ${kisSnapshotId}`,
  ].join(' · ')
}

export async function rejectedProofSubject(
  {
    runId,
    stepId,
    attempt,
    about,
  }: {
    readonly runId: string
    readonly stepId: string
    readonly attempt: Attempt
    readonly about: About
  },
  signal: AbortSignal,
): Promise<CopyPromptSubject> {
  const { probeExchangeId, operationKey, origin, oracle, reasonCode } = attempt
  const agent = probeExchangeId === null ? undefined : about.agents[probeExchangeId]
  const proof = agent ? await proofOf(runId, agent.id, attempt, signal) : null
  const target = [operationKey, origin].filter(Boolean).join(' at ')
  const mode = proof?.facts.mode ?? null
  return {
    ...{ kind: 'rejected_proof', stepId, target: target || null },
    agent: agent ? { id: agent.id, name: agent.name, turn: proof?.turn ?? null } : null,
    check: mode === null ? oracle : `${oracle}, mode ${mode}`,
    reason: { code: reasonCode, text: rejectSentence(about.rejectClasses[reasonCode]) },
    decision: decisionOf(attempt),
    script: proof ? await scriptOf(runId, proof.facts.script, signal) : null,
    requests:
      (proof && requestLines(proof.facts)) ??
      (probeExchangeId === null ? null : `request ${probeExchangeId}`),
    kernel: kernelText(attempt, proof?.result ?? null),
  }
}

// --- A review --------------------------------------------------------------------------------------------------------

type Verdict = Exclude<ReviewOutline['verdict'], { kind: 'not_recorded' } | null>

/** The verdict as the reviewer gave it: the arguments of the call that was sent back, or the one on record. */
export type SubmittedVerdict =
  | { readonly kind: 'call'; readonly arguments: LongText }
  | { readonly kind: 'card'; readonly verdict: Verdict }

async function verdictText(submitted: SubmittedVerdict, signal: AbortSignal): Promise<string> {
  if (submitted.kind === 'call') return argumentsPreview(await wholeOf(submitted.arguments, signal))
  const { label, violationCase, steelmanDefense, facts, citations } = submitted.verdict
  const [argument, defence] = await Promise.all([
    wholeOf(violationCase, signal),
    wholeOf(steelmanDefense, signal),
  ])
  return [
    words(label).toLowerCase(),
    `The argument: ${argument}`,
    `The best defence: ${defence}`,
    ...citations.map(({ path, startLine, endLine, role, check }) => {
      const refused = check?.kind === 'rejected' ? `, not accepted: ${words(check.reason)}` : ''
      return `Cites ${path}:${startLine}-${endLine} (${words(role)})${refused}`
    }),
    ...Object.entries(facts).map(([name, value]) => `${name}: ${value}`),
  ].join('\n')
}

export async function reviewerSubject(
  { run: { runId }, agentId }: PromptPage,
  {
    issue,
    why,
    verdict,
  }: {
    readonly issue: ReviewerIssue
    readonly why: LongText
    readonly verdict: SubmittedVerdict | null
  },
  signal: AbortSignal,
): Promise<CopyPromptSubject> {
  const [{ phases }, wholeWhy, submitted] = await Promise.all([
    ask<RunTimeline>(runPath(runId, 'timeline'), signal),
    wholeOf(why, signal),
    verdict && verdictText(verdict, signal),
  ])
  const lead = phases
    .flatMap(phase => (phase.kind === 'post_loop' ? phase.passes : []))
    .flatMap(({ leads }) => leads)
    .find(({ reviewId }) => reviewId !== null && reviewId === agentId)
  const route = [lead?.operation, lead?.origin].filter(Boolean).join(' at ')
  return {
    ...{ kind: 'reviewer_issue', issue, why: wholeWhy },
    agent: agentId === null ? null : { id: agentId, name: 'reviewer', turn: null },
    lead: lead ? { route: route || null, vulnClass: lead.vulnClass } : null,
    verdict: submitted === null ? null : { text: submitted, file: null },
  }
}

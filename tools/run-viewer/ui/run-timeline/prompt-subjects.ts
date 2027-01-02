/** What "Copy prompt" says at each place of a run's timeline and chats, loaded when the button is clicked. */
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
import type {
  CopyPromptSubject,
  EarlierTurn,
  PromptAgent,
  PromptError,
  Recorded,
  ReviewerIssue,
} from '../copy-prompt.ts'
import { dropSentence, rejectSentence, type Attempt } from './attempt-reasons.ts'
import { atomStatus, chatTitleOf, reasonOf, relayedCommand, resultLabel } from './model.ts'
import { statedVerdictText, words } from './post-loop-rows.ts'
import type {
  AgentChat,
  ChatStep,
  ChatTurn,
  LoopStepPage,
  ReviewOutline,
  TimelineStepPage,
} from './shown-answers.ts'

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
  const { verdict } = submitted
  const citations = verdict.citations.map(citation => {
    const { path, startLine, endLine, check } = citation
    const role = 'role' in citation ? ` (${words(citation.role)})` : ''
    const refused = check?.kind === 'rejected' ? `, not accepted: ${words(check.reason)}` : ''
    return `Cites ${path}:${startLine}-${endLine}${role}${refused}`
  })
  if (!('label' in verdict))
    return [
      statedVerdictText(verdict),
      `The argument: ${await wholeOf(verdict.reasoning, signal)}`,
      ...citations,
    ].join('\n')
  const [argument, defence] = await Promise.all([
    wholeOf(verdict.violationCase, signal),
    wholeOf(verdict.steelmanDefense, signal),
  ])
  return [
    words(verdict.label).toLowerCase(),
    `The argument: ${argument}`,
    `The best defence: ${defence}`,
    ...citations,
    ...Object.entries(verdict.facts).map(([name, value]) => `${name}: ${value}`),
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

// --- A failure in an agent's turns -----------------------------------------------------------------------------------

/** A turn of an agent's chat. */
export interface TurnPlace {
  readonly agentId: string
  /** 1-based place among all of the agent's turns. */
  readonly turn: number
}
export interface StepPlace extends TurnPlace {
  readonly stepId: string
}

/** How many turns the prompt of a dead agent tells of. */
const LAST_TURNS = 3

/** Up to `count` turns, the last of them `turn`, or the agent's newest when that is null. */
async function readTurns(
  runId: string,
  { agentId, turn }: { readonly agentId: string; readonly turn: number | null },
  count: number,
  signal: AbortSignal,
) {
  const range: Record<string, string> =
    turn === null
      ? { start: String(-count) }
      : { start: String(Math.max(0, turn - count)), end: String(turn) }
  const path = `${runPath(runId, 'timeline', 'agents', agentId)}?${new URLSearchParams(range)}`
  const [{ phases }, { turns, turnCount }] = await Promise.all([
    ask<RunTimeline>(runPath(runId, 'timeline'), signal),
    ask<AgentChat>(path, signal),
  ])
  const last = turns.at(-1)
  const agent: PromptAgent = {
    ...{ id: agentId, name: chatTitleOf(phases, agentId) },
    turn: last
      ? {
          ...{ position: last.position, count: turnCount },
          at: last.state.kind === 'recorded' ? last.state.startedAt : null,
        }
      : null,
  }
  return { phases, turns, agent }
}

/** The turn at `place` and the one before it. */
async function readTurn(runId: string, place: TurnPlace, signal: AbortSignal) {
  const { phases, turns, agent } = await readTurns(runId, place, 2, signal)
  const own = turns.find(({ position }) => position === place.turn)
  if (!own) throw new Error('This turn is no longer in the run’s records.')
  const before = turns.find(({ position }) => position === place.turn - 1) ?? null
  return { phases, agent, own, before }
}

/** The step that failed, with its error. */
function failedIn({ steps }: ChatTurn, stepId: string): { step: ChatStep; error: PromptError } {
  const step = steps.find(({ row }) => row.stepId === stepId)
  if (step?.row.state.kind !== 'failed') throw new Error('The run’s records hold no such failure.')
  return { step, error: step.row.state.error }
}

type Saved = Extract<ChatStep['detail'], { kind: 'tool_called' }>['saved']
const argumentsOf = async (saved: Saved, signal: AbortSignal): Promise<string | null> =>
  saved.kind === 'saved'
    ? argumentsPreview(await wholeOf(saved.value.arguments, signal))
    : null

/** A Kovo tool a shell command called: the tool's own words, that command, and the script it was given from elsewhere. */
async function relayedText(
  runId: string,
  { steps }: ChatTurn,
  stepId: string,
  parentStepId: string | null,
  signal: AbortSignal,
): Promise<string | null> {
  const { detail } = await ask<LoopStepPage>(runPath(runId, 'timeline', stepId), signal)
  if (detail.kind !== 'relayed_tool_called') return null
  const { toolName, argv, facts, stdin } = detail
  const shell = steps.find(({ row }) => row.stepId === parentStepId)?.detail
  const command = shell?.kind === 'tool_called' ? await argumentsOf(shell.saved, signal) : null
  const script = facts?.kind === 'probe' || facts?.kind === 'proof' ? facts.script : null
  const given = (await scriptOf(runId, script ?? stdin, signal))?.text ?? null
  return [
    relayedCommand(toolName, argv),
    ...(command === null ? [] : ['Called by this shell command:', command]),
    ...(given === null || command?.includes(given.trim()) ? [] : ['It was given:', given]),
  ].join('\n')
}

/** What was run in a step that failed. Of a step that ran no command, what it was instead. */
async function commandOf(
  runId: string,
  turn: ChatTurn,
  { row: { stepId, name }, detail }: ChatStep,
  signal: AbortSignal,
): Promise<Recorded | null> {
  const text = async (): Promise<string | null> => {
    switch (detail.kind) {
      case 'tool_called': {
        const given = await argumentsOf(detail.saved, signal)
        return given === null ? name : `${name}: ${given}`
      }
      case 'relayed_tool_called':
        return relayedText(runId, turn, stepId, detail.parentStepId, signal)
      case 'model_asked':
        return 'none: the model call itself failed'
      case 'context_restarted':
      case 'updates_read':
      case 'verdict_sent_back':
        return `none: this step of Kovo’s own failed: ${name}`
    }
  }
  const own = await text()
  return own === null ? null : { text: own, file: null }
}

function outcomeOf({ state, result }: ChatStep['row']): string {
  if (state.kind === 'failed') {
    const { code, name, message } = state.error
    return `failed: ${code ?? name}: ${message}`
  }
  if (result === null) return atomStatus({ state }).label
  return [resultLabel(result), reasonOf(result)].filter(Boolean).join(': ')
}

/** What the agent said and did in a turn, and what came of it. */
async function earlierTurn(turn: ChatTurn, signal: AbortSignal): Promise<EarlierTurn> {
  const lines = await Promise.all(
    turn.steps.map(async ({ row, detail }): Promise<string[]> => {
      switch (detail.kind) {
        case 'model_asked': {
          if (row.state.kind === 'failed') return [`Model call -> ${outcomeOf(row)}`]
          const { saved } = detail
          const reply = saved.kind === 'saved' ? await wholeOf(saved.value.reply, signal) : ''
          return reply.trim() ? [`Reply: ${reply}`] : []
        }
        case 'tool_called': {
          const given = await argumentsOf(detail.saved, signal)
          return [`${[row.name, given].filter(Boolean).join(': ')} -> ${outcomeOf(row)}`]
        }
        case 'relayed_tool_called':
          return [`- ${relayedCommand(row.name, detail.argv)} -> ${outcomeOf(row)}`]
        case 'verdict_sent_back':
          return [`Kovo sent the verdict back: ${await wholeOf(detail.reason, signal)}`]
        case 'context_restarted':
          return [`${row.name} -> ${outcomeOf(row)}`]
        case 'updates_read':
          return []
      }
    }),
  )
  return { name: turn.name, text: lines.flat().join('\n') }
}

export async function failedCommandSubject(
  { run: { runId } }: PromptPage,
  place: StepPlace,
  signal: AbortSignal,
): Promise<CopyPromptSubject> {
  const { agent, own, before } = await readTurn(runId, place, signal)
  const { step, error } = failedIn(own, place.stepId)
  return {
    ...{ kind: 'failed_command', agent, error },
    command: await commandOf(runId, own, step, signal),
    before: before && (await earlierTurn(before, signal)),
  }
}

const isModelCall = ({ detail }: ChatStep): boolean => detail.kind === 'model_asked'

export async function modelCallFailedSubject(
  { run: { runId } }: PromptPage,
  place: StepPlace,
  signal: AbortSignal,
): Promise<CopyPromptSubject> {
  const { agent, own, before } = await readTurn(runId, place, signal)
  const { step, error } = failedIn(own, place.stepId)
  const attempt = own.steps.filter(isModelCall).indexOf(step) + 1
  // A failed call's record does not name its model.
  const model = [...(before?.steps ?? []), ...own.steps.slice(0, own.steps.indexOf(step))]
    .flatMap(({ detail }) => (detail.kind === 'model_asked' && detail.served ? [detail.served] : []))
    .at(-1)?.model
  return {
    ...{ kind: 'model_call_failed', agent, error, attempt },
    model: model ? `${model} (gave the last answer before this call)` : null,
    before: before && (await earlierTurn(before, signal)),
  }
}

export async function agentDiedSubject(
  { run: { runId } }: PromptPage,
  {
    agentId,
    turn,
    error,
    report,
  }: {
    readonly agentId: string
    /** Null: after its newest turn. */
    readonly turn: number | null
    readonly error: PromptError
    /** What it left behind, which has the full error. */
    readonly report: LongText | null
  },
  signal: AbortSignal,
): Promise<CopyPromptSubject> {
  const [{ turns, agent }, whole] = await Promise.all([
    readTurns(runId, { agentId, turn }, LAST_TURNS, signal),
    report === null ? '' : wholeOf(report, signal),
  ])
  return {
    ...{ kind: 'agent_died', agent },
    error: { ...error, message: [error.message, whole].filter(Boolean).join('\n') },
    lastTurns: await Promise.all(turns.map(own => earlierTurn(own, signal))),
  }
}

/** The failures the turn's line in the list counts, each with its whole error. */
export async function failedTurnSubject(
  { run: { runId } }: PromptPage,
  place: TurnPlace,
  signal: AbortSignal,
): Promise<CopyPromptSubject> {
  const { phases, agent, own } = await readTurn(runId, place, signal)
  const listed = phases
    .flatMap(phase => (phase.kind === 'loop' ? phase.agents : []))
    .find(({ id }) => id === place.agentId)
    ?.failedTurns.find(({ position }) => position === place.turn)
  if (!listed) throw new Error('The run’s records hold no such failed turn.')
  const failures = await Promise.all(
    listed.failures.map(async ({ stepId }) => {
      const { step, error } = failedIn(own, stepId)
      return { command: await commandOf(runId, own, step, signal), error }
    }),
  )
  return { kind: 'failed_turn', agent, failures }
}

/** What surrounds a reviewer's turns in the side chat: the case file, the verdict, its fact check, and where the lead came from. */
import type { ReactNode } from 'react'
import type { ChatStep, ReviewOutline } from './shown-answers.ts'
import { assertNever } from '../../../../src/shared/run-status.ts'
import { cn } from '../../../../src/components/run/tw.ts'
import { argumentsPreview, type LongText } from '../../shared.ts'
import { CopyPromptButton } from '../copy-prompt-button.tsx'
import type { ReviewerIssue } from '../copy-prompt.ts'
import { PageLink, type AgentLinks } from './agent-life-line.tsx'
import { Folded, Message, SUBTLE, TEXT } from './chat-message.tsx'
import { Explained } from './detail-parts.tsx'
import { isBlank, LongTextView } from './long-text.tsx'
import { fmtClock, fmtDuration } from './model.ts'
import { leadResult, leadStatus, statedVerdictText, words } from './post-loop-rows.ts'
import { reviewerSubject, type SubmittedVerdict } from './prompt-subjects.ts'
import { turnRowNote, type ReviewStep } from './review-turn-rows.ts'
import { skipSentence } from './skip-reasons.ts'
import { StatusLabel } from './timeline-table.tsx'

type Verdict = Exclude<ReviewOutline['verdict'], { kind: 'not_recorded' } | null>
type FactCheck = Extract<ReviewOutline['factCheck'], { kind: 'recorded' }>
type SecondReview = NonNullable<ReviewOutline['second']>
type Origin = Extract<ReviewOutline['teamOnly'], { kind: 'recorded' }>

const HEADING = 'm-0 text-[12.5px] font-medium text-fg'
const PARAGRAPH = cn('m-0', TEXT)

function Card({
  label,
  kind,
  part,
  action = null,
  children,
}: {
  label: string
  kind: string
  /** A button beside the label. */
  action?: ReactNode
  /** The name the timeline's rows open it by; null when no row does. */
  part: string | null
  children: ReactNode
}) {
  return (
    <section
      aria-label={label}
      data-review={kind}
      data-part={part ?? undefined}
      className={cn(
        'my-2.5 flex min-w-0 flex-col gap-1.5 rounded-[7px] border px-2.5 py-2 text-[12.5px] leading-[19px] text-fg',
        kind === 'sent-back' ? 'border-warn bg-warn-soft' : 'border-line-2 bg-panel',
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className={HEADING}>{label}</h3>
        {action}
      </div>
      {children}
    </section>
  )
}

/** Asks a coding agent about a verdict Kovo did not accept, or a review or fact check that failed. */
const IssuePrompt = ({
  about,
  ...given
}: {
  about: string
  issue: ReviewerIssue
  why: LongText
  verdict: SubmittedVerdict | null
}) => (
  <CopyPromptButton
    about={about}
    subject={(page, signal) => reviewerSubject(page, given, signal)}
  />
)

function Labelled({
  label,
  text,
  show,
}: {
  label: string
  text: LongText
  show?: (text: string) => string
}) {
  return (
    <div className="min-w-0">
      <span className="text-[11.5px] font-medium text-fg-subtle">{label}</span>
      <LongTextView text={text} show={show} className={PARAGRAPH} />
    </div>
  )
}

/**
 * Above the turns of a review: the timeline row that counts the turn in view. Always there, so that it never moves the turns.
 */
export function TurnRowNote({
  steps,
  turn,
}: {
  steps: readonly ReviewStep[]
  turn: number | null
}) {
  const note = turnRowNote(steps, turn)
  return (
    <div
      data-testid="turn-row-note"
      className="flex-none border-b border-line px-3.5 py-1.5 text-[12px] leading-[17px] text-fg-muted"
    >
      <p className="m-0 font-medium">{note?.title ?? 'Current turn'}</p>
      <p className="m-0">{note?.text ?? 'Its time is not recorded yet.'}</p>
    </div>
  )
}

export function ReviewOpening({
  review: { opening, verdict },
  turnCount,
}: {
  review: ReviewOutline
  turnCount: number
}) {
  return (
    <div data-part="first" className="flex flex-col gap-2.5 py-2.5">
      {'caseFile' in opening ? (
        <Message from="kovo" speaker="Kovo, the case file">
          <LongTextView text={opening.caseFile} className={PARAGRAPH} />
          <Folded title="Instructions" text={opening.system} />
        </Message>
      ) : (
        <p className={SUBTLE}>Case file: not recorded</p>
      )}
      {turnCount === 0 && (
        // A review without a verdict may have ended before its first turn, as one refused by the budget does.
        <p className={SUBTLE}>
          {verdict === null
            ? 'No turn of the reviewer was recorded.'
            : 'The reviewer’s conversation: not recorded'}
        </p>
      )}
    </div>
  )
}

/** Where the second review of one case starts: what follows is a new reviewer on its own case file. */
export function SecondReviewOpening({ second: { caseFile, startedAt } }: { second: SecondReview }) {
  return (
    <section
      aria-label="Second review"
      data-part={`second-${startedAt}`}
      className="flex flex-col gap-2.5 pb-4">
      <h3
        data-review="second"
        className="m-0 border-t-2 border-line-2 pt-2.5 text-[12.5px] font-medium text-fg"
      >
        Second review: the first did not read every line its sibling reviews cited
      </h3>
      <p className={cn(SUBTLE, 'tabular-nums')}>{fmtClock(startedAt)}</p>
      <Message from="kovo" speaker="Kovo, the second case file">
        <LongTextView text={caseFile} className={PARAGRAPH} />
      </Message>
    </section>
  )
}

type SentBack = Extract<ChatStep['detail'], { kind: 'verdict_sent_back' }>

/** A verdict the reviewer had to correct. */
export function SentBackCard({ detail: { reason, saved } }: { detail: SentBack }) {
  return (
    <Card
      label="Verdict sent back for correction"
      kind="sent-back"
      part={null}
      action={
        <IssuePrompt
          about="verdict sent back"
          issue="verdict_sent_back"
          why={reason}
          verdict={
            saved.kind === 'saved' ? { kind: 'call', arguments: saved.value.arguments } : null
          }
        />
      }
    >
      <Labelled label="Kovo answered" text={reason} />
      {saved.kind === 'saved' ? (
        <Folded title="The verdict as submitted" text={saved.value.arguments} show={argumentsPreview} />
      ) : (
        <p className={SUBTLE}>{saved.reason}</p>
      )}
    </Card>
  )
}

interface Links extends AgentLinks {
  readonly stepHref: (stepId: string) => string
  readonly onOpenStep: (stepId: string) => void
}

export function ReviewClosing({ review, ...links }: { review: ReviewOutline } & Links) {
  const { result, verdict, factCheck, sentBackRecorded, teamOnly } = review
  const submitted: SubmittedVerdict | null =
    verdict !== null && 'citations' in verdict ? { kind: 'card', verdict } : null
  const failure = resultIssue(result)
  const checkIssue = factCheck?.kind === 'recorded' ? factCheckIssue(factCheck.outcome) : null
  return (
    <div className="flex flex-col">
      {!sentBackRecorded && (
        <p className={SUBTLE}>Verdicts sent back for correction: not recorded</p>
      )}
      <Card
        label="Result"
        kind="result"
        part={null}
        action={failure && <IssuePrompt about="result" {...failure} verdict={submitted} />}
      >
        <Result review={review} />
      </Card>
      {verdict !== null && (
        <Card label="Verdict" kind="verdict" part={null}>
          {'citations' in verdict ? (
            <VerdictBody verdict={verdict} />
          ) : (
            <p className={SUBTLE}>The verdict: not recorded</p>
          )}
        </Card>
      )}
      {factCheck !== null && (
        <Card
          label="Fact check by a second model"
          kind="fact-check"
          part={factCheck.kind === 'recorded' ? `check-${factCheck.startedAt}` : null}
          action={
            checkIssue && <IssuePrompt about="fact check" {...checkIssue} verdict={submitted} />
          }
        >
          {factCheck.kind === 'recorded' ? (
            <FactCheckBody check={factCheck} />
          ) : (
            <p className={SUBTLE}>The fact check: not recorded</p>
          )}
        </Card>
      )}
      <Card label="For the team only" kind="team-only" part={null}>
        <p className={SUBTLE}>The reviewer never saw this.</p>
        {teamOnly.kind === 'recorded' ? (
          <OriginBody origin={teamOnly} {...links} />
        ) : (
          <p className="m-0">Where the lead came from: not recorded</p>
        )}
      </Card>
    </div>
  )
}

type Issue = { readonly issue: ReviewerIssue; readonly why: string }

/** Null for a result nothing went wrong with. A review the run's end cut off is no failure either. */
function resultIssue(result: ReviewOutline['result']): Issue | null {
  switch (result.kind) {
    case 'verdict_dropped':
    case 'failed_unusable_reply': {
      const issue = result.kind === 'verdict_dropped' ? 'verdict_dropped' : 'review_failed'
      return { issue, why: [result.reason, result.detail].filter(Boolean).join(': ') }
    }
    case 'failed_budget':
    case 'failed_model':
    case 'failed_request_size':
    case 'failed_host': {
      const { name, code, message } = result.error
      const why = [result.kind, name, code, message].filter(Boolean).join(': ')
      return { issue: 'review_failed', why }
    }
    case 'failed_timeout':
      return { issue: 'review_failed', why: `${result.kind}: the review ran out of time` }
    case 'flaw_seen_live':
    case 'flaw_source_only':
    case 'no_violation':
    case 'not_enough_evidence':
    case 'skipped':
    case 'merged':
    case 'interrupted':
    case 'not_reached':
    case 'running':
    case 'did_not_finish':
      return null
    default:
      return assertNever(result)
  }
}

/** Null for a check that accepted the verdict, or that the run's end cut off. */
function factCheckIssue(outcome: FactCheck['outcome']): Issue | null {
  const why = factCheckText(outcome)
  switch (outcome.kind) {
    case 'contradicted':
    case 'self_inconsistent':
    case 'not_established':
      return { issue: 'fact_check_rejected', why }
    case 'decode_failed':
    case 'unverifiable':
    case 'failed':
      return { issue: 'fact_check_failed', why }
    case 'consistent':
    case 'did_not_finish':
      return null
    default:
      return assertNever(outcome)
  }
}

/** Which of a case's two reviews its result is from. */
function decidedByText(decidedBy: SecondReview['decidedBy']): string {
  switch (decidedBy) {
    case 'first':
      return 'This result is from the first review: the second gave no usable answer.'
    case 'second':
      return 'This result is from the second review.'
    case 'not_recorded':
      return 'Which of the two reviews gave this result: not recorded'
    case null:
      return 'Neither review has given a final result.'
    default:
      return assertNever(decidedBy)
  }
}

function Result({ review: { result, advisoryFlaw, second } }: { review: ReviewOutline }) {
  const text = leadResult(result, () => 'another lead')
  const error = 'error' in result ? result.error.message : null
  const detail = 'detail' in result ? result.detail : null
  return (
    <>
      <p className="m-0 flex flex-wrap items-center gap-x-2">
        <StatusLabel status={leadStatus(result)} />
        {result.kind === 'skipped' ? (
          <span>
            <Explained text={skipSentence(result.reason)} code={result.reason} />
          </span>
        ) : (
          text
        )}
      </p>
      {second !== null && <p className="m-0">{decidedByText(second.decidedBy)}</p>}
      {(error ?? detail) !== null && (
        <p data-raw-text="" className={PARAGRAPH}>
          {error ?? detail}
        </p>
      )}
      {advisoryFlaw !== null && (
        <p className="m-0 text-warn-text">
          Advisory: a reviewer reported this flaw. Kovo did not prove it in the loop.
        </p>
      )}
    </>
  )
}

function VerdictBody({ verdict }: { verdict: Verdict }) {
  const { citations } = verdict
  return (
    <>
      {!('label' in verdict) ? (
        <>
          <p className="m-0">{statedVerdictText(verdict)}</p>
          <Labelled label="The argument" text={verdict.reasoning} />
        </>
      ) : (
        <>
          <p className="m-0">{words(verdict.label).toLowerCase()}</p>
          <Labelled label="The argument" text={verdict.violationCase} />
          <Labelled label="The best defence" text={verdict.steelmanDefense} />
        </>
      )}
      <span className="text-[11.5px] font-medium text-fg-subtle">Source lines it cites</span>
      <ul className="m-0 flex list-none flex-col gap-1 p-0">
        {citations.map(({ check, ...lines }, index) => (
          <li key={index} className="[overflow-wrap:anywhere]">
            <CitedLines lines={lines} />
            {check?.kind === 'rejected' && (
              <span className="text-danger"> not accepted: {words(check.reason)}</span>
            )}
          </li>
        ))}
        {!citations.length && <li>none</li>}
      </ul>
      {'facts' in verdict && Object.keys(verdict.facts).length > 0 && (
        <Folded
          title="Its other answers"
          text={Object.entries(verdict.facts)
            .map(([name, value]) => `${name}: ${value}`)
            .join('\n')}
        />
      )}
    </>
  )
}

function CitedLines({
  lines: { path, startLine, endLine, role },
}: {
  lines: Omit<FactCheck['citations'][number], 'role'> & { readonly role?: string }
}) {
  const range = startLine === endLine ? `${startLine}` : `${startLine}-${endLine}`
  return (
    <>
      <code className="font-mono text-[12px]">
        {path}:{range}
      </code>{' '}
      {role !== undefined && <span className="text-fg-muted">{words(role)}</span>}
    </>
  )
}

function FactCheckBody({ check }: { check: FactCheck }) {
  const { startedAt, durationMs, citations, prompts, answers, outcome } = check
  return (
    <>
      <p className={cn(SUBTLE, 'tabular-nums')}>
        {fmtClock(startedAt)} · {fmtDuration(durationMs)}
      </p>
      <p className="m-0">{factCheckText(outcome)}</p>
      {citations.length > 0 && (
        <ul className="m-0 flex list-none flex-col gap-1 p-0">
          {citations.map((lines, index) => (
            <li key={index} className="[overflow-wrap:anywhere]">
              <CitedLines lines={lines} />
            </li>
          ))}
        </ul>
      )}
      {prompts.map(({ system, user }, index) => (
        <Message key={index} from="kovo" speaker="Kovo">
          <Folded title="Instructions" text={system} />
          <Folded title="The claims and the cited lines" text={user} />
        </Message>
      ))}
      {!prompts.length && <p className={SUBTLE}>No model was asked.</p>}
      {answers.map(({ answer }, index) => (
        <Message key={index} from="agent" speaker="Fact checker">
          {answer.kind === 'failed' ? (
            <p className={cn(PARAGRAPH, 'text-danger')}>
              The model call failed: {answer.error.message}
            </p>
          ) : (
            <>
              {!isBlank(answer.text) ? (
                <LongTextView text={answer.text} className={PARAGRAPH} />
              ) : (
                !answer.toolCalls.length && (
                  <p className="m-0 italic text-fg-subtle">(empty reply)</p>
                )
              )}
              {answer.thinking && !isBlank(answer.thinking) && <Folded title="Reasoning" text={answer.thinking} />}
              {answer.toolCalls.map((call, at) => (
                <Labelled key={at} label={words(call.name)} text={call.arguments} show={argumentsPreview} />
              ))}
            </>
          )}
        </Message>
      ))}
    </>
  )
}

function factCheckText(outcome: FactCheck['outcome']): string {
  switch (outcome.kind) {
    case 'consistent':
      return 'The cited lines support the claims.'
    case 'contradicted':
      return `The cited lines contradict the claims: ${outcome.detail}`
    case 'self_inconsistent':
      return `The check contradicted itself: ${outcome.detail}`
    case 'not_established':
      return `The evidence does not establish the claims: ${outcome.detail}`
    case 'decode_failed':
    case 'unverifiable':
      return `The claims could not be checked: ${outcome.detail}`
    case 'failed':
      return `The check failed: ${outcome.error.message}`
    case 'did_not_finish':
      return 'The check did not finish.'
    default:
      return assertNever(outcome)
  }
}

function OriginBody({
  origin: { agent, from, attemptsStepId },
  stepHref,
  onOpenStep,
  agentHref,
  onOpenAgent,
}: { origin: Origin } & Links) {
  const agentId = agent?.id ?? null
  return (
    <>
      <p className="m-0">
        Agent:{' '}
        {agent === null ? (
          'not recorded'
        ) : agentId === null ? (
          agent.name
        ) : (
          <PageLink href={agentHref(agentId)} onOpen={() => onOpenAgent(agentId)}>
            {agent.name}
          </PageLink>
        )}
      </p>
      <p className={PARAGRAPH}>
        <OriginText from={from}>
          {attempt =>
            attemptsStepId === null ? (
              attempt
            ) : (
              <PageLink
                href={stepHref(attemptsStepId)}
                onOpen={() => onOpenStep(attemptsStepId)}
                stepId={attemptsStepId}
              >
                {attempt}
              </PageLink>
            )
          }
        </OriginText>
      </p>
    </>
  )
}

function OriginText({
  from,
  children: linked,
}: {
  from: Origin['from']
  children: (attempt: string) => ReactNode
}) {
  switch (from.kind) {
    case 'rejected_attempts': {
      const [own, ...others] = from.kisSnapshotIds
      return (
        <>
          Rejected proof attempt: {linked(own ?? 'not recorded')}
          {others.length > 0 && `, backed by ${others.join(', ')}`}
        </>
      )
    }
    case 'recorded_request':
      return `Recorded request that no proof attempt covers: ${from.exchangeId}`
    case 'board_post':
      return 'Posted on the leads board.'
    default:
      return assertNever(from)
  }
}

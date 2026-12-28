/** What one step of "Disconnect from the target" or "Prepare the review" shows below its times. */
import type { ReactNode } from 'react'
import type { TimelineStepPage } from '../../../../src/actions/run-timeline.ts'
import { assertNever } from '../../../../src/shared/run-status.ts'
import { fmtN, plural } from '../../../../src/components/run/format.ts'
import { Block, Explained, Facts, NOTE, Table, Text } from './detail-parts.tsx'
import { fmtSpan } from './model.ts'
import { skipSentence } from './skip-reasons.ts'

type Page = Extract<TimelineStepPage, { phase: 'post_loop_review' }>
type Detail = Extract<
  NonNullable<Page['detail']>,
  {
    kind:
      | 'disconnect_step'
      | 'source_pinned'
      | 'reviewers_ready'
      | 'code_graph'
      | 'leads_planned'
      | 'case_files_written'
  }
>
type Lead = Extract<Detail, { kind: 'leads_planned' }>['leads'][number]

const usd = (value: number): string => `$${value.toFixed(4)}`

export function PassStepBody({ detail }: { detail: Detail }) {
  switch (detail.kind) {
    case 'disconnect_step':
      return <p className={NOTE}>Nothing after this step reaches the target.</p>
    case 'source_pinned': {
      const { outcome } = detail
      if (outcome.kind !== 'pinned') return null
      return (
        <Facts
          rows={[
            ['Every reviewer reads', outcome.store === 'repo_git' ? 'a commit' : 'a snapshot'],
            [outcome.store === 'repo_git' ? 'Commit' : 'Snapshot', <code key="id">{outcome.commit}</code>],
          ]}
        />
      )
    }
    case 'reviewers_ready': {
      const { model, lanes, maxWallMs, budget } = detail.reviewers
      return (
        <Facts
          rows={[
            ['Model', model],
            ['At work at once', plural(lanes, 'reviewer')],
            ['Time limit', fmtSpan(maxWallMs)],
            ['Budget left', `${usd(budget.remainingUsd)} of ${usd(budget.limitUsd)}`],
          ]}
        />
      )
    }
    case 'code_graph': {
      const { outcome } = detail
      if (outcome.kind !== 'built') return null
      return (
        <Facts
          rows={[
            ['Files', fmtN(outcome.fileCount)],
            ['Files with parse errors', fmtN(outcome.parseErrorFileCount)],
          ]}
        />
      )
    }
    case 'leads_planned':
      return <Plan leads={detail.leads} />
    case 'case_files_written':
      return (
        <>
          {detail.systems.map((system, index) => (
            <Text
              key={index}
              title={detail.systems.length > 1 ? `Instructions ${index + 1}` : 'Instructions'}
              text={system}
            />
          ))}
          {detail.cases.map(({ packetSha256, system, caseFile }, index) => (
            <Text
              key={packetSha256}
              title={
                `Case file ${index + 1} of ${detail.cases.length}` +
                (detail.systems.length > 1 ? `, with instructions ${system + 1}` : '')
              }
              text={caseFile}
            />
          ))}
        </>
      )
    default:
      return assertNever(detail)
  }
}

function Plan({ leads }: { leads: readonly Lead[] }) {
  const names = new Map(leads.map(({ leadId, operation }) => [leadId, operation]))
  const decided = ({ decision }: Lead): ReactNode => {
    switch (decision.kind) {
      case 'reviewed':
        return decision.review === 'sealed_effect'
          ? 'reviewed, with recorded traffic'
          : 'reviewed, from the source alone'
      case 'skipped':
        return (
          <>
            skipped: <Explained text={skipSentence(decision.reason)} code={decision.reason} />
            {decision.detail && <p className={NOTE}>{decision.detail}</p>}
          </>
        )
      case 'merged':
        return `skipped: same question as ${names.get(decision.into) ?? 'another lead'}`
      default:
        return assertNever(decision)
    }
  }
  return (
    <Block title={plural(leads.length, 'lead')}>
      {leads.length ? (
        <Table
          head={['Lead', 'Target', 'Kind of flaw', 'Came from', 'Decision']}
          rows={leads.map(lead => [
            lead.operation ?? 'not named',
            lead.origin ?? 'not named',
            lead.vulnClass ?? 'not named',
            lead.source === 'stored_lead' ? 'a rejected attempt or request' : 'an agent’s post',
            decided(lead),
          ])}
        />
      ) : (
        <p className={NOTE}>There was no lead to review.</p>
      )}
    </Block>
  )
}

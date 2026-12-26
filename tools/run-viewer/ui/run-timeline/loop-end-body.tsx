/** What one step of "End the loop" shows below its times. */
import type { LoopEndPage } from '../../../../src/actions/run-timeline.ts'
import { assertNever } from '../../../../src/shared/run-status.ts'
import { plural } from '../../../../src/components/run/format.ts'
import { leadsText } from './agent-life.ts'
import { Block, NOTE, Table } from './detail-parts.tsx'
import { agentResult, groupStatus } from './model.ts'
import { StatusLabel } from './timeline-table.tsx'

type Detail = NonNullable<LoopEndPage['detail']>
type DetailOf<K extends Detail['kind']> = Extract<Detail, { kind: K }>
type Agent = DetailOf<'remaining_agents_stopped'>['agents'][number]
type Verdict = DetailOf<'open_proofs_settled'>['proofs'][number]['verdict']

export function LoopEndBody({ detail }: { detail: Detail | null }) {
  switch (detail?.kind) {
    case undefined:
      return null
    case 'stop_reason_recorded':
      return <p className={NOTE}>{WHY[detail.reason]}</p>
    case 'remaining_agents_stopped': {
      const { agents } = detail
      if (!agents.length)
        return <p className={NOTE}>No finder or prover was still working when the loop stopped.</p>
      return (
        <Block title={`Still working when the loop stopped, ${plural(agents.length, 'agent')}`}>
          <Table
            head={['Agent', 'Working on', 'Status', 'Result']}
            rows={agents.map(({ agentId, row, work }) => [
              agentId,
              workText(work),
              row ? <StatusLabel key="status" status={groupStatus(row.state)} /> : 'not recorded',
              row ? agentResult(row) : 'not recorded',
            ])}
          />
        </Block>
      )
    }
    case 'open_proofs_settled': {
      const { proofs } = detail
      if (!proofs.length)
        return <p className={NOTE}>No proof attempt was still running when the loop stopped.</p>
      return (
        <Block title={`Still running when the loop stopped, ${plural(proofs.length, 'attempt')}`}>
          <Table
            head={['Agent', 'Target', 'Checked for', 'Verdict']}
            rows={proofs.map(({ agent, target, oracle, verdict }) => [
              ...[agent, target ?? 'none named', oracle, verdictText(verdict)],
            ])}
          />
        </Block>
      )
    }
    case 'results_saved':
      return <Results detail={detail} />
    default:
      return assertNever(detail)
  }
}

const WHY: Record<DetailOf<'stop_reason_recorded'>['reason'], string> = {
  finished: 'The Root finished the scan.',
  deadline: 'The run’s deadline passed.',
  budget: 'The run’s budget was spent.',
  target_unreachable: 'The target stopped answering.',
  run_stopped: 'The run was stopped from outside the loop.',
  empty_replies: 'The model kept answering the Root with nothing.',
  error: 'The run hit an error it could not go on from.',
}

function workText(work: Agent['work']): string {
  if (work === null) return 'not recorded'
  const { role, area, route, lead } = work
  return lead ? `${role}: ${leadsText([{ seq: lead.seq, route }])}` : `${role}: ${area}`
}

function verdictText(verdict: Verdict): string {
  switch (verdict.kind) {
    case 'confirmed':
      return `confirmed (receipt ${verdict.receiptId})`
    case 'rejected':
      return `rejected in round ${verdict.witness.round}: ${verdict.reasonCode}`
    case 'failed':
      return `no verdict: ${verdict.error.code ?? verdict.error.name}: ${verdict.error.message}`
    default:
      return assertNever(verdict)
  }
}

function Results({ detail: { untested, unsettled } }: { detail: DetailOf<'results_saved'> }) {
  return (
    <>
      <Block
        title={
          untested.kind === 'saved'
            ? `Endpoints never tested, ${untested.value.length}`
            : 'Endpoints never tested'
        }
      >
        {untested.kind !== 'saved' ? (
          <p className={NOTE}>{untested.reason}</p>
        ) : untested.value.length ? (
          <Table head={['Endpoint']} rows={untested.value.map(endpoint => [endpoint])} />
        ) : (
          <p className={NOTE}>None: every known endpoint was sent at least one request.</p>
        )}
      </Block>
      <Block
        title={unsettled ? `Leads no agent settled, ${unsettled.length}` : 'Leads no agent settled'}
      >
        {unsettled === null ? (
          <p className={NOTE}>Not recorded.</p>
        ) : unsettled.length ? (
          <Table
            head={['Lead', 'Request']}
            rows={unsettled.map(({ seq, route }) => [`#${seq}`, route ?? 'none named'])}
          />
        ) : (
          <p className={NOTE}>None.</p>
        )}
      </Block>
    </>
  )
}

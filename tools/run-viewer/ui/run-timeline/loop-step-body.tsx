/** What one atomic step of the continuous loop shows below its times. */
import type { ReactNode } from 'react'
import type { LoopStepPage } from '../../../../src/actions/run-timeline.ts'
import { assertNever } from '../../../../src/shared/run-status.ts'
import { fmtN, plural } from '../../../../src/components/run/format.ts'
import { deathOf, leadsText, posterText, receiptsText, RESTARTS, startText } from './agent-life.ts'
import { CallBody } from './call-body.tsx'
import { Block, Facts, NOTE, Text } from './detail-parts.tsx'

export function LoopStepBody({
  page,
  renderFile,
}: {
  page: LoopStepPage
  renderFile: (path: string) => ReactNode
}) {
  const { detail, row, systemPrompt } = page
  switch (detail.kind) {
    case 'updates_read':
      return detail.texts.length ? (
        detail.texts.map((text, index) => (
          <Text
            key={index}
            title={`Added for the model, ${index + 1} of ${detail.texts.length}`}
            text={text}
          />
        ))
      ) : (
        <p className={NOTE}>Kovo added no text before this model call.</p>
      )
    case 'model_asked': {
      const { served, saved } = detail
      if (served === null && row.startedAt !== null) return null
      return (
        <>
          {served && (
            <Facts
              rows={[
                ['Model', served.model],
                [
                  'Input tokens',
                  `${fmtN(served.inputTokens)} (${fmtN(served.cachedInputTokens)} cached)`,
                ],
                ['Output tokens', fmtN(served.outputTokens)],
                ['Cost', `$${served.costUsd.toFixed(6)}`],
                ['Finish reason', served.finishReason ?? 'not given'],
                ['Tool calls', fmtN(served.toolCallCount)],
              ]}
            />
          )}
          {saved.kind === 'saved' ? (
            <>
              <Text title="Reasoning" text={saved.value.reasoning} />
              <Text title="Reply" text={saved.value.reply} />
            </>
          ) : (
            <p className={NOTE}>{saved.reason}</p>
          )}
        </>
      )
    }
    case 'context_restarted':
      return (
        <>
          <Facts rows={[['Why', RESTARTS[detail.reason]]]} />
          {detail.carriedOver !== null && (
            <Text title="Carried over into the fresh conversation" text={detail.carriedOver} />
          )}
        </>
      )
    case 'tool_called':
    case 'relayed_tool_called':
      return <CallBody page={page} detail={detail} renderFile={renderFile} />
    case 'agent_started': {
      const { lead } = detail
      return (
        <>
          <Facts
            rows={[
              ['Started by', startText(detail)],
              ['Area', detail.area],
              ...(lead
                ? ([
                    ['Follows', leadsText([lead])],
                    ['Lead posted by', posterText(lead)],
                  ] as const)
                : []),
            ]}
          />
          <Text title="Brief" text={detail.brief} />
          {systemPrompt?.kind === 'saved' ? (
            <Block
              title={`System prompt, the same for every sub-agent, ${plural(systemPrompt.file.bytes, 'byte')}`}
            >
              {renderFile(systemPrompt.file.path)}
            </Block>
          ) : (
            systemPrompt && <p className={NOTE}>{systemPrompt.reason}</p>
          )}
        </>
      )
    }
    case 'workspace_opened':
      return detail.folder === null ? null : <Facts rows={[['Folder', detail.folder]]} />
    case 'agent_stopped':
      return (
        <>
          <Facts
            rows={[
              ['Confirmed', receiptsText(detail.confirmed)],
              ['Leads left unsettled', leadsText(detail.unsettled)],
            ]}
          />
          <Text title={deathOf(row) ? 'What went wrong' : 'Final report'} text={detail.report} />
        </>
      )
    default:
      return assertNever(detail)
  }
}

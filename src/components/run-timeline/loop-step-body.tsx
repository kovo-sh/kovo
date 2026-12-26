/** What one atomic step of the continuous loop shows below its times. */
import type { LoopStepPage } from '../../actions/run-timeline.ts'
import { assertNever } from '../../shared/run-status.ts'
import { fmtN, plural } from '../run/format.ts'
import { Block, Facts, NOTE, PRE } from './detail-parts.tsx'

export function LoopStepBody({ page: { detail, row } }: { page: LoopStepPage }) {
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
    case 'tool_called': {
      const { saved, toolCallId } = detail
      return (
        <>
          <Facts
            rows={[
              ['Tool', row.name],
              ['Call ID', toolCallId],
            ]}
          />
          {saved.kind === 'saved' ? (
            <>
              <Text title="Arguments" text={saved.value.arguments} />
              {saved.value.output === null ? (
                <p className={NOTE}>The transcript holds no result for this call.</p>
              ) : (
                <Text title="Output" text={saved.value.output} />
              )}
            </>
          ) : (
            <p className={NOTE}>{saved.reason}</p>
          )}
        </>
      )
    }
    default:
      return assertNever(detail)
  }
}

function Text({ title, text }: { title: string; text: string }) {
  return (
    <Block title={text ? `${title}, ${plural(text.length, 'character')}` : title}>
      {text ? <pre className={PRE}>{text}</pre> : <p className={NOTE}>None.</p>}
    </Block>
  )
}

/** The chat and step answers as the viewer's server sends them: a long text in them may be folded (`server/long-text.ts`). */
import type * as Api from '../../../../src/actions/run-timeline.ts'
import type { LongText } from '../../shared.ts'

/** The fields that hold what an agent, a tool or Kovo wrote. Everything else is sent as it is. */
export const LONG_FIELDS = [
  ...(['texts', 'reasoning', 'reply', 'arguments', 'output', 'carriedOver', 'brief'] as const),
  ...(['report', 'caseFile', 'system', 'systems', 'user', 'text', 'thinking'] as const),
  ...(['violationCase', 'steelmanDefense'] as const),
] as const
/** Rows and lookups: short values, some under names a run chose. */
export const PLAIN_FIELDS = ['row', 'facts', 'about', 'requestMs'] as const

type Fold<V> = V extends string
  ? string extends V
    ? LongText
    : V
  : V extends readonly (infer E)[]
    ? readonly Fold<E>[]
    : WithLongTexts<V>
/** What the pages get for `T`. */
export type WithLongTexts<T> = {
  [K in keyof T]: K extends (typeof PLAIN_FIELDS)[number]
    ? T[K]
    : K extends (typeof LONG_FIELDS)[number]
      ? Fold<T[K]>
      : T extends { readonly kind: 'verdict_sent_back' }
        ? K extends 'reason'
          ? Fold<T[K]>
          : WithLongTexts<T[K]>
        : WithLongTexts<T[K]>
}

export type AgentChat = WithLongTexts<Api.AgentChat>
export type ChatTurn = AgentChat['turns'][number]
export type ChatStep = ChatTurn['steps'][number]
export type AgentLifeStep = AgentChat['opening'][number]
export type ReviewOutline = NonNullable<AgentChat['review']>
export type LoopStepPage = WithLongTexts<Api.LoopStepPage>
export type TimelineStepPage = WithLongTexts<Api.TimelineStepPage>

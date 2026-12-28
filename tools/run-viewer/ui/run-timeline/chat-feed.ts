/** Loads one agent's chat in pieces: always one unbroken range of turns, saying how many lie on either side of it. */
import type { AgentChat } from './shown-answers.ts'
import { assertNever } from '../../../../src/shared/run-status.ts'

/** Turns fetched to open a chat: about a screen of them, so that it shows at once. */
const FIRST_PAGE = 8
/** Turns fetched at a time after that. Not a limit: the chat goes on loading, and says how many turns are left. */
const PAGE = 20
/** How many screens before an end of the loaded turns the next ones are asked for. */
const LEAD_SCREENS = 2

export type ChatRequest = 'refresh' | 'earlier' | 'later' | 'latest'

export type ChatState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed'; readonly message: string }
  | {
      readonly kind: 'ready'
      readonly chat: AgentChat
      /** Why the last request failed; the turns already loaded stay. */
      readonly problem: string | null
    }

export interface ChatFeed {
  ask(request: ChatRequest): void
}

/** Turns before and after the loaded ones. */
export function unloadedTurns({ turns, turnCount }: AgentChat) {
  const first = turns[0]
  const last = turns.at(-1)
  return first && last
    ? { earlier: first.position - 1, later: turnCount - last.position }
    : { earlier: turnCount, later: 0 }
}

/** Which turns to ask for now, so that they are there before the reader is. */
export function turnsToPrefetch(
  chat: AgentChat,
  view: Pick<Element, 'scrollTop' | 'scrollHeight' | 'clientHeight'>,
): readonly ('earlier' | 'later')[] {
  const { earlier, later } = unloadedTurns(chat)
  const lead = view.clientHeight * LEAD_SCREENS
  const below = view.scrollHeight - view.clientHeight - view.scrollTop
  return [
    ...(earlier && view.scrollTop <= lead ? (['earlier'] as const) : []),
    ...(later && below <= lead ? (['later'] as const) : []),
  ]
}

type SecondReview = NonNullable<NonNullable<AgentChat['review']>['second']>
export type ChatRow =
  | { readonly kind: 'turn'; readonly turn: AgentChat['turns'][number] }
  | { readonly kind: 'second_review'; readonly second: SecondReview }

/** The loaded turns, with the start of a second review between the two reviews' turns once that place is loaded. */
export function chatRows(chat: AgentChat): ChatRow[] {
  const rows = chat.turns.map((turn): ChatRow => ({ kind: 'turn', turn }))
  const second = chat.review?.second ?? null
  if (second === null) return rows
  const at = chat.turns.findIndex(({ position }) => position === second.firstTurnCount + 1)
  const start: ChatRow = { kind: 'second_review', second }
  if (at !== -1) return rows.toSpliced(at, 0, start)
  // A second review without a turn of its own starts after the last one.
  const isAtEnd = chat.turnCount === second.firstTurnCount && unloadedTurns(chat).later === 0
  return isAtEnd ? [...rows, start] : rows
}

function merge(chat: AgentChat, page: AgentChat): AgentChat {
  const byPosition = new Map([...chat.turns, ...page.turns].map(turn => [turn.position, turn]))
  return {
    ...page, // the steps around the turns come with every page
    turns: [...byPosition.values()].sort((a, b) => a.position - b.position),
  }
}

/** Requests run one at a time, so each picks its range from the turns loaded by then and none can leave a gap. */
export function openChatFeed(opts: {
  /** 1-based turn to open at, or null for the newest. */
  readonly firstTurn: number | null
  /** Turn range as in `Array.prototype.slice`; `end` null means through the newest. */
  readonly load: (start: number, end: number | null) => Promise<AgentChat>
  readonly onChange: (state: ChatState) => void
}): ChatFeed {
  const { firstTurn, load, onChange } = opts
  let chat: AgentChat | null = null
  const waiting = new Set<ChatRequest | 'first'>()
  let queue = Promise.resolve()

  const first = async (): Promise<AgentChat> => {
    if (firstTurn === null) return load(-FIRST_PAGE, null)
    const start = Math.max(0, firstTurn - 1 - FIRST_PAGE / 2)
    const page = await load(start, start + FIRST_PAGE)
    return page.turns.some(turn => turn.position === firstTurn) ? page : load(-FIRST_PAGE, null)
  }
  const next = async (request: ChatRequest | 'first'): Promise<AgentChat> => {
    if (request === 'first' || chat === null || !chat.turns.length) return first()
    const { earlier, later } = unloadedTurns(chat)
    const end = chat.turnCount - later
    switch (request) {
      case 'refresh':
        // The newest turn is still changing, and the one before it is saved only once the newest has started.
        return merge(chat, await load(Math.max(earlier, end - 2), later ? end : null))
      case 'earlier':
        return earlier ? merge(chat, await load(Math.max(0, earlier - PAGE), earlier)) : chat
      case 'later':
        return later ? merge(chat, await load(end, end + PAGE)) : chat
      case 'latest':
        return later ? load(-FIRST_PAGE, null) : chat
      default:
        return assertNever(request)
    }
  }
  const ask = (request: ChatRequest | 'first'): void => {
    if (waiting.has(request)) return
    waiting.add(request)
    queue = queue.then(async () => {
      // A refresh asked for while one is loading may cover newer records, so it still gets its turn.
      if (request === 'refresh') waiting.delete(request)
      let state: ChatState
      try {
        chat = await next(request)
        state = { kind: 'ready', chat, problem: null }
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        state = chat ? { kind: 'ready', chat, problem: message } : { kind: 'failed', message }
      }
      // Before the change is told: whoever hears of it may ask for the next piece at once.
      if (request !== 'refresh') waiting.delete(request)
      onChange(state)
    })
  }
  ask('first')
  return { ask }
}

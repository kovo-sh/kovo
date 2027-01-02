/**
 * Reads one board post for display. The engine stores every agent post as `system` text that starts with a tag line,
 * `[<source> <worker id> (<root|child>) @ <area>]`, and encodes the worker's text as inert HTML entities
 * (`bindSwarmLeadPersistence` in `src/server/engine/live-adapters.ts`). The page shows the agent's name, what kind of
 * post it is and the decoded text instead. Replay verdicts (`postVerificationVerdict`) are encoded the same way. React
 * escapes the text, so decoding it never creates markup.
 */

/** What an agent posted, by the source name in the tag line. */
const AGENT_POST_LABELS = {
  board_lead: 'Lead',
  final_reply: 'Final reply',
  wire_fact: 'Wire fact',
  refused_write: 'Refused write',
} as const

interface BoardPostFields {
  readonly authorHandle: string
  readonly authorRole: string
  readonly kind: string
  readonly body: string
  readonly mentions: readonly string[]
}

export type BoardPostView =
  | {
      readonly kind: 'agent'
      /** `Root`, or the prover's id (`w1`). */
      readonly name: string
      readonly label: (typeof AGENT_POST_LABELS)[keyof typeof AGENT_POST_LABELS]
      readonly area: string
      readonly text: string
    }
  | { readonly kind: 'member'; readonly name: string; readonly text: string }

const AGENT_TAG =
  /^\[(board_lead|final_reply|wire_fact|refused_write) (\S+) \((root|child)\) @ ([^\n]*)\](?:\n|$)/

const ENTITIES: Readonly<Record<string, string>> = {
  '&lt;': '<',
  '&gt;': '>',
  '&quot;': '"',
  '&#39;': "'",
  '&amp;': '&',
}
/** Undo `encodeInertHtmlText` in one pass, so an encoded `&amp;lt;` reads `&lt;` again and not `<`. */
const decodeInertText = (text: string): string =>
  text.replace(/&(?:lt|gt|quot|#39|amp);/g, entity => ENTITIES[entity] ?? entity)

export function readBoardPost(m: BoardPostFields): BoardPostView {
  const tag = m.authorRole === 'system' && m.kind === 'lead' ? AGENT_TAG.exec(m.body) : null
  if (!tag) {
    const name = m.authorHandle === 'system' ? 'Kovo' : m.authorHandle
    return { kind: 'member', name, text: m.kind === 'verdict' ? decodeInertText(m.body) : m.body }
  }
  const [line, source, workerId, mode, area] = tag
  return {
    kind: 'agent',
    name: mode === 'root' ? 'Root' : workerId!,
    label: AGENT_POST_LABELS[source as keyof typeof AGENT_POST_LABELS],
    area: decodeInertText(area!),
    text: decodeInertText(m.body.slice(line.length)),
  }
}

/** `@name` shows the posts of one agent or member; the other filters show one kind of post. */
export type BoardFilter = 'all' | 'leads' | 'blockers' | `@${string}`

export function matchesBoardFilter(m: BoardPostFields, filter: BoardFilter): boolean {
  switch (filter) {
    case 'all':
      return true
    case 'leads': {
      const view = readBoardPost(m)
      return m.kind === 'lead' && (view.kind === 'member' || view.label === 'Lead')
    }
    case 'blockers':
      return m.kind === 'blocker'
    default: {
      const name = filter.slice(1)
      return readBoardPost(m).name === name || m.mentions.includes(name)
    }
  }
}

/** The agents that posted on the board, Root first. Runs of older versions list their specialists. */
export function boardAgents(
  posts: readonly BoardPostFields[],
): readonly { readonly name: string; readonly posts: number }[] {
  const counts = new Map<string, number>()
  for (const m of posts) {
    const view = readBoardPost(m)
    if (view.kind === 'agent' || m.authorRole === 'specialist')
      counts.set(view.name, (counts.get(view.name) ?? 0) + 1)
  }
  return [...counts]
    .map(([name, n]) => ({ name, posts: n }))
    .sort(
      (a, b) =>
        Number(b.name === 'Root') - Number(a.name === 'Root') ||
        a.name.localeCompare(b.name, 'en', { numeric: true }),
    )
}

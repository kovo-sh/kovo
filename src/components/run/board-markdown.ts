/** The Markdown agents write in board posts: headings, lists, fenced code, bold and inline code. All else stays text. */
export type BoardInline =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'strong'; readonly text: string }
  | { readonly kind: 'code'; readonly text: string }

export type BoardBlock =
  | { readonly kind: 'heading' | 'paragraph'; readonly inline: readonly BoardInline[] }
  | {
      readonly kind: 'item'
      readonly marker: string
      readonly depth: number
      readonly inline: readonly BoardInline[]
    }
  | { readonly kind: 'code'; readonly text: string }

function parseInline(text: string): BoardInline[] {
  const out: BoardInline[] = []
  let at = 0
  for (const m of text.matchAll(/`([^`\n]+)`|\*\*([^*\n]+)\*\*/g)) {
    if (m.index > at) out.push({ kind: 'text', text: text.slice(at, m.index) })
    out.push(
      m[1] !== undefined ? { kind: 'code', text: m[1] } : { kind: 'strong', text: m[2] ?? '' },
    )
    at = m.index + m[0].length
  }
  if (at < text.length) out.push({ kind: 'text', text: text.slice(at) })
  return out
}

export function parseBoardMarkdown(source: string): BoardBlock[] {
  const blocks: BoardBlock[] = []
  let paragraph: string[] = []
  let fence: string[] | null = null
  const flush = () => {
    if (paragraph.length)
      blocks.push({ kind: 'paragraph', inline: parseInline(paragraph.join('\n')) })
    paragraph = []
  }
  for (const line of source.split('\n')) {
    if (/^\s*```/.test(line)) {
      flush()
      if (fence) blocks.push({ kind: 'code', text: fence.join('\n') })
      fence = fence ? null : []
      continue
    }
    if (fence) {
      fence.push(line)
      continue
    }
    const heading = /^#{1,6}\s+(.+)$/.exec(line)
    const item = /^(\s*)([-*+]|\d{1,3}[.)])\s+(.+)$/.exec(line)
    if (heading) {
      flush()
      blocks.push({ kind: 'heading', inline: parseInline(heading[1]!) })
    } else if (item) {
      flush()
      const marker = /\d/.test(item[2]!) ? item[2]! : '•'
      const depth = item[1]!.length >= 2 ? 1 : 0
      blocks.push({ kind: 'item', marker, depth, inline: parseInline(item[3]!) })
    } else if (line.trim()) paragraph.push(line)
    else flush()
  }
  flush()
  // A post cut at the board's length limit may leave its last fence open.
  if (fence?.length) blocks.push({ kind: 'code', text: fence.join('\n') })
  return blocks
}

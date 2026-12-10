/**
 * Pure bounded YAML / JSON document parsers (OpenAPI / route-map references) shared by the route IR and the
 * discovery untrusted-compute worker entry (`untrusted-task-worker-entry.ts`).
 */
function stripYamlComment(line: string): string {
  let quote: string | null = null
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]
    if (quote) {
      if (ch === quote && line[i - 1] !== '\\') quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '#' && (i === 0 || /\s/.test(line[i - 1] ?? ''))) return line.slice(0, i)
  }
  return line
}

function splitYamlKeyValue(text: string): { key: string; rest: string } | null {
  let quote: string | null = null
  let depth = 0
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]
    if (quote) {
      if (ch === quote && text[i - 1] !== '\\') quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '{' || ch === '[') depth += 1
    else if (ch === '}' || ch === ']') depth -= 1
    else if (ch === ':' && depth === 0 && (i + 1 >= text.length || /\s/.test(text[i + 1] ?? ''))) {
      const rawKey = text.slice(0, i).trim()
      const key = rawKey.replace(/^['"]|['"]$/g, '')
      if (!key) return null
      return { key, rest: text.slice(i + 1).trim() }
    }
  }
  return null
}

function parseYamlScalar(raw: string): unknown {
  const text = raw.trim()
  if (!text) return null
  if (
    (text.startsWith('"') && text.endsWith('"')) ||
    (text.startsWith("'") && text.endsWith("'"))
  ) {
    return text.slice(1, -1)
  }
  if (/^(?:true|false)$/i.test(text)) return text.toLowerCase() === 'true'
  if (/^(?:null|~)$/i.test(text)) return null
  if (/^-?\d+(?:\.\d+)?$/.test(text)) return Number(text)
  if (
    (text.startsWith('{') && text.endsWith('}')) ||
    (text.startsWith('[') && text.endsWith(']'))
  ) {
    try {
      return JSON.parse(text)
    } catch {
      return text
    }
  }
  return text
}

/**
 * Per-document byte ceiling, identical to the route-IR walker's per-file ceiling (`DEFAULT_ROUTE_IR_BUDGET.maxFileBytes`)
 * so a document the walker admits is never cut mid-parse. A larger document fails closed (`null`, never a truncated
 * prefix): callers count it (`RouteIRDiagnostics.parseFailures`, phase-0 `unparsedSpecs`).
 */
// kovo-cap: physical:ROUTE_IR_WALK_OOM_GUARD
export const MAX_YAML_DOCUMENT_BYTES = 512 * 1024

/** Bounded YAML parser for mapping/sequence documents (OpenAPI, route maps). Not a full YAML engine. */
export function parseYamlLikeDocument(text: string): unknown {
  if (Buffer.byteLength(text, 'utf8') > MAX_YAML_DOCUMENT_BYTES) return null
  interface Line {
    indent: number
    text: string
    raw: string
  }
  const lines: Line[] = []
  for (const rawLine of text.replace(/\r\n?/g, '\n').split('\n')) {
    const stripped = stripYamlComment(rawLine)
    const body = stripped.trimEnd()
    const trimmed = body.trim()
    if (!trimmed || trimmed === '---' || trimmed === '...') continue
    const indent = body.length - body.trimStart().length
    lines.push({ indent, text: trimmed, raw: body })
  }
  if (lines.length === 0) return null
  let index = 0
  const blockScalar = (indent: number): string => {
    const parts: string[] = []
    while (index < lines.length && lines[index]!.indent > indent) {
      parts.push(lines[index]!.text)
      index += 1
    }
    return parts.join('\n')
  }
  const parseNode = (indent: number): unknown => {
    const first = lines[index]
    if (!first) return null
    return first.text === '-' || first.text.startsWith('- ')
      ? parseSequence(indent)
      : parseMapping(indent)
  }
  const parseSequence = (indent: number): unknown[] => {
    const out: unknown[] = []
    while (index < lines.length) {
      const line = lines[index]!
      if (line.indent < indent) break
      if (line.indent > indent) {
        index += 1
        continue
      }
      if (!(line.text === '-' || line.text.startsWith('- '))) break
      const afterDash = line.text.slice(1)
      if (!afterDash.trim()) {
        index += 1
        const next = lines[index]
        out.push(next && next.indent > indent ? parseNode(next.indent) : null)
        continue
      }
      if (splitYamlKeyValue(afterDash.trim())) {
        const dashes = /^(\s*)-(\s*)/.exec(line.raw)
        const childIndent = (dashes?.[1]?.length ?? indent) + 1 + (dashes?.[2]?.length ?? 1)
        lines[index] = {
          indent: childIndent,
          text: afterDash.trim(),
          raw: ' '.repeat(childIndent) + afterDash.trim(),
        }
        out.push(parseMapping(childIndent))
        continue
      }
      out.push(parseYamlScalar(afterDash))
      index += 1
    }
    return out
  }
  const parseMapping = (indent: number): Record<string, unknown> => {
    const out: Record<string, unknown> = {}
    while (index < lines.length) {
      const line = lines[index]!
      if (line.indent < indent) break
      if (line.indent > indent) {
        index += 1
        continue
      }
      if (line.text === '-' || line.text.startsWith('- ')) break
      const kv = splitYamlKeyValue(line.text)
      if (!kv) {
        index += 1
        continue
      }
      index += 1
      if (kv.rest) {
        if (/^[|>][+-]?$/.test(kv.rest)) {
          out[kv.key] = blockScalar(indent)
          continue
        }
        out[kv.key] = parseYamlScalar(kv.rest)
        continue
      }
      const next = lines[index]
      out[kv.key] = next && next.indent > indent ? parseNode(next.indent) : null
    }
    return out
  }
  return parseNode(lines[0]!.indent)
}

/** Parse a JSON or YAML document body into an object (null when neither parses). */
export function parseJsonOrYaml(rawBody: string): unknown {
  const text = rawBody.replace(/^\uFEFF/, '').trim()
  if (!text) return null
  if (text.startsWith('{') || text.startsWith('[')) {
    try {
      return JSON.parse(text) as unknown
    } catch {
      /* fall through to YAML */
    }
  }
  const parsed = parseYamlLikeDocument(text)
  if (parsed !== null && typeof parsed === 'object') return parsed
  try {
    return JSON.parse(text) as unknown
  } catch {
    return null
  }
}

/** A saved JSON body made readable. Only the space between its parts changes: `JSON.stringify` would round a long number. */
const TOKEN = /"[^"\\]*(?:\\.[^"\\]*)*"|[^\s"{}[\],:]+|[{}[\],:]/g

/** `text` with two spaces for each level when it is a JSON object or list, else as it is. */
export function indentedJson(text: string): string {
  try {
    const value: unknown = JSON.parse(text)
    if (value === null || typeof value !== 'object') return text
    return indent(text)
  } catch {
    return text // no JSON, cut short, or nested so deep that its indented text is too long for one string
  }
}

function indent(json: string): string {
  let [out, depth, last] = ['', 0, '']
  const newLine = () => (out += `\n${'  '.repeat(depth)}`)
  for (const [token] of json.matchAll(TOKEN)) {
    const wasOpened = last === '{' || last === '['
    if (token === '}' || token === ']') {
      depth -= 1
      if (!wasOpened) newLine()
    } else if (wasOpened || last === ',') newLine()
    out += token === ':' ? ': ' : token
    if (token === '{' || token === '[') depth += 1
    last = token
  }
  return out
}

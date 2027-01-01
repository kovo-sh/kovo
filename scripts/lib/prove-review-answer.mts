/**
 * The answer of a review job (prove-review-job.mts), read at the boundary: the one fenced `json` block of its final
 * message. Anything that is not exactly the asked shape throws; it is never read as "no bugs".
 */
interface ClaimText {
  /** Where the wrong code is. */
  readonly file: string
  readonly line: number
  readonly input: string
  readonly wrongResult: string
  readonly severity: 'P0' | 'P1' | 'P2'
  /** Why a maintainer would call it a bug. */
  readonly whyBug: string
  readonly proofFile: string
  /** The test's name; inside `describe` blocks their names come first, joined by ` > `. */
  readonly testName: string
}
export type Claim =
  | ({ readonly kind: 'regression' } & ClaimText)
  /** `lostFinding`: the real finding of Kovo that is lost; null when none is. */
  | ({ readonly kind: 'old_gap'; readonly lostFinding: string | null } & ClaimText)

type Fields = Readonly<Record<string, unknown>>

/** `value` as an object with exactly the keys `keys`. Written by hand: the merge host has no npm packages. */
function fieldsOf(value: unknown, keys: readonly string[], where: string): Fields {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw new UnreadableAnswerError(`${where} is no object`)
  const wrong = [
    ...keys.filter(k => !Object.hasOwn(value, k)).map(k => `${k} is missing`),
    ...Object.keys(value).flatMap(k => (keys.includes(k) ? [] : [`${k} is not asked for`])),
  ]
  if (wrong.length > 0) throw new UnreadableAnswerError(`${where}: ${wrong.join(', ')}`)
  return value as Fields
}

function claimOf(value: unknown, i: number): Claim {
  const where = `findings[${i}]`
  const kind = (value as { kind?: unknown } | null)?.kind
  if (kind !== 'regression' && kind !== 'old_gap')
    throw new UnreadableAnswerError(`${where}: kind is ${JSON.stringify(kind)}`)
  const texts = ['file', 'input', 'wrongResult', 'whyBug', 'proofFile', 'testName'] as const
  const own = kind === 'old_gap' ? ['lostFinding'] : []
  const f = fieldsOf(value, ['kind', 'line', 'severity', ...texts, ...own], where)
  const text = (key: string): string => {
    const t = f[key]
    if (typeof t !== 'string' || t.trim() === '')
      throw new UnreadableAnswerError(`${where}: ${key} is no text`)
    return t.trim()
  }
  const { line, severity } = f
  if (typeof line !== 'number' || !Number.isSafeInteger(line) || line < 1)
    throw new UnreadableAnswerError(`${where}: line is no line number`)
  if (severity !== 'P0' && severity !== 'P1' && severity !== 'P2')
    throw new UnreadableAnswerError(`${where}: severity is ${JSON.stringify(severity)}`)
  const said: ClaimText = {
    ...{ file: text('file'), line, input: text('input'), wrongResult: text('wrongResult') },
    ...{ severity, whyBug: text('whyBug') },
    ...{ proofFile: text('proofFile'), testName: text('testName') },
  }
  if (kind === 'regression') return { kind, ...said }
  return { kind, ...said, lostFinding: f.lostFinding === null ? null : text('lostFinding') }
}

export class UnreadableAnswerError extends Error {}

/** The claims in `message`, the final message of the review job `review`. */
export function parseAnswer(message: string, review: string): Claim[] {
  const blocks = [...message.matchAll(/^```json[ \t]*\r?\n([\s\S]*?)^```[ \t]*\r?$/gm)]
  if (blocks.length !== 1)
    throw new UnreadableAnswerError(`the answer has ${blocks.length} json blocks, not one`)
  let value: unknown
  try {
    value = JSON.parse(blocks[0]![1]!)
  } catch (err) {
    throw new UnreadableAnswerError(`the answer is no JSON: ${(err as Error).message}`)
  }
  const { review: of, findings } = fieldsOf(value, ['review', 'findings'], 'the answer')
  if (of !== review)
    throw new UnreadableAnswerError(`the answer is for ${JSON.stringify(of)}, not for ${review}`)
  if (!Array.isArray(findings)) throw new UnreadableAnswerError('findings is no list')
  return findings.map(claimOf)
}

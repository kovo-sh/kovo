#!/usr/bin/env node
// @keep-rare: weekly look for a newer version of Kovo's default model; runs outside of all merge checks
/**
 * Says when Kovo's default model (`DEFAULT_PROVIDER`) needs a look, from OpenRouter's public model list (no key):
 * a newer version of the family is there, the default goes away or is gone, or it is dearer than Kovo counts for its
 * budget. One line each. It changes nothing and switches nothing.
 *
 *   node scripts/newer-default-model.mts [--known <id>]... [--url <list>]
 *
 *   --known <id>   a newer version that was looked at already; it is not said again (repeatable)
 *   --url <list>   read the list from here instead of `<default endpoint>/models`
 *
 * End code: 0 nothing new, 1 something to do, 2 the look itself failed: the list could not be read or has
 * another shape, a wrong argument, or any fault that was not foreseen. A 2 comes with one line on stderr.
 */
import { parseArgs } from 'node:util'

const oneLine = (text: string) =>
  `could not check the default model: ${text.replace(/\s+/g, ' ').trim()}`

// Node ends with 1 for an uncaught fault, which here means "something to do".
if (import.meta.main)
  process.on('uncaughtException', error => {
    console.error(oneLine(String(error)))
    process.exit(2)
  })

// Loaded after the handler above, so that a missing package or a broken module ends with 2 as well.
const { z } = await import('zod')
const { DEFAULT_PROVIDER } = await import('../src/domain/provider.ts')

/** OpenRouter's own name for the newest version of the default's family. */
const FAMILY_ALIAS = '~deepseek/deepseek-flash-latest'

const usdPerToken = z
  .string()
  .regex(/^\d+(\.\d+)?(e-?\d+)?$/i)
  .transform(Number)
const rates = z.object({
  prompt: usdPerToken,
  completion: usdPerToken,
  input_cache_read: usdPerToken.nullish(),
})
const listSchema = z.object({
  data: z.array(z.looseObject({ id: z.string() })).min(1),
  // A further page would make "not in the list" a guess.
  links: z.object({ next: z.null() }).optional(),
})
const modelSchema = z.object({
  created: z.number(),
  expiration_date: z.string().nullable(),
  pricing: rates.extend({ overrides: z.array(rates.partial()).optional() }),
})
const aliasSchema = z.object({ alias_target: z.object({ slug: z.string() }) })

interface Price {
  readonly input: number
  readonly cached: number
  readonly output: number
}

/** What Kovo counts for its budget, in USD per million tokens. */
const BUDGET: Price = {
  input: DEFAULT_PROVIDER.inputCostPerMtok,
  cached: DEFAULT_PROVIDER.cachedInputCostPerMtok,
  output: DEFAULT_PROVIDER.outputCostPerMtok,
}

/** The list's price per million tokens; where it changes with the hour, the highest one. */
function listPrice({
  overrides = [],
  ...base
}: ReturnType<typeof modelSchema.parse>['pricing']): Price {
  const all = [base, ...overrides]
  // Rounded, so that 0.00000015 * 1e6 is not a hair above 0.15.
  const highest = (values: number[]) => Number((Math.max(...values) * 1e6).toFixed(6))
  const input = highest(all.map(r => r.prompt ?? 0))
  const cached = all.flatMap(r => r.input_cache_read ?? [])
  return {
    input,
    // Without a price for cached input, it costs what other input costs.
    cached: cached.length > 0 ? highest(cached) : input,
    output: highest(all.map(r => r.completion ?? 0)),
  }
}

const say = (p: Price) => `$${p.input} input, $${p.cached} cached input, $${p.output} output`

/**
 * The prices above what Kovo counts. Cached input is held against the price for input: Kovo sets money aside for a call
 * at its dearest input rate, and the list shows the cached price of one host only.
 */
function dearer(price: Price): string[] {
  const rows = [
    ['input', price.input, BUDGET.input],
    ['cached input', price.cached, BUDGET.input],
    ['output', price.output, BUDGET.output],
  ] as const
  return rows
    .filter(([, costs, counted]) => costs > counted)
    .map(([name, costs, counted]) => `$${costs} ${name} (Kovo counts $${counted})`)
}

/** One line for each thing to do; throws when the list has another shape. */
export function whatToDo(list: unknown, known: readonly string[]): string[] {
  const { data } = listSchema.parse(list)
  const find = (id: string) => data.find(row => row.id === id)
  const id = DEFAULT_PROVIDER.model
  const row = find(id)
  const present = row && modelSchema.parse(row)
  const newest = aliasSchema.parse(find(FAMILY_ALIAS)).alias_target.slug
  const lines: string[] = []

  if (newest !== id) {
    const model = modelSchema.parse(find(newest))
    if (!known.includes(newest) && (!present || model.created > present.created)) {
      const day = new Date(model.created * 1000).toISOString().slice(0, 10)
      const beside = present
        ? `${id} costs ${say(listPrice(present.pricing))}`
        : `Kovo counts ${say(BUDGET)} for ${id}`
      lines.push(
        `newer version: ${newest} of ${day} costs ${say(listPrice(model.pricing))}; ${beside} (highest price per million tokens)`,
      )
    }
  }

  if (!present) return [...lines, `default is gone: ${id} is not in the list any more`]
  if (present.expiration_date !== null)
    lines.push(`default goes away: ${id} is announced to end on ${present.expiration_date}`)
  const above = dearer(listPrice(present.pricing))
  if (above.length > 0)
    lines.push(`default is dearer: ${id} costs ${above.join(', ')} per million tokens`)
  return lines
}

function reason(error: unknown): string {
  if (error instanceof z.ZodError)
    return `another shape: ${error.issues.map(i => `${i.path.join('.') || 'entry'}: ${i.message}`).join('; ')}`
  if (!(error instanceof Error)) return String(error)
  return error.cause instanceof Error ? `${error.message}: ${error.cause.message}` : error.message
}

export async function main(argv: readonly string[]): Promise<0 | 1 | 2> {
  try {
    const { values } = parseArgs({
      args: [...argv],
      options: {
        known: { type: 'string', multiple: true, default: [] },
        url: { type: 'string', default: `${DEFAULT_PROVIDER.endpoint}/models` },
      },
    })
    const response = await fetch(values.url)
    if (!response.ok) throw new Error(`${values.url} returned HTTP ${response.status}`)
    const lines = whatToDo(await response.json(), values.known)
    console.log(lines.length > 0 ? lines.join('\n') : 'nothing new')
    return lines.length > 0 ? 1 : 0
  } catch (error) {
    console.error(oneLine(reason(error)))
    return 2
  }
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))

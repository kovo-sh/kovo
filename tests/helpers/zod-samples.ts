/** Values that a Zod schema takes, made from the schema itself: each of its fields is filled, also one that somebody adds tomorrow. */
import assert from 'node:assert/strict'
import type { z } from 'zod'

/** Tried in this order for a text or a number with rules of its own. */
const TEXTS = [
  'https://app-a.test',
  'https://app-b.test',
  'https://app-c.test',
  'https://app-a.test/me',
  '/path',
  'POST',
  'ab'.repeat(16),
]
const NUMBERS = [1_798_000_000_000, 200, 1]

interface Def {
  readonly type: string
  readonly shape: Record<string, z.ZodType>
  readonly element: z.ZodType
  readonly innerType: z.ZodType
  readonly keyType: z.ZodType
  readonly valueType: z.ZodType
  readonly in: z.ZodType
  readonly options: readonly z.ZodType[]
  readonly values: readonly unknown[]
  readonly entries: Record<string, unknown>
}

/** Together the samples have every arm of each union and every value of each list of words. `secret` is the next free text. */
export function samplesOf(schema: z.ZodType, secret: () => string): unknown[] {
  const def = schema.def as unknown as Def
  const inner = (one: z.ZodType) => samplesOf(one, secret)
  const fitting = (from: readonly unknown[]) => {
    const fits = from.filter(value => schema.safeParse(value).success)
    assert.ok(fits.length > 0, `no sample of a ${def.type} fits: add one to TEXTS or NUMBERS`)
    return fits
  }
  switch (def.type) {
    case 'object': {
      const fields = Object.entries(def.shape).map(([name, field]) => [name, inner(field)] as const)
      const count = Math.max(1, ...fields.map(([, samples]) => samples.length))
      return Array.from({ length: count }, (_, i) =>
        Object.fromEntries(fields.map(([name, samples]) => [name, samples[i % samples.length]])),
      )
    }
    case 'array':
      return [inner(def.element)]
    case 'record': {
      const [names, values] = [inner(def.keyType), inner(def.valueType)]
      return values.map((value, i) => ({ [String(names[i % names.length])]: value }))
    }
    case 'union':
      return def.options.flatMap(inner)
    case 'optional':
    case 'nullable':
    case 'default':
    case 'readonly':
      return inner(def.innerType)
    case 'pipe':
      return inner(def.in)
    case 'literal':
      return [...def.values]
    case 'enum':
      return Object.values(def.entries)
    case 'boolean':
      return [true, false]
    case 'number':
      return fitting(NUMBERS).slice(0, 1)
    case 'string': {
      const free = secret()
      return schema.safeParse(free).success ? [free] : fitting(TEXTS)
    }
    case 'unknown':
      return [secret()]
    default:
      return assert.fail(`no samples for a Zod ${def.type} yet: add them here`)
  }
}

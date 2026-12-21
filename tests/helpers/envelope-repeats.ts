// "Each fact once" for agent envelopes: a sentence an agent reads in one field must not come back in another. Every
// string longer than 80 characters is a fact; it repeats when another field equals it or embeds it.

/** A string this long is a sentence, not a name or a short command. */
const FACT_LENGTH = 80

type Leaf = { path: string; value: string }

function leaves(value: unknown, path: string, out: Leaf[]): Leaf[] {
  if (typeof value === 'string') out.push({ path, value })
  else if (Array.isArray(value)) value.forEach((item, i) => leaves(item, `${path}[${i}]`, out))
  else if (typeof value === 'object' && value !== null)
    for (const [key, item] of Object.entries(value))
      leaves(item, path ? `${path}.${key}` : key, out)
  return out
}

/**
 * Each place a string longer than 80 characters appears again in a second field, as `<field> repeated in <field>`.
 * @param envelope a parsed `kovo.agent/v1` envelope (or any JSON value)
 */
export function repeatedFacts(envelope: unknown): string[] {
  const all = leaves(envelope, '', [])
  const repeats: string[] = []
  for (const fact of all) {
    if (fact.value.length <= FACT_LENGTH) continue
    for (const other of all)
      if (other.path !== fact.path && other.value.includes(fact.value))
        repeats.push(`${fact.path} repeated in ${other.path}`)
  }
  return repeats
}

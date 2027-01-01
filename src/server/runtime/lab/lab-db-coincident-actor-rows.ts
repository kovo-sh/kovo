/**
 * Which rows referencing the probe actor's identity meet a bracket's other rows by nothing but the digits of a date and
 * time kept as text (`layer: runtime`). The kernel finds a decimal key as a token of any text the catalog does not type,
 * so the actor's order 10 reads as named by a record written at `2026-01-10T12:30:15Z`, and a real finding is rejected as
 * linked to the actor. An instant names no row by one of its digits, so such a row is left out of the signed frontier:
 *   - only when nothing else in it can name another row, or be named by one: any other cell spelling a key holds it (a
 *     grantee, a group, an id in a list), and so does an id of another row it repeats (a copy of the record);
 *   - nor does it stand under a bracket row's own key: an app may key a grant by the record it opens;
 *   - only on watch (`UpkeepRow.counts` names its every column): each later read must find it unchanged, and still meeting
 *     nothing, or the bracket is refused.
 * The actor's own identity rows and the other rows referencing them are not compared: a walk reaching one of those has
 * reached the actor already. Every doubt holds the row. Reads no table or column name for meaning.
 */
import { compositePkComponents } from '../../core/ids/custody-ids.ts'
import type { DbRowObservation } from '../../host-db-snapshot-log.ts'
import { joinFold, mayName, mayReference, pkEngineFilledOf } from './db-catalog-facts.ts'
import type { DbSchemaGraph } from './db-plant.ts'
import { isInstantText } from './lab-db-actor-activity.ts'
import type { UpkeepRow } from './lab-db-judged-dependents.ts'
import type { FrontierRow } from './lab-db-row-frontier.ts'

/** The shortest decimal key the kernel finds inside a longer word (a snowflake id): a shorter one stands on its own. */
const SNOWFLAKE_DIGITS = 15

const isDecimal = (v: string): boolean => v !== '' && [...v].every(ch => ch >= '0' && ch <= '9')

/** One row as it names others, and as others name it. */
interface Node {
  /** Its cells that may refer to a row; `drawn`: its own key, which the engine draws. */
  readonly cells: readonly { readonly text: string; readonly drawn: boolean }[]
  readonly keys: readonly string[]
  readonly drawnKey: boolean
}

function nodeOf(graph: DbSchemaGraph, row: DbRowObservation): Node {
  const t = graph.tables.get(row.table)
  const drawnKey = t !== undefined && pkEngineFilledOf(t)
  return {
    cells: row.cells.flatMap(({ column, value }) => {
      if (value.kind !== 'text') return []
      if (t !== undefined && !mayReference(t, column, value.spelling)) return []
      return [{ text: value.spelling, drawn: drawnKey && t.primaryKey.includes(column) }]
    }),
    keys: [row.pk, ...(compositePkComponents(row.pk) ?? []).map(([, value]) => value)],
    drawnKey,
  }
}

type Meeting = 'none' | 'instant_digits' | 'possible_link'

/** How a cell of `from` may name `to`. `counters`: two keys the engine draws are two counters, whatever they spell. */
function namingOf(from: Node, to: Node, counters: boolean): Meeting {
  let met: Meeting = 'none'
  for (const { text, drawn } of from.cells) {
    if (counters && drawn && to.drawnKey) continue
    for (const key of to.keys) {
      const inWord = isDecimal(key) && key.length >= SNOWFLAKE_DIGITS && text.includes(key)
      if (!inWord && !mayName(text, key)) continue
      if (!isDecimal(key) || !isInstantText(text)) return 'possible_link'
      met = 'instant_digits'
    }
  }
  return met
}

// @syntactic-regex: wire-grammar Unicode letter / digit runs, the tokens the kernel's own matcher splits a cell into
const BETWEEN_WORDS = /[^\p{L}\p{N}]+/u

/** The words of `row` that mix letters and digits, as an id or a drawn token does. */
const idWordsOf = (row: DbRowObservation): string[] =>
  row.cells.flatMap(({ value }) => {
    if (value.kind !== 'text' || isInstantText(value.spelling)) return []
    return value.spelling
      .split(BETWEEN_WORDS)
      .map(joinFold)
      .filter(w => [...w].some(isDecimal) && !isDecimal(w))
  })

/**
 * The rows among `held` to leave out (module doc), by key. `bracket`: the bracket's own rows; `beside`: every
 * other row of the read. `watched`: the rows the
 * bracket's first read left out (`null`: this is it); only those stay out, as long as they meet nothing.
 */
export function coincidentActorRowsOf(
  graph: DbSchemaGraph,
  held: readonly FrontierRow[],
  bracket: readonly DbRowObservation[],
  beside: readonly DbRowObservation[],
  watched: ReadonlySet<string> | null,
): ReadonlyMap<string, UpkeepRow> {
  const others = [
    ...bracket.map(r => ({ node: nodeOf(graph, r), counters: false })),
    ...beside.map(r => ({ node: nodeOf(graph, r), counters: true })),
  ]
  const ids = new Set([...bracket, ...beside].flatMap(idWordsOf))
  const out = new Map<string, UpkeepRow>()
  for (const { key, row } of held) {
    if (watched !== null && !watched.has(key)) continue
    const own = nodeOf(graph, row)
    const meetings = new Set(
      others.flatMap(({ node, counters }) => [
        namingOf(node, own, counters),
        namingOf(own, node, counters),
      ]),
    )
    if (meetings.has('possible_link')) continue
    if (watched === null && !meetings.has('instant_digits')) continue
    const texts = row.cells.flatMap(c =>
      c.value.kind === 'text' ? [joinFold(c.value.spelling)] : [],
    )
    if ([...ids].some(id => texts.some(text => text.includes(id)))) continue
    out.set(key, { row, counts: row.cells.map(c => c.column) })
  }
  return out
}

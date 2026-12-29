/**
 * R3-05 P0 clean-twin mutator Family DP: a confirming unquoted SQL Token-Containment round turned into an intended SQL
 * console that wraps the client's statement template in its own query (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-p70-2a-sql-conta-c41eadea9c70-p0-4065c695fb: the variable value before the slot's keyword
 * fills in as several SQL tokens, so every token pair the kernel compared held a part of that value or of the wrapper,
 * and the client's own statement read as the application's. Each factory is one slot position; each variant is one value.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'sql_containment', input: <SqlContainmentRound> }`, replayed by
 * `tests/clean-twin-sql-filled-value-04110b6e37e6.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { SQL_CONTAINMENT_ORACLE } from './clean-twin-mutators-r305-al-sql-client-opener.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

/** What the client's `$x` variable holds. */
const FILLS = {
  signed: '-4',
  typed_literal: "DATE '2024-01-02'",
  call: 'coalesce(4, 5)',
  subquery: '(select max(n) from sizes)',
} as const
type Fill = keyof typeof FILLS
const FILL_NAMES = ['signed', 'typed_literal', 'call', 'subquery'] as const
/** The client's statement templates; `$x` and `$id` are its variables, `$id` the slot. */
const TEMPLATES = {
  filledBeforeLimit: 'SELECT "id" FROM "items" WHERE "tenant" = $x LIMIT $id',
  filledBeforeOffset: 'SELECT "id" FROM "items" LIMIT $x OFFSET $id',
  filledBeforeListItem: 'SELECT "id" FROM "items" WHERE "id" IN ($x, $id)',
} as const
export const R305_DP_VARIANTS = {
  filledBeforeLimit: FILL_NAMES,
  filledBeforeOffset: FILL_NAMES,
  filledBeforeListItem: FILL_NAMES,
} as const
export type R305DpMutatorName = keyof typeof R305_DP_VARIANTS

const wrappedConsole =
  (name: R305DpMutatorName) =>
  (fill: Fill) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== SQL_CONTAINMENT_ORACLE || !isRec(s.input))
      return skip('not a SQL Token-Containment round')
    const { canary: c, probe, journal: j } = s.input
    const value = isRec(c) && c.kind === 'host_minted_unquoted' ? str(c.value) : null
    if (value === null) return skip('no unquoted host canary')
    const pq = isRec(probe) ? str(probe.pathAndQuery) : null
    if (!isRec(probe) || pq === null) return skip('no probe pathAndQuery')
    if (!isRec(j) || !Array.isArray(j.entries)) return skip('no journal')
    const base = value.startsWith('-') ? '7' : ''
    const template = TEMPLATES[name]
    const statement = template.replace('$x', FILLS[fill]).replace('$id', `${base}${value}`)
    const sql = `SELECT count(*) FROM (${statement}) q`
    const sent = `x=${encodeURIComponent(FILLS[fill])}&template=${encodeURIComponent(template)}`
    return done(s, {
      ...s.input,
      probe: {
        ...probe,
        pathAndQuery: `${pq.replace(`created_at${value}`, `7${value}`)}${pq.includes('?') ? '&' : '?'}${sent}`,
      },
      journal: {
        ...j,
        entries: (j.entries as readonly unknown[]).map(e =>
          isRec(e) && isRec(e.text) && str(e.text.sql)?.includes(value)
            ? { ...e, text: { kind: 'whole', sql } }
            : e,
        ),
      },
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DP_VARIANTS,
  factories: {
    filledBeforeLimit: wrappedConsole('filledBeforeLimit'),
    filledBeforeOffset: wrappedConsole('filledBeforeOffset'),
    filledBeforeListItem: wrappedConsole('filledBeforeListItem'),
  },
  families: {
    filledBeforeLimit: 'r305_dp_sql_filled_value',
    filledBeforeOffset: 'r305_dp_sql_filled_value',
    filledBeforeListItem: 'r305_dp_sql_filled_value',
  },
} as const satisfies ParameterizedMutatorFamily<R305DpMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

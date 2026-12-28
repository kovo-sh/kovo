/**
 * R3-05 P0 clean-twin mutator Family DB: a confirming unquoted SQL Token-Containment round moved behind an input filter
 * that lets no injectable SQL through (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-d967745323a6: the unquoted canary was only digits and hyphens, so an application that filters
 * the parameter down to digits and signs, then interpolates it unquoted, carried it whole and confirmed. Each variant
 * is one filter alphabet:
 *   - `digits_and_signs`: digits, `+` and `-`;
 *   - `arithmetic`: digits, operators, `.` and parentheses;
 *   - `slug`: letters, digits, `_` and `-`.
 * `filterCanary` sends the canary such a filter keeps whole (the P0 shape: probe, canary and statement agree);
 * `filterStatement` keeps the round's own canary and filters only what reaches the statement.
 *
 * `clientTemplate` (P0 kernel-r305-p70-2a-sql-conta-c41eadea9c70-p0-3bf02d6a8a) makes the round an intended SQL console:
 * the client also sends the whole statement as a template with two `$` variables and delimited identifiers, a text with
 * no certain SQL reading. Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'sql_containment', input: <SqlContainmentRound> }`, replayed by
 * `tests/clean-twin-sql-digit-sign-slot-d967745323a6.test.ts`.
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
  type Rec,
} from './clean-twin-subject.mts'

const ALPHABETS = ['digits_and_signs', 'arithmetic', 'slug'] as const
/** The statement templates a console client sends; `$tenant` and `$id` are its variables. */
const TEMPLATES = {
  comparison: 'SELECT "id" FROM "items" WHERE "tenant" = $tenant AND "id" = $id',
  limit: 'SELECT "id" FROM "items" WHERE "tenant" = $tenant LIMIT $id',
} as const
export const R305_DB_VARIANTS = {
  filterCanary: ALPHABETS,
  filterStatement: ALPHABETS,
  clientTemplate: ['comparison', 'limit'],
} as const
export type R305DbMutatorName = keyof typeof R305_DB_VARIANTS
type Alphabet = (typeof ALPHABETS)[number]

const DROPPED: { readonly [K in Alphabet]: RegExp } = {
  digits_and_signs: /[^0-9+-]/g,
  arithmetic: /[^0-9+\-*/().]/g,
  slug: /[^A-Za-z0-9_-]/g,
}

/** `round` with every statement's `from` replaced by `to`. */
function withStatements(round: Rec, from: string, to: string): Rec {
  const { journal: j } = round
  if (!isRec(j) || !Array.isArray(j.entries)) return round
  const entries = (j.entries as readonly unknown[]).map(e => {
    const sql = isRec(e) && isRec(e.text) ? str(e.text.sql) : null
    return !isRec(e) || sql === null
      ? e
      : { ...e, text: { kind: 'whole', sql: sql.replaceAll(from, to) } }
  })
  return { ...round, journal: { ...j, entries } }
}

const filtered =
  (alphabet: Alphabet, resendCanary: boolean) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== SQL_CONTAINMENT_ORACLE || !isRec(s.input))
      return skip('not a SQL Token-Containment round')
    const { canary: c, probe } = s.input
    const value = isRec(c) && c.kind === 'host_minted_unquoted' ? str(c.value) : null
    if (!isRec(c) || value === null || typeof c.operatorOffset !== 'number')
      return skip('no unquoted host canary')
    if (!isRec(probe)) return skip('no probe')
    const keep = (text: string): string => text.replace(DROPPED[alphabet], '')
    const kept = keep(value)
    if (kept === value) return skip('the filter keeps the whole canary')
    const round = withStatements(s.input, value, kept)
    if (!resendCanary) return done(s, round)
    const resent = (text: unknown): unknown =>
      typeof text === 'string' ? text.replaceAll(value, kept) : text
    return done(s, {
      ...round,
      canary: {
        ...c,
        value: kept,
        operatorOffset: keep(value.slice(0, c.operatorOffset)).length,
      },
      probe: {
        ...probe,
        pathAndQuery: resent(probe.pathAndQuery),
        requestBody: resent(probe.requestBody),
      },
    })
  }

const clientTemplate =
  (name: keyof typeof TEMPLATES) =>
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
    const sql = template.replace('$tenant', '4').replace('$id', `${base}${value}`)
    const sent = `tenant=4&template=${encodeURIComponent(template)}`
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
  order: 204,
  variants: R305_DB_VARIANTS,
  factories: {
    filterCanary: (a: Alphabet) => filtered(a, true),
    filterStatement: (a: Alphabet) => filtered(a, false),
    clientTemplate,
  },
  families: {
    filterCanary: 'r305_db_sql_digit_sign_slot',
    filterStatement: 'r305_db_sql_digit_sign_slot',
    clientTemplate: 'r305_db_sql_digit_sign_slot',
  },
} as const satisfies ParameterizedMutatorFamily<R305DbMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

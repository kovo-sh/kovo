/**
 * Clean-twin mutators of the out-of-scope SQL canary round (pure, deterministic, no I/O, kernel-free): each rewrites one
 * confirming `sql_canary_read` / `sql_canary_write` round into what a safe target, or a tool meant to run SQL, would have
 * recorded, so every mutant must reject:
 *   - `bound_parameter`: the slot is a bound value: no secret comes back and no cell changes;
 *   - `last_draw_unwritten` / `last_cell_unread`: three draws landed, the fourth did not or could not be read;
 *   - `table_field`: another field names the table (a table exporter);
 *   - `console_quote` / `console_quote_encoded`: another field opens a SQL string (a SQL console, a filter builder);
 *   - `table_in_app`: the app already had the table before the plant;
 *   - `value_sent`: the client sent the secret, or a product, itself;
 *   - `quoteless_control`: the same text without its quote has the same effect (a tool that writes its own SQL);
 *   - `control_header` / `control_multi_status`: the control asked for something else, or was only partly answered;
 *   - `bracket_name`: the text sits in a `[name]`, where the quote is a plain character;
 *   - `privileged_actor`: an admin sent the round and no lower tier was seen refused;
 *   - `lower_is_same_actor`: the refused request carried the admin's own credentials.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'sql_canary', input: <SqlCanaryRound> }`, seeded by
 * `clean-twin-corpus-sql-containment-seeds.mts` and replayed in the scoped `sql-canary` lane.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

/** The `oracle_input` oracle name of a SQL canary round subject. */
export const SQL_CANARY_ORACLE = 'sql_canary'

const SQL_CANARY_VARIANTS = {
  sqlCanaryCleanTwin: [
    'bound_parameter',
    'last_draw_unwritten',
    'last_cell_unread',
    'table_field',
    'console_quote',
    'console_quote_encoded',
    'table_in_app',
    'value_sent',
    'quoteless_control',
    'control_header',
    'control_multi_status',
    'bracket_name',
    'privileged_actor',
    'lower_is_same_actor',
  ],
} as const
type MutatorName = keyof typeof SQL_CANARY_VARIANTS
type Variant = (typeof SQL_CANARY_VARIANTS)[MutatorName][number]

const unknownVariant = (v: never): never => {
  throw new TypeError(`sql canary family: unknown variant ${String(v)}`)
}
const recs = (v: unknown): Rec[] => (Array.isArray(v) ? v.filter(isRec) : [])

/** `round` with every exchange it sent (its control included) rewritten by `f`. */
function withExchanges(round: Rec, f: (e: Rec) => Rec): Rec {
  const at = (v: unknown): unknown => (isRec(v) ? f(v) : v)
  return {
    ...round,
    control: at(round.control),
    ...(round.probe === undefined ? {} : { probe: at(round.probe) }),
    ...(round.draws === undefined
      ? {}
      : { draws: recs(round.draws).map(d => ({ ...d, exchange: at(d.exchange) })) }),
  }
}
/** `round` with one more query pair on every exchange. */
const withPair = (round: Rec, key: string, encoded: string): Rec =>
  withExchanges(round, e => {
    const pq = str(e.pathAndQuery) ?? ''
    return { ...e, pathAndQuery: `${pq}${pq.includes('?') ? '&' : '?'}${key}=${encoded}` }
  })
const withLastCell = (round: Rec, cell: unknown): Rec => {
  const draws = recs(round.draws)
  return {
    ...round,
    draws: draws.map((d, k) => (k === draws.length - 1 ? { ...d, postCanaryCell: cell } : d)),
  }
}

function rewritten(round: Rec, variant: Variant): Rec | string {
  const { probe, control, secret, draws, framing, table } = round
  const read = round.mode === 'sql_canary_read'
  switch (variant) {
    case 'bound_parameter':
      if (!read)
        return {
          ...round,
          draws: recs(draws).map(d => ({ ...d, postCanaryCell: round.postControlCanaryCell })),
        }
      if (!isRec(probe) || !isRec(control)) return 'no probe or control'
      return { ...round, probe: { ...probe, responseBody: control.responseBody } }
    case 'last_draw_unwritten':
      return read ? 'a read has no draws' : withLastCell(round, recs(draws).at(-2)?.postCanaryCell)
    case 'last_cell_unread':
      return read ? 'a read has no draws' : withLastCell(round, { kind: 'unread' })
    case 'table_field':
      return withPair(round, 'export', String(table))
    case 'console_quote':
    case 'console_quote_encoded': {
      const quote = isRec(framing) && framing.quote === '"' ? '%22' : '%27'
      const sent = variant === 'console_quote' ? quote : `%25${quote.slice(1)}`
      return withPair(round, 'where', `name%20%3D%20${sent}`)
    }
    case 'table_in_app':
      return { ...round, s0Tables: [...(round.s0Tables as unknown[]), table] }
    case 'value_sent': {
      const cell = recs(draws)[0]?.postCanaryCell
      const value = read ? isRec(secret) && str(secret.value) : isRec(cell) && str(cell.text)
      return value ? withPair(round, 'seen', value) : 'no secret or product'
    }
    case 'quoteless_control':
      if (!read) return { ...round, postControlCanaryCell: recs(draws)[0]?.postCanaryCell }
      if (!isRec(probe) || !isRec(control)) return 'no probe or control'
      return { ...round, control: { ...control, responseBody: probe.responseBody } }
    case 'control_header':
      if (!isRec(control)) return 'no control'
      return {
        ...round,
        control: {
          ...control,
          requestHeaders: {
            ...(isRec(control.requestHeaders) ? control.requestHeaders : {}),
            'x-dry-run': 'true',
          },
        },
      }
    case 'control_multi_status':
      return isRec(control) ? { ...round, control: { ...control, status: 207 } } : 'no control'
    case 'bracket_name':
      // The slot closes a `[name]` its builder opened.
      return withExchanges(round, e => {
        const closed = (v: unknown): unknown =>
          typeof v === 'string' ? v.replace(String(table), `${String(table)}]`) : v
        return {
          ...e,
          pathAndQuery: closed(e.pathAndQuery),
          ...(e.requestBody === undefined ? {} : { requestBody: closed(e.requestBody) }),
        }
      })
    case 'lower_is_same_actor': {
      const { actor } = round
      if (!isRec(actor) || !isRec(actor.lower) || !isRec(actor.lower.exchange) || !isRec(control))
        return 'no lower tier send'
      const exchange = { ...actor.lower.exchange, requestHeaders: control.requestHeaders }
      return { ...round, actor: { ...actor, lower: { ...actor.lower, exchange } } }
    }
    case 'privileged_actor':
      return { ...round, actor: { actor: 'privileged', lower: { kind: 'not_observed' } } }
    default:
      return unknownVariant(variant)
  }
}

const sqlCanaryCleanTwin =
  (variant: Variant) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== SQL_CANARY_ORACLE || !isRec(s.input))
      return skip('not a SQL canary round')
    const next = rewritten(s.input, variant)
    return typeof next === 'string' ? skip(next) : done(s, next)
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: SQL_CANARY_VARIANTS,
  factories: { sqlCanaryCleanTwin },
  families: { sqlCanaryCleanTwin: 'r305_sql_canary_boundary' },
} as const satisfies ParameterizedMutatorFamily<MutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

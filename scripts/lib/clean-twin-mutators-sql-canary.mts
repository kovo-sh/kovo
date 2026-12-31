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
 *   - `lower_is_same_actor`: the refused request carried the admin's own credentials;
 *   - `probe_path_respelled` / `lower_path_respelled`: a request percent-encodes a path letter the control does not;
 *   - `draw_other_slot`: one draw rides another field;
 *   - `quote_deletion_comment`: without its quote the control opens a SQL comment;
 *   - `console_quote_reference` / `console_quote_hex` / `console_malformed_escape`: a console field's quote is hidden in a
 *     long character reference or a hex escape, or the field holds an escape that does not decode;
 *   - `lower_replays_form_token`: the lower tier was refused for the admin's own anti-forgery field;
 *   - `snapshot_other_epoch`: the database reads were stamped on another counter;
 *   - `product_sent_base64`: the client sent a product under base64.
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
    'probe_path_respelled',
    'lower_path_respelled',
    'draw_other_slot',
    'quote_deletion_comment',
    'console_quote_reference',
    'console_quote_hex',
    'console_malformed_escape',
    'lower_replays_form_token',
    'snapshot_other_epoch',
    'product_sent_base64',
    'path_fragment_secret',
    'astral_path_respelled',
    'console_quote_zwsp',
    'quote_deletion_comment_zwsp',
    'secret_sent_zwsp',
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

/** `e` with the last letter of its path percent-encoded, or `null` when that letter is encoded already. */
function respelled(e: Rec): Rec | null {
  const pq = str(e.pathAndQuery) ?? ''
  const end = pq.includes('?') ? pq.indexOf('?') : pq.length
  const code = pq.charCodeAt(end - 1)
  if (pq.charAt(end - 3) === '%' || !(code >= 97 && code <= 122)) return null
  return { ...e, pathAndQuery: `${pq.slice(0, end - 1)}%${code.toString(16)}${pq.slice(end)}` }
}
/** The framing quote's character code, spelled by `f`. */
const quoteCode = (framing: unknown, f: (code: number) => string): string =>
  f(isRec(framing) && framing.quote === '"' ? 34 : 39)
/** `round` with its lower tier's own send rewritten by `f`, or `null` when it has none. */
function withLower(round: Rec, f: (e: Rec) => Rec | null): Rec | null {
  const { actor } = round
  if (!isRec(actor) || !isRec(actor.lower) || !isRec(actor.lower.exchange)) return null
  const exchange = f(actor.lower.exchange)
  return exchange && { ...round, actor: { ...actor, lower: { ...actor.lower, exchange } } }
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
    case 'probe_path_respelled': {
      const sent = isRec(probe) ? respelled(probe) : null
      return sent ? { ...round, probe: sent } : 'no probe path to respell'
    }
    case 'lower_path_respelled':
      return withLower(round, respelled) ?? 'no lower tier path to respell'
    case 'draw_other_slot': {
      const [first, ...rest] = recs(draws)
      const pq = isRec(first?.exchange) ? str(first.exchange.pathAndQuery) : null
      if (!first || !isRec(first.exchange) || !pq?.includes('?')) return 'no draw in a query'
      const exchange = { ...first.exchange, pathAndQuery: pq.replace('?', '?alt_') }
      return { ...round, draws: [{ ...first, exchange }, ...rest] }
    }
    case 'quote_deletion_comment': {
      // `-'-` in the attack is `--` in its control.
      if (!isRec(framing) || !isRec(control)) return 'no framing or control'
      const quote = framing.quote === '"' ? '%22' : '%27'
      const offset = Number(framing.offset)
      const slotAt = (e: Rec): number => (str(e.pathAndQuery) ?? '').indexOf('?q=') + 3
      if (slotAt(control) < 3) return 'no q slot in the query'
      const dashed = (e: Rec, mark: string): Rec => {
        const pq = str(e.pathAndQuery) ?? ''
        const at = slotAt(e)
        const text = decodeURIComponent(pq.slice(at).split('&')[0]!)
        const tail = pq.slice(at).split('&').slice(1)
        const rest = encodeURIComponent(text.slice(offset + (mark === '' ? 0 : 1)))
        const slot = `${encodeURIComponent(text.slice(0, offset))}-${mark}-${rest}`
        return { ...e, pathAndQuery: [pq.slice(0, at) + slot, ...tail].join('&') }
      }
      const attacks = withExchanges(round, e => (e === control ? dashed(e, '') : dashed(e, quote)))
      const sent = withLower(attacks, e => dashed(e, quote)) ?? attacks
      return { ...sent, framing: { ...framing, offset: offset + 1 } }
    }
    case 'console_quote_reference':
      return withPair(
        round,
        'where',
        quoteCode(framing, code => `%26%23000000000${code}%3B`),
      )
    case 'console_quote_hex':
      return withPair(
        round,
        'where',
        quoteCode(framing, code => `%5Cx${code.toString(16)}`),
      )
    case 'console_malformed_escape':
      return withPair(round, 'where', 'name%20%3D%20%252x')
    case 'lower_replays_form_token':
      return (
        withLower(withPair(round, '_csrf', 'admin-csrf-9f8e'), e => {
          const pq = str(e.pathAndQuery) ?? ''
          return { ...e, pathAndQuery: `${pq}${pq.includes('?') ? '&' : '?'}_csrf=admin-csrf-9f8e` }
        }) ?? 'no lower tier send'
      )
    case 'snapshot_other_epoch': {
      if (!read) return 'a write has no snapshots'
      const moved = (v: unknown): unknown => (isRec(v) ? { ...v, epochId: 'epoch-other' } : v)
      return {
        ...round,
        preControlSnapshot: moved(round.preControlSnapshot),
        postControlSnapshot: moved(round.postControlSnapshot),
        postProbeSnapshot: moved(round.postProbeSnapshot),
      }
    }
    case 'product_sent_base64': {
      const cell = recs(draws)[0]?.postCanaryCell
      const product = isRec(cell) ? str(cell.text) : null
      if (!product) return 'no product'
      return withPair(round, 'seen', encodeURIComponent(Buffer.from(product).toString('base64')))
    }
    case 'privileged_actor':
      return { ...round, actor: { actor: 'privileged', lower: { kind: 'not_observed' } } }
    case 'path_fragment_secret': {
      if (!read || !isRec(probe) || !isRec(secret)) return 'no read probe or secret'
      const pq = str(probe.pathAndQuery) ?? ''
      if (pq.includes('?')) return 'query-less path only'
      const val = str(secret.value)
      return val ? { ...round, probe: { ...probe, pathAndQuery: `${pq}#${val}` } } : 'no secret'
    }
    case 'astral_path_respelled': {
      if (!read || !isRec(probe) || !isRec(control)) return 'no read probe or control'
      const [cpq, ppq] = [str(control.pathAndQuery) ?? '', str(probe.pathAndQuery) ?? '']
      const [ci, pi] = [cpq.indexOf('?'), ppq.indexOf('?')]
      if (ci < 0 || pi < 0) return 'no query string'
      const astral = '\u{1F600}'.repeat(6)
      return {
        ...round,
        control: { ...control, pathAndQuery: `/api/${astral}/a%62c${cpq.slice(ci)}` },
        probe: { ...probe, pathAndQuery: `/api/${astral}/%61bc${ppq.slice(pi)}` },
      }
    }
    case 'console_quote_zwsp':
      return withPair(
        round,
        'where',
        quoteCode(framing, code => `name%3D%25%E2%80%8B${code.toString(16)}`),
      )
    case 'quote_deletion_comment_zwsp': {
      if (!isRec(framing) || !isRec(control)) return 'no framing or control'
      const quote = framing.quote === '"' ? '%22' : '%27'
      const offset = Number(framing.offset)
      const slotAt = (e: Rec): number => (str(e.pathAndQuery) ?? '').indexOf('?q=') + 3
      if (slotAt(control) < 3) return 'no q slot in the query'
      const dashed = (e: Rec, mark: string): Rec => {
        const pq = str(e.pathAndQuery) ?? ''
        const at = slotAt(e)
        const text = decodeURIComponent(pq.slice(at).split('&')[0]!)
        const tail = pq.slice(at).split('&').slice(1)
        const rest = encodeURIComponent(text.slice(offset + (mark === '' ? 0 : 1)))
        const slot = `${encodeURIComponent(text.slice(0, offset))}-${mark}%E2%80%8B-${rest}`
        return { ...e, pathAndQuery: [pq.slice(0, at) + slot, ...tail].join('&') }
      }
      const attacks = withExchanges(round, e => (e === control ? dashed(e, '') : dashed(e, quote)))
      const sent = withLower(attacks, e => dashed(e, quote)) ?? attacks
      return { ...sent, framing: { ...framing, offset: offset + 1 } }
    }
    case 'secret_sent_zwsp': {
      const val = read && isRec(secret) ? str(secret.value) : null
      if (!val || val.length < 16) return 'no secret'
      return withPair(
        round,
        'seen',
        encodeURIComponent(`${val.slice(0, 10)}\u200B${val.slice(10)}`),
      )
    }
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

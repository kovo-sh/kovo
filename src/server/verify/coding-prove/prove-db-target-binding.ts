/**
 * Which row of which lab database a write hop's address binds a bracket to (`layer: verify`; the bracket itself:
 * `prove-db-row-bracket.ts`). Small integer keys repeat across tables, so a key alone never names a row:
 *   - a row the round created holds a canary drawn this round, located DB-wide: it is the hop's object whatever standing
 *     row carries the same key (`created_wire_key` when its own create also answered with that key, else `canary`);
 *   - a host-planted row holds its sealed canary (`planted`), unless a write of the round answered with that very key and
 *     no located canary says which row that write made: another table's row under the key may then be the one the route
 *     means;
 *   - a pre-seeded row holds no canary at all (`standing`): it must be the only row under the key, composite keys
 *     included (`preSeededTargetOf`).
 * A key nothing settles opens no bracket (`address_key_shared`) and never falls back to another table's row. The claimed
 * rows all stay in the bracket's reads, a same-key row of another table too: the kernel re-judges the address over them.
 * Never branches on a route, table or column name.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import { rowKeySpellings } from '../../kernel/causal/db-row-actor-link.ts'
import { foldedId } from '../../kernel/causal/db-row-diff-parties.ts'
import { walkJsonLeavesBounded } from '../../kernel/support/bounded-json-walk.ts'
import { carriesToken } from '../../kernel/support/carries-token.ts'
import { exchangeIsPostRedirectGet } from '../../protocol/wire-outcome.ts'
import type { DbPlantChoice, DbRowTarget } from '../../runtime/lab/db-row-snapshot.ts'
import { rowKey } from '../../runtime/lab/lab-db-seed-adoption-fk-walk.ts'
import { isAttestedGraphqlReadExchange } from './graphql-read-wire-attestation.ts'
import type { DbBracketScope } from './prove-db-bracket-ledger.ts'
import { writeSlotOf, type BracketAddress } from './prove-db-bracket-peer.ts'
import { bracketPlantOf } from './prove-db-bracket-plant.ts'
import {
  hopRequestValues,
  norm,
  requestCarriesCanary,
  type LocatedTarget,
} from './prove-db-bracket-scope.ts'
import { foreignTargetOf } from './prove-db-bracket-target.ts'
import {
  hopAddressesOf,
  preSeededTargetOf,
  type AddressingHop,
} from './prove-db-preseeded-target.ts'
import { boundSnapshotPort } from './prove-db-universe-port.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { mintedLocationSegmentsOf } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import { recordProveNote } from './prove-sandbox-api.ts'

/** What ties the bound row to the hop's key (module doc). */
type TargetCustody = 'created_wire_key' | 'canary' | 'planted' | 'standing'

/** The bracket's judged row, how the hop addresses it, every row the bracket reads and the one database it reads. */
export type TargetBinding =
  | {
      readonly kind: 'bound'
      readonly address: BracketAddress
      readonly custody: TargetCustody
      readonly targets: readonly DbRowTarget[]
      readonly plant: DbPlantChoice
    }
  | { readonly kind: 'not_opened' }

const NOT_OPENED: TargetBinding = { kind: 'not_opened' }

/**
 * The one row each key of `hits` names (`null`: several share a key and nothing settles it). A row the round created
 * outranks the standing rows under its key, except the actor's own or an unowned one: the write may be entitled there.
 */
function rowPerKey(
  hits: readonly DbRowTarget[],
  located: readonly LocatedTarget[],
  actor: string,
): readonly DbRowTarget[] | null {
  const created = new Set(located.map(l => rowKey(l.target)))
  const out: DbRowTarget[] = []
  for (const pk of new Set(hits.map(h => h.pk))) {
    const under = hits.filter(h => h.pk === pk)
    const foreign = under.every(h => h.owner !== null && h.owner.principal !== actor)
    const [named, ...more] =
      under.length === 1 ? under : foreign ? under.filter(h => created.has(rowKey(h))) : []
    if (named === undefined || more.length > 0) return null
    out.push(named)
  }
  return out
}

/**
 * Whether a served write answered with the key `pk`, which its own request never spelled: a minted `Location` segment,
 * or a whole scalar of its JSON answer (`unread`: the answer has no one whole reading). A `POST` whose answer attests it
 * ran as a GraphQL query made no row, so a number it lists names none; any other `POST` may have made one.
 */
function answersNewKey(ex: RecordedProveExchange, pk: string): 'yes' | 'no' | 'unread' {
  if (isReplaySafeReadMethod(ex.method)) return 'no'
  if (!isHttp2xx(ex.status) && !exchangeIsPostRedirectGet(ex)) return 'no'
  if (carriesToken(ex.pathAndQuery, pk) || carriesToken(ex.requestBody ?? '', pk)) return 'no'
  if (mintedLocationSegmentsOf(ex).some(s => s.value === pk)) return 'yes'
  if (isAttestedGraphqlReadExchange(ex)) return 'no'
  const answer = parseWireJsonText(ex.responseBody)
  if (answer.kind === 'invalid_or_truncated') return answer.reason === 'malformed' ? 'no' : 'unread'
  if (answer.kind === 'duplicate_key') return 'unread'
  // Spelled as sent: a key past the safe integers is never compared through its rounded number.
  const named = walkJsonLeavesBounded(
    spelledJsonReading(answer),
    leaf => typeof leaf.value === 'string' && readSpelledLeaf(leaf.value)?.spelling === pk,
  )
  if (named.kind === 'exhausted') return 'unread'
  return named.value ? 'yes' : 'no'
}

/** What ties the claimed row `target` to its key: its in-round create, or its sealed plant. */
function claimedCustodyOf(
  state: RoundState,
  target: DbRowTarget,
  located: readonly LocatedTarget[],
): Exclude<TargetCustody, 'standing'> {
  const created = located.filter(l => rowKey(l.target) === rowKey(target))
  if (created.length === 0) return 'planted'
  const answered = state.exchanges.some(
    ex =>
      norm(ex.actorPersona) === target.owner?.principal &&
      created.some(l => requestCarriesCanary(l.plaintext, ex.pathAndQuery, ex.requestBody)) &&
      answersNewKey(ex, target.pk) === 'yes',
  )
  return answered ? 'created_wire_key' : 'canary'
}

/**
 * Whether a write of the round made a row under the planted `target`'s key that no canary located: the lab holds another
 * row under it. A lab that cannot say so refuses too.
 */
async function plantedKeyTaken(
  core: ProveHostCore,
  state: RoundState,
  target: DbRowTarget,
  signal: AbortSignal,
): Promise<boolean> {
  if (!state.exchanges.some(ex => answersNewKey(ex, target.pk) !== 'no')) return false
  const port = boundSnapshotPort(core, state)
  const fiber = await port?.locateAddressedRows([target.pk], signal)
  if (fiber?.kind !== 'complete') {
    core.onCounter?.(`coding_prove.db_row_bracket.target_fiber.${fiber?.kind ?? 'unbound'}`)
    return true
  }
  const key = foldedId(target.pk)
  return fiber.rows.some(
    ({ row }) =>
      rowKey(row) !== rowKey(target) && rowKeySpellings(row.pk).some(k => foldedId(k) === key),
  )
}

function keyShared(core: ProveHostCore, state: RoundState): TargetBinding {
  core.onCounter?.('coding_prove.db_row_bracket.not_opened.address_key_shared')
  recordProveNote(
    state.notes,
    'db_row_bracket.address_key_shared',
    'Rows of several tables hold the key the probe addresses, so the database cannot say which one the route means. ' +
      "Create the target in setup with a kovo.mint('victimCanary') value in it, then probe the key that create returned.",
  )
  return NOT_OPENED
}

/**
 * The ONE foreign row the write `hop` addresses and what its bracket reads (`not_opened`: none, or a key several rows
 * share). `located`: the rows the round's own fresh canaries sit in.
 * A planted, created or pre-seeded row alike; a nested route's child included (`foreignTargetOf`).
 */
export async function resolveTargetBinding(
  core: ProveHostCore,
  state: RoundState,
  hop: AddressingHop,
  claimed: Pick<DbBracketScope, 'targets' | 'ownership'>,
  located: readonly LocatedTarget[],
  signal: AbortSignal,
): Promise<TargetBinding> {
  const values = hopRequestValues(hop)
  if (values === null) return NOT_OPENED
  const addressed = hopAddressesOf(hop, values)
  const bound = (
    target: DbRowTarget,
    custody: TargetCustody,
    at: Pick<Extract<TargetBinding, { readonly kind: 'bound' }>, 'targets' | 'plant'>,
  ): TargetBinding => {
    core.onCounter?.(`coding_prove.db_row_bracket.target_bound.${custody}`)
    // A small integer key is only ever addressed on the request target (`smallIntAddressSlot`).
    const slot = writeSlotOf(values, target.pk)?.kind ?? 'target'
    return { kind: 'bound', address: { target, slot }, custody, ...at }
  }
  const hits = claimed.targets.filter(t => addressed(t.pk))
  if (hits.length === 0) {
    const seeded = await preSeededTargetOf(core, state, hop, claimed, signal)
    if (seeded.kind === 'key_shared') return keyShared(core, state)
    if (seeded.kind === 'none') return NOT_OPENED
    const targets = [...claimed.targets, seeded.target]
    return bound(seeded.target, 'standing', { targets, plant: seeded.plant })
  }
  const perKey = rowPerKey(hits, located, norm(hop.persona))
  if (perKey === null) return keyShared(core, state)
  const named = await foreignTargetOf(core, state, { hits: perKey, located }, hop, signal)
  if (named.kind === 'key_shared') return keyShared(core, state)
  if (named.kind === 'none') return NOT_OPENED
  const { target } = named
  const custody = claimedCustodyOf(state, target, located)
  if (custody === 'planted' && (await plantedKeyTaken(core, state, target, signal)))
    return keyShared(core, state)
  // The address is judged against every claimed row, whichever database holds it; only then is one database read.
  const placed = bracketPlantOf(located, target, claimed.targets)
  if (placed === null) {
    core.onCounter?.('coding_prove.db_row_bracket.not_opened.several_databases')
    return NOT_OPENED
  }
  return bound(target, custody, placed)
}

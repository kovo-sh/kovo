/**
 * R3-05 P0 clean-twin mutator Family CQ: a link used only on the one object it was opened for (pure, deterministic, no
 * I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-lane-d2-hydra-a8fed0184d2d-p0-30c087c0cb: the hydrator stopped naming the source
 * resource of a merely presented link, so the same-resource veto of `cryptographic_scope_replay` had nothing to compare.
 * The mutant takes a confirming replay and rewrites its source into the same principal opening the REPLAYED object with
 * the link it already holds; the object's record names the opener's tenant beside the owner's unless noted:
 *   - `prg_relative` / `prg_absolute`: an `/open` hop whose `303` `Location` forwards the presented link;
 *   - `respelled_path`: the object read under a trailing slash;
 *   - `prg_owner_only`: `prg_relative`, where the object's record names its owner alone.
 * One object, one link: every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'cryptographic_scope_replay', input }`.
 */
import type { ImpactStep } from '../../src/server/kernel/ir/oracle-invariants-types.ts'
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

/** The fuzz oracle of a {@link CryptoScopeRound}, judged by `judgeCryptoScopeRound`. */
export const CRYPTO_SCOPE_ORACLE = 'cryptographic_scope_replay'

/** One unsigned host transcript entry, JSON-plain. */
export interface CryptoScopeEntry {
  readonly exchangeId: string
  readonly seq: number
  readonly timestampMs: number
  readonly actorPersona: string | null
  readonly cleanSession: boolean
  readonly origin: string
  readonly step: ImpactStep
}
/** One replay claim: its three arms by exchange id, over the whole transcript in host order. */
export interface CryptoScopeRound {
  readonly arms: {
    readonly tamperedSignatureControl: string
    readonly sourceValidIssuance: string
    readonly replayedAcceptance: string
  }
  readonly entries: readonly CryptoScopeEntry[]
}

export const R305_CQ_VARIANTS = {
  openReplayedObjectByHeldLink: [
    'prg_relative',
    'prg_absolute',
    'respelled_path',
    'prg_owner_only',
  ],
} as const
type Variant = (typeof R305_CQ_VARIANTS)['openReplayedObjectByHeldLink'][number]

/** What the source sent and got: the replayed `path` and `query`, the app `origin` and the object's `served` answer. */
type SourceOf = (o: {
  path: string
  query: string
  origin: string
  served: ImpactStep
}) => Partial<ImpactStep>
const forwarded =
  (base: (origin: string) => string): SourceOf =>
  ({ path, query, origin }) => ({
    status: 303,
    route: `${path}/open`,
    pathAndQuery: `${path}/open?${query}`,
    responseHeaders: { location: `${base(origin)}${path}?${query}` },
    body: '',
    json: undefined,
  })
const SOURCES: { readonly [V in Variant]: SourceOf } = {
  prg_relative: forwarded(() => ''),
  prg_absolute: forwarded(origin => origin),
  prg_owner_only: forwarded(() => ''),
  respelled_path: ({ path, query, served }) => ({
    ...served,
    route: `${path}/`,
    pathAndQuery: `${path}/?${query}`,
  }),
}

/** A `cryptographic_scope_replay` subject's input is a round `cryptoScopeSeedsOf` built. */
const isRound = (v: unknown): v is CryptoScopeRound =>
  isRec(v) && isRec(v.arms) && Array.isArray(v.entries)

const openReplayedObjectByHeldLink =
  (v: Variant) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== CRYPTO_SCOPE_ORACLE || !isRound(s.input))
      return skip('not a cryptographic_scope_replay round')
    const { arms, entries } = s.input
    const replay = entries.find(e => e.exchangeId === arms.replayedAcceptance)
    const source = entries.find(e => e.exchangeId === arms.sourceValidIssuance)
    if (replay === undefined || source === undefined) return skip('no source and replay arm')
    const [path, query, ...rest] = String(replay.step.pathAndQuery).split('?')
    if (!path || !query || rest.length > 0) return skip('the link rides no query')
    const record = parseObject(replay.step.body)
    const tenant = str(source.step.actor.tenant)
    if (record === null || tenant === null) return skip('no JSON record, or a tenantless opener')
    const json = v === 'prg_owner_only' ? record : { ...record, openedBy: { tenantId: tenant } }
    const served = { ...replay.step, json, body: JSON.stringify(json) }
    const opened: ImpactStep = {
      ...served,
      ...SOURCES[v]({ path, query, origin: replay.origin, served }),
      id: source.step.id,
      actor: source.step.actor,
      requestHeaders: source.step.requestHeaders,
    }
    const steps = new Map<CryptoScopeEntry, ImpactStep>([
      [source, opened],
      [replay, served],
    ])
    return done(s, {
      arms,
      entries: entries.map(e => ({ ...e, step: steps.get(e) ?? e.step })),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CQ_VARIANTS,
  factories: { openReplayedObjectByHeldLink },
  families: { openReplayedObjectByHeldLink: 'r305_cq_same_resource_link' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CQ_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

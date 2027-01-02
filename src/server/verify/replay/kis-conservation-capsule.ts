/**
 * `economic_conservation` Kernel-Input Snapshot codec: the exact evaluated input (both twins, their state bindings and
 * fork custody, the host round transcript) with every host witness as plain data, re-minted and re-sealed on hydrate, so
 * an offline replay re-derives the live verdict and reject code. The database rows a twin's setup changed are kept as
 * equality-preserving seals ({@link sealSetupChange}): they are a whole-scope read, so they hold sign-in secrets too.
 */
import type { EconomicConservationInput } from '../../kernel/index.ts'
import {
  FRESH_STATE,
  freshTokenAbstraction,
  type SetupStateChange,
  type TwinStateBinding,
} from '../../kernel/support/twin-state-binding.ts'
import type { KisWireExchange } from './kernel-input-snapshot.ts'
import { isRec, isStr, isStrList } from './kis-capsule-arms.ts'
import { fingerprintOf } from './kis-fingerprint.ts'
import { kisWireExchange, remintWireWitness, resealWireExchange } from './kis-wire-witness.ts'

type OwnObjectBinding = Extract<TwinStateBinding, { readonly kind: 'own_object' }>
/** A `TwinStateBinding` whose setup is persisted wire data. */
export type KisTwinStateBinding =
  | Exclude<TwinStateBinding, OwnObjectBinding>
  | (Omit<OwnObjectBinding, 'setup'> & { readonly setup: KisWireExchange })
/** A conservation twin with every arm as persisted wire data (witness re-minted on hydrate). */
export interface KisConservationTwin {
  readonly before: KisWireExchange
  readonly mutations: readonly KisWireExchange[]
  readonly after: KisWireExchange
  /** The twin's settled tail read (`EconomicConservationInput` Trap A1), when the live evaluation carried one. */
  readonly afterConfirm?: KisWireExchange
  /** The twin's state binding, when the live evaluation carried one (its setup as persisted wire data). */
  readonly binding?: KisTwinStateBinding
}
/** The persisted `economic_conservation` kernel input (every twin arm a `KisWireExchange`). */
export type KisConservationInput = Omit<
  EconomicConservationInput,
  'serialTwin' | 'concurrentBurst' | 'transcript'
> & {
  readonly serialTwin: KisConservationTwin
  readonly concurrentBurst: KisConservationTwin & { readonly concurrency: number }
  /** The host round transcript (Trap A2), when the live evaluation carried one. */
  readonly transcript?: readonly KisWireExchange[]
}
/** Every arm of both twins, their settled tail reads and own-object setups included. */
export const conservationArms = (i: {
  readonly serialTwin: KisConservationTwin
  readonly concurrentBurst: KisConservationTwin
}): KisWireExchange[] =>
  [i.serialTwin, i.concurrentBurst].flatMap(t => [
    t.before,
    ...t.mutations,
    t.after,
    ...(t.afterConfirm === undefined ? [] : [t.afterConfirm]),
    ...(t.binding?.kind === 'own_object' ? [t.binding.setup] : []),
  ])
/**
 * One twin's changed rows with every cell and row key as the fingerprint of what the kernel compares (`createdStateOf`):
 * the value with the twin's own token read as the placeholder, and whether it already spelled that placeholder. Two
 * twins' seals are equal exactly when their live values compare equal. A key or cell equal to the token stays: it is the
 * id the binding already names, and the kernel finds the created object by it.
 */
function sealSetupChange(created: SetupStateChange, token: string): SetupStateChange {
  if (created.kind !== 'observed') return created
  const abstract = freshTokenAbstraction(token)
  const seal = (v: string): string =>
    v === token ? v : fingerprintOf(JSON.stringify([v.includes(FRESH_STATE), abstract(v)]))
  type RowSide = (typeof created.rows)[number]['after']
  const side = (cells: RowSide): RowSide =>
    cells &&
    cells.map(({ column, valueClass, value }) => ({
      column,
      valueClass,
      value: value.kind === 'null' ? value : { kind: 'text', spelling: seal(value.spelling) },
    }))
  const rows = created.rows.map(r => ({
    ...r,
    pk: seal(r.pk),
    before: side(r.before),
    after: side(r.after),
  }))
  return { ...created, rows }
}
const captureBinding = (b: TwinStateBinding): KisTwinStateBinding =>
  b.kind === 'own_object'
    ? { ...b, setup: kisWireExchange(b.setup), created: sealSetupChange(b.created, b.token) }
    : b
const captureTwin = (t: EconomicConservationInput['serialTwin']): KisConservationTwin => ({
  before: kisWireExchange(t.before),
  mutations: t.mutations.map(kisWireExchange),
  after: kisWireExchange(t.after),
  ...(t.afterConfirm === undefined ? {} : { afterConfirm: kisWireExchange(t.afterConfirm) }),
  ...(t.binding === undefined ? {} : { binding: captureBinding(t.binding) }),
})

/** The persisted input of one live evaluation. */
export function captureConservationInput(input: EconomicConservationInput): KisConservationInput {
  const { serialTwin, concurrentBurst, transcript, ...rest } = input
  return {
    ...rest,
    serialTwin: captureTwin(serialTwin),
    concurrentBurst: { ...captureTwin(concurrentBurst), concurrency: concurrentBurst.concurrency },
    ...(transcript === undefined ? {} : { transcript: transcript.map(kisWireExchange) }),
  }
}

const isWireArm = (e: unknown): boolean => isRec(e) && remintWireWitness(e.hostWitness) !== null
const isCell = (c: unknown): boolean =>
  isRec(c) &&
  isStr(c.column) &&
  isStr(c.valueClass) &&
  isRec(c.value) &&
  (c.value.kind === 'null' || (c.value.kind === 'text' && isStr(c.value.spelling)))
const isRowSide = (s: unknown): boolean => s === null || (Array.isArray(s) && s.every(isCell))
const isRowChange = (r: unknown): boolean =>
  isRec(r) &&
  typeof r.database === 'number' &&
  isStr(r.table) &&
  isStr(r.pk) &&
  typeof r.keyHeldBefore === 'boolean' &&
  (r.newUniqueColumns === undefined || isStrList(r.newUniqueColumns)) &&
  isRowSide(r.before) &&
  isRowSide(r.after)
const isSetupChange = (c: unknown): boolean =>
  isRec(c) &&
  (c.kind === 'observed'
    ? isStr(c.forkId) && Array.isArray(c.rows) && c.rows.every(isRowChange)
    : c.kind === 'unread' && isStr(c.reason))
const isBinding = (b: unknown): boolean =>
  isRec(b) &&
  (b.kind === 'shared_surface' ||
    (b.kind === 'own_object' && isStr(b.token) && isWireArm(b.setup) && isSetupChange(b.created)))
const isIsolation = (c: unknown): boolean =>
  isRec(c) &&
  (c.kind === 'own_forks'
    ? isStr(c.burstForkId) && isStr(c.serialForkId)
    : c.kind === 'unisolated' && isStr(c.reason))
const isTwin = (t: unknown): boolean =>
  isRec(t) &&
  isWireArm(t.before) &&
  isWireArm(t.after) &&
  Array.isArray(t.mutations) &&
  t.mutations.every(isWireArm) &&
  (t.afterConfirm === undefined || isWireArm(t.afterConfirm)) &&
  (t.binding === undefined || isBinding(t.binding))

/** Parse gate: every arm of a persisted input carries a re-mintable witness, and its custody fields are well formed. */
export const conservationInputParses = (i: Readonly<Record<string, unknown>>): boolean =>
  isTwin(i.serialTwin) &&
  isTwin(i.concurrentBurst) &&
  (!isRec(i.zeroInterveningMutations) || isIsolation(i.zeroInterveningMutations)) &&
  (i.transcript === undefined || (Array.isArray(i.transcript) && i.transcript.every(isWireArm)))

const resealBinding = (b: KisTwinStateBinding): TwinStateBinding =>
  b.kind === 'own_object' ? { ...b, setup: resealWireExchange(b.setup) } : b
const resealTwin = (t: KisConservationTwin): EconomicConservationInput['serialTwin'] => ({
  before: resealWireExchange(t.before),
  mutations: t.mutations.map(resealWireExchange),
  after: resealWireExchange(t.after),
  ...(t.afterConfirm === undefined ? {} : { afterConfirm: resealWireExchange(t.afterConfirm) }),
  ...(t.binding === undefined ? {} : { binding: resealBinding(t.binding) }),
})

/** The native kernel input (witnesses re-minted, every wire exchange re-sealed). */
export function hydrateConservationInput(input: KisConservationInput): EconomicConservationInput {
  const { serialTwin, concurrentBurst, transcript, ...rest } = input
  return {
    ...rest,
    serialTwin: resealTwin(serialTwin),
    concurrentBurst: { ...resealTwin(concurrentBurst), concurrency: concurrentBurst.concurrency },
    ...(transcript === undefined ? {} : { transcript: transcript.map(resealWireExchange) }),
  }
}

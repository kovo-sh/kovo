/**
 * DJBLH W1-A1 projector parity harness (shared by the sharded `tests/projector-full-corpus-parity*.test.ts` gates).
 *
 * Every helper takes a REFERENCE kernel input (built by the incumbent fixtures exactly as the host builds it today),
 * decomposes it into what a `kovo.prove` round carries -- host facts in host order, each tagged only with the arm
 * (intent key) that sent it, plus the sealed custody half -- and settles that request through the ONE public path
 * (`MINIMAL_KOVO_SDK.prove` -> `oracles/<family>.projector.ts` -> untouched kernel). The gates then compare the
 * projector's settlement with the reference kernel call: byte-identical KIS for codec-covered families, the exact
 * verdict (confirmed, reject code, receipt envelope) for direct families.
 */
import assert from 'node:assert/strict'
import { createKernel } from '../../src/server/kernel/index.ts'
import {
  inlineKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { GENERATED_ORACLE_PROJECTORS } from '../../src/server/verify/coding-prove/oracles/generated-oracle-projectors.ts'
import {
  MINIMAL_KOVO_SDK,
  type MinimalProveRequest,
} from '../../src/server/verify/coding-prove/sdk-minimal-surface.ts'
import {
  HOST_CUSTODY_ARM,
  type ExchangeRef,
  type ProjectionOutcome,
  type ProveArm,
  type ProveFact,
} from '../../src/server/verify/coding-prove/projector/universal-fact-projector.ts'

export const kernel = createKernel()
export const META = { opId: null, failedStage: null, personas: [] } as const
export type Family = keyof typeof GENERATED_ORACLE_PROJECTORS

type Rec = Readonly<Record<string, unknown>>
const rec = (input: unknown): Rec => input as Rec
const intentKeysOf = (family: Family): readonly string[] =>
  GENERATED_ORACLE_PROJECTORS[family].intentKeys

function custodyOf(input: Rec, drop: ReadonlySet<string>): Rec {
  return Object.fromEntries(Object.entries(input).filter(([k]) => !drop.has(k)))
}

function request(family: Family, facts: readonly ProveFact<ExchangeRef>[], custody: Rec) {
  return {
    oracle: family,
    facts,
    custody,
    anonControls: { kind: 'explicit' },
    meta: META,
    kernel,
  } as unknown as MinimalProveRequest
}

/** The arms naming exchange id `id` across the projector's id slots (a list slot's arm carries its list position). */
function idArms(input: Rec, keys: readonly string[], id: string): ProveArm[] {
  const arms: ProveArm[] = []
  for (const key of keys) {
    const v = input[key]
    if (v === id) arms.push({ key, ordinal: 0 })
    else if (Array.isArray(v)) v.forEach((x, i) => x === id && arms.push({ key, ordinal: i }))
  }
  return arms
}

/** Every exchange id an id slot names (in table order), deduplicated. */
function namedIds(input: Rec, keys: readonly string[]): string[] {
  const ids = keys.flatMap(k => {
    const v = input[k]
    return typeof v === 'string' ? [v] : Array.isArray(v) ? (v as string[]) : []
  })
  return [...new Set(ids)]
}

/**
 * An exchange-id kernel input as a prove round: every transcript exchange is one fact in host order, tagged with the
 * id slots naming it; an id naming no transcript exchange is a host-custody fact (placed, never transcript).
 */
export function idSlotRequest(family: Family, input: unknown, transcriptKey: string) {
  const r = rec(input)
  const keys = intentKeysOf(family)
  const transcript = r[transcriptKey] as readonly ExchangeRef[]
  const seen = new Set(transcript.map(e => e.exchangeId))
  const facts: ProveFact<ExchangeRef>[] = transcript.map(exchange => ({
    exchange,
    arms: idArms(r, keys, exchange.exchangeId),
  }))
  for (const id of namedIds(r, keys).filter(id => !seen.has(id)))
    facts.push({
      exchange: { exchangeId: id },
      arms: [{ key: HOST_CUSTODY_ARM, ordinal: 0 }, ...idArms(r, keys, id)],
    })
  return request(family, facts, custodyOf(r, new Set([...keys, transcriptKey])))
}

/** A host-sealed graph / witness kernel input as a prove round: custody is every non-pointer field. */
export function graphRequest(family: Family, input: unknown) {
  const r = rec(input)
  const keys = intentKeysOf(family)
  const facts = namedIds(r, keys).map(id => ({
    exchange: { exchangeId: id },
    arms: idArms(r, keys, id),
  }))
  return request(family, facts, custodyOf(r, new Set(keys)))
}

/** A zero-transcript slot kernel input as a prove round: one fact per placed exchange, tagged with its slots. */
export function slotRequest(family: Family, input: unknown) {
  const r = rec(input)
  const keys = intentKeysOf(family)
  const byExchange = new Map<ExchangeRef, ProveArm[]>()
  const tag = (exchange: unknown, arm: ProveArm): void => {
    if (exchange === null || exchange === undefined) return
    const ex = exchange as ExchangeRef
    byExchange.set(ex, [...(byExchange.get(ex) ?? []), arm])
  }
  for (const key of keys) {
    const v = r[key]
    if (Array.isArray(v)) v.forEach((ex, ordinal) => tag(ex, { key, ordinal }))
    else tag(v, { key, ordinal: 0 })
  }
  const facts = [...byExchange].map(([exchange, arms]) => ({ exchange, arms }))
  return request(family, facts, custodyOf(r, new Set(keys)))
}

/** A thunk's value, or the error it threw (`name: message`). */
export type Settled<T> =
  | { readonly kind: 'ok'; readonly value: T }
  | { readonly kind: 'threw'; readonly error: string }
export function settled<T>(f: () => T): Settled<T> {
  try {
    return { kind: 'ok', value: f() }
  } catch (e) {
    return { kind: 'threw', error: e instanceof Error ? `${e.name}: ${e.message}` : String(e) }
  }
}

/**
 * A case the incumbent path throws on (a malformed or retired input): the projector path fails closed too, either by
 * the identical throw or by a typed refusal before any kernel call; it never settles a verdict.
 */
export function assertFailsClosedLike(
  label: string,
  req: MinimalProveRequest,
  refError: string,
): void {
  const got = settled(() => MINIMAL_KOVO_SDK.prove(req))
  if (got.kind === 'threw') assert.equal(got.error, refError, `${label}: failure differs`)
  else assert.equal(got.value.kind, 'refused', `${label}: settled a case the incumbent refuses`)
}

/** The projector's settlement, or a failure naming the refusal. */
export function prove(req: MinimalProveRequest) {
  const out: ProjectionOutcome = MINIMAL_KOVO_SDK.prove(req)
  assert.equal(out.kind, 'projected', JSON.stringify(out.kind === 'refused' ? out.refusal : null))
  assert.ok(out.kind === 'projected')
  return out.result
}

const kisBytes = (s: KernelInputSnapshotV1): string => JSON.stringify(inlineKernelInputSnapshot(s))

/** A KIS-covered family: the projector's snapshot is byte-identical to the reference capture. */
export function assertKisParity(
  label: string,
  req: MinimalProveRequest,
  reference: KernelInputSnapshotV1,
): KernelInputSnapshotV1 {
  const result = prove(req)
  assert.equal(result.kind, 'kis', `${label}: settled a direct verdict, not a KIS`)
  assert.ok(result.kind === 'kis')
  assert.equal(kisBytes(result.snapshot), kisBytes(reference), `${label}: KIS bytes differ`)
  assert.equal(
    result.verdict.confirmed,
    reference.verdict.confirmed,
    `${label}: relayed verdict differs`,
  )
  return result.snapshot
}

interface VerdictCore {
  readonly confirmed: boolean
  readonly rejectedBy?: string | null
}

/**
 * A direct family: the projector's family-stamped verdict is the reference verdict exactly (confirmed, reject code,
 * every evidence byte, and the frozen receipt envelope of a confirmation); the reference matches the fixture's pin.
 * The one sanctioned difference is EARLIER fail-closed: an input missing a field the kernel input type requires is
 * refused before any kernel call (`missing_slot` naming that absent field), and only where the reference rejects too.
 * Returns how the projector settled.
 */
export function assertDirectParity(
  label: string,
  family: Family,
  req: MinimalProveRequest,
  reference: unknown,
  expected: { readonly confirmed: boolean },
): 'verdict' | 'pre_kernel_refusal' {
  const ref = reference as VerdictCore
  assert.equal(ref.confirmed, expected.confirmed, `${label}: reference drifted from its pin`)
  const out = MINIMAL_KOVO_SDK.prove(req)
  if (out.kind === 'refused') {
    const { refusal } = out
    assert.equal(refusal.code, 'missing_slot', `${label}: refused ${JSON.stringify(refusal)}`)
    assert.ok(refusal.code === 'missing_slot')
    const custody = (req as unknown as { readonly custody: Rec }).custody
    assert.equal(custody[refusal.slot] ?? null, null, `${label}: refused a present field`)
    assert.equal(ref.confirmed, false, `${label}: refused a case the kernel confirms`)
    return 'pre_kernel_refusal'
  }
  const result = out.result
  assert.equal(result.kind, 'direct', `${label}: expected a direct verdict`)
  assert.ok(result.kind === 'direct')
  assert.equal(result.family, family)
  const got = result.verdict as VerdictCore
  assert.equal(got.confirmed, ref.confirmed, `${label}: confirmed differs`)
  assert.equal(got.rejectedBy ?? null, ref.rejectedBy ?? null, `${label}: reject code differs`)
  assert.equal(Object.isFrozen(got), Object.isFrozen(ref), `${label}: receipt envelope differs`)
  assert.equal(JSON.stringify(got), JSON.stringify(ref), `${label}: verdict bytes differ`)
  assert.deepEqual(got, ref, `${label}: verdict differs`)
  return 'verdict'
}

/** Every pinned family case: at least one confirmed (vulnerable) and one rejected (clean twin) case. */
export function assertBothSides(cases: readonly { readonly confirmed: boolean }[]): void {
  assert.ok(
    cases.some(c => c.confirmed),
    'no confirmed case',
  )
  assert.ok(
    cases.some(c => !c.confirmed),
    'no clean-twin case',
  )
}

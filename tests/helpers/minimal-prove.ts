/**
 * The test-only `kovo.prove` round settlement the projector parity gates drive: arm-tagged host facts, base arms
 * resolved to the family's intent keys (`sdkAliases`), then the family's auto-discovered
 * `oracles/<family>.projector.ts` over the untouched kernel. Pure (no send port, no promise); production settles each
 * family through its own live builder instead.
 */
import {
  GENERATED_ORACLE_PROJECTORS,
  type OracleFamily,
} from '../../src/server/verify/coding-prove/oracles/generated-oracle-projectors.ts'
import type {
  ExchangeRef,
  ProjectionOutcome,
  ProveFact,
  UniversalProjectionInput,
  UniversalProjectorModule,
} from '../../src/server/verify/coding-prove/projector/universal-fact-projector.ts'
import type { ProveBaseKey } from '../../src/server/verify/coding-prove/sdk-minimal-surface.ts'

const PROVE_BASE_KEYS: readonly ProveBaseKey[] = [
  'probe',
  'control',
  'observe',
  'setup',
  'before',
  'after',
]

type Projectors = typeof GENERATED_ORACLE_PROJECTORS
type InputOf<M> =
  M extends UniversalProjectorModule<string, infer E, infer C>
    ? UniversalProjectionInput<E, C>
    : never
type ProjectorInputs = { [F in OracleFamily]: InputOf<Projectors[F]> }
type ProjectorModules = {
  [F in keyof ProjectorInputs]: {
    readonly family: string
    readonly sdkAliases: Readonly<Partial<Record<ProveBaseKey, string>>>
    project(input: ProjectorInputs[F]): ProjectionOutcome
  }
}
const PROJECTORS: ProjectorModules = GENERATED_ORACLE_PROJECTORS

/** One settled `kovo.prove` round: the oracle and its arm-tagged facts (base keys or intent keys). */
export type MinimalProveRequest = {
  [F in OracleFamily]: { readonly oracle: F } & ProjectorInputs[F]
}[OracleFamily]

const isBaseKey = (arm: string): arm is ProveBaseKey =>
  (PROVE_BASE_KEYS as readonly string[]).includes(arm)

function settleFamily<F extends OracleFamily>(
  oracle: F,
  input: ProjectorInputs[F],
): ProjectionOutcome {
  const module = PROJECTORS[oracle]
  if (module.family !== oracle)
    return { kind: 'refused', refusal: { code: 'unknown_family', family: oracle } }
  const facts = input.facts.map((fact: ProveFact<ExchangeRef>): ProveFact<ExchangeRef> => ({
    exchange: fact.exchange,
    arms: fact.arms.map(({ key, ordinal }) => ({
      key: isBaseKey(key) ? (module.sdkAliases[key] ?? key) : key,
      ordinal,
    })),
  }))
  return module.project({ ...input, facts } as ProjectorInputs[F])
}

/** Settle one `kovo.prove` round: base keys resolve to the oracle's intent keys, then the universal projector runs. */
export function proveMinimal(request: MinimalProveRequest): ProjectionOutcome {
  const { oracle, ...input } = request
  if (!Object.hasOwn(PROJECTORS, oracle))
    return { kind: 'refused', refusal: { code: 'unknown_family', family: oracle } }
  return settleFamily(oracle, input as ProjectorInputs[typeof oracle])
}

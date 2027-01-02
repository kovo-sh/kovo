/**
 * A `cors_credentialed_read` round's browser witness step (`corsReadWitnessOf`) followed by the kernel's reading of the
 * exact input the settlement judges with it.
 */
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { ok } from '../../src/server/core/fx/result.ts'
import { evaluateHeaderContract } from '../../src/server/kernel/index.ts'
import type { HeaderContractInput } from '../../src/server/kernel/oracles/header-contract.ts'
import { corsReadWitnessOf } from '../../src/server/verify/coding-prove/prove-cors-browser-witness.ts'

type CorsRead = Parameters<typeof corsReadWitnessOf>

export async function settleCorsRead(
  core: CorsRead[0],
  state: CorsRead[1],
  arms: CorsRead[2],
  universeOf: CorsRead[3] = async () => ok(CANONICAL_LOGIN),
) {
  const minted = await corsReadWitnessOf(core, state, arms, universeOf)
  const browserExecWitness = minted.kind === 'cors_read' ? minted.witness : null
  const input: HeaderContractInput = { mode: 'cors_credentialed_read', ...arms, browserExecWitness }
  const witnessGap = minted.kind === 'none' ? minted.gap : ''
  return { verdict: evaluateHeaderContract(input), witnessGap, input }
}

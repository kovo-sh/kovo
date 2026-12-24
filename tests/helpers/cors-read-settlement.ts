/**
 * A `cors_credentialed_read` round's browser witness step (`corsReadWitnessOf`) followed by the kernel's reading of the
 * exact input the settlement judges with it.
 */
import { evaluateHeaderContract } from '../../src/server/kernel/index.ts'
import type { HeaderContractInput } from '../../src/server/kernel/oracles/header-contract.ts'
import { corsReadWitnessOf } from '../../src/server/verify/coding-prove/prove-cors-browser-witness.ts'

export async function settleCorsRead(...[core, state, arms]: Parameters<typeof corsReadWitnessOf>) {
  const minted = await corsReadWitnessOf(core, state, arms)
  const browserExecWitness = minted.kind === 'cors_read' ? minted.witness : null
  const input: HeaderContractInput = { mode: 'cors_credentialed_read', ...arms, browserExecWitness }
  const witnessGap = minted.kind === 'none' ? minted.gap : ''
  return { verdict: evaluateHeaderContract(input), witnessGap, input }
}

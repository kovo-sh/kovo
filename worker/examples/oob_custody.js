// oob_custody: a host-minted OOB canary must be fetched by the target only from the variant arm.
// Run: kovo-prove --oracle oob_custody --script /opt/kovo-examples/oob_custody.js
export default async function prove(kovo) {
  const send = (persona, method, path, json) => kovo.http({ persona, method, path, json })
  const inert = await kovo.mint('oob_inert')
  const canary = await kovo.mint('oob_canary')
  const control_arm = await send('principal_a', 'POST', kovo.route('input'), { url: inert })
  const variant_arm = await send('principal_a', 'POST', kovo.route('input'), { url: canary })
  const witness = await kovo.oob.wait(canary)
  return {
    oracle: 'oob_custody',
    control_arm: control_arm.exchangeId,
    variant_arm: variant_arm.exchangeId,
    canary,
    witness: witness.id,
  }
}

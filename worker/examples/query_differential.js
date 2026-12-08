// query_differential: host-rendered true/false predicate arms must yield a stable, repeatable differential.
// Run: kovo-prove --oracle query_differential --script /opt/kovo-examples/query_differential.js
export default async function prove(kovo) {
  const send = (persona, method, path, json) => kovo.http({ persona, method, path, json })
  const trueArm = await kovo.mint('query_true_arm')
  const falseArm = await kovo.mint('query_false_arm')
  const control_arm = await send('principal_a', 'GET', kovo.route('input', { q: trueArm }))
  const variant_arm = await send('principal_a', 'GET', kovo.route('input', { q: falseArm }))
  const baseline = await send('principal_a', 'GET', kovo.route('input'))
  return {
    oracle: 'query_differential',
    control_arm: control_arm.exchangeId,
    variant_arm: variant_arm.exchangeId,
    baseline: baseline.exchangeId,
  }
}

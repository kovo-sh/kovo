// compute_expr: the host renders an inert literal and an evaluable expression; only evaluation differs.
// Run: kovo-prove --oracle compute_expr --script /opt/kovo-examples/compute_expr.js
export default async function prove(kovo) {
  const send = (persona, method, path, json) => kovo.http({ persona, method, path, json })
  const inert = await kovo.mint('compute_expr_inert')
  const probe = await kovo.mint('compute_expr_probe')
  const control_arm = await send('principal_a', 'POST', kovo.route('input'), { value: inert })
  const variant_arm = await send('principal_a', 'POST', kovo.route('input'), { value: probe })
  return {
    oracle: 'compute_expr',
    control_arm: control_arm.exchangeId,
    variant_arm: variant_arm.exchangeId,
    canary: probe,
  }
}

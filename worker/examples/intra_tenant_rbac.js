// intra_tenant_rbac: in one tenant, lower-role principal_b must not perform principal_a's privileged action.
// Run: kovo-prove --oracle intra_tenant_rbac --script /opt/kovo-examples/intra_tenant_rbac.js
export default async function prove(kovo) {
  const send = (persona, method, path, json) => kovo.http({ persona, method, path, json })
  const subject = await kovo.mint('record', { principal: 'principal_a' })
  const path = kovo.route('privileged_action', { id: subject })
  const control_arm = await send('principal_a', 'POST', path)
  const variant_arm = await send('principal_b', 'POST', path)
  const readback = await send('principal_a', 'GET', kovo.route('read', { id: subject }))
  return {
    oracle: 'intra_tenant_rbac',
    control_arm: control_arm.exchangeId,
    variant_arm: variant_arm.exchangeId,
    readback: readback.exchangeId,
  }
}

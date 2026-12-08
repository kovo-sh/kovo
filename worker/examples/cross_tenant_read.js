// cross_tenant_read: principal_b must not read a record minted for principal_a.
// Run: kovo-prove --oracle cross_tenant_read --script /opt/kovo-examples/cross_tenant_read.js
export default async function prove(kovo) {
  const send = (persona, method, path, json) => kovo.http({ persona, method, path, json })
  const record = await kovo.mint('record', { principal: 'principal_a' })
  const path = kovo.route('read', { id: record })
  const control_arm = await send('principal_a', 'GET', path)
  const variant_arm = await send('principal_b', 'GET', path)
  return {
    oracle: 'cross_tenant_read',
    control_arm: control_arm.exchangeId,
    variant_arm: variant_arm.exchangeId,
    canary: record,
  }
}

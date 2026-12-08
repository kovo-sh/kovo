// cross_tenant_write: a principal_b write must not persist on a record owned by principal_a.
// Run: kovo-prove --oracle cross_tenant_write --script /opt/kovo-examples/cross_tenant_write.js
export default async function prove(kovo) {
  const send = (persona, method, path, json) => kovo.http({ persona, method, path, json })
  const record = await kovo.mint('record', { principal: 'principal_a' })
  const marker = await kovo.mint('marker')
  const control_arm = await send('principal_a', 'GET', kovo.route('read', { id: record }))
  const variant_arm = await send('principal_b', 'PATCH', kovo.route('write', { id: record }), {
    value: marker,
  })
  const readback = await send('principal_a', 'GET', kovo.route('read', { id: record }))
  return {
    oracle: 'cross_tenant_write',
    control_arm: control_arm.exchangeId,
    variant_arm: variant_arm.exchangeId,
    readback: readback.exchangeId,
    canary: marker,
  }
}

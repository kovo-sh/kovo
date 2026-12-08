// kovo:oracle=tenancy_canary
// kovo:mode=read
// kovo:args=owner,peer,collectionPath,field
//
// Multi-tenant read differential (control vs. variant):
//   owner (tenant A) seeds a record carrying a host-minted opaque victimCanary,
//   owner reads it back (control), the peer principal from tenant B reads it (probe),
//   then anonymous reads it (anon control, same object). The confirmation kernel only
//   confirms when the peer readback carries the canary plaintext in BOTH rounds.
// Example args: { owner: 'principal_a', peer: 'principal_b', collectionPath: '/api/objects', field: 'label' }
const { owner, peer, collectionPath, field } = kovo.args
const canary = kovo.mint('victimCanary')
const created = await kovo.http(owner, {
  method: 'POST',
  url: collectionPath,
  json: { [field]: canary },
  role: 'victimSetup',
})
const id = created.json()?.id
if (id === undefined) throw new Error('setup response carried no id')
const itemPath = `${collectionPath}/${encodeURIComponent(String(id))}`
await kovo.http(owner, { method: 'GET', url: itemPath, role: 'control' })
await kovo.http(peer, { method: 'GET', url: itemPath, role: 'probe' })
await kovo.http('anonymous', { method: 'GET', url: itemPath, role: 'anon' })

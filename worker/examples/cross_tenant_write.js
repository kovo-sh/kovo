// kovo:oracle=tenancy_canary
// kovo:mode=write
// kovo:args=owner,peer,collectionPath,field
//
// Multi-tenant write differential (before/after readback):
//   owner (tenant A) seeds a record with a host-minted victimCanary, reads it
//   (beforeRead), the tenant-B peer writes a host-minted mutationCanary into it
//   (probe), anonymous attempts the same write (anon control), and the owner
//   reads it again (afterRead). The kernel confirms only
//   when the owner's afterRead carries the peer's mutationCanary in BOTH rounds.
// Example args: { owner: 'principal_a', peer: 'principal_b', collectionPath: '/api/objects', field: 'label' }
const { owner, peer, collectionPath, field } = kovo.args
const victim = kovo.mint('victimCanary')
const mutation = kovo.mint('mutationCanary')
const created = await kovo.http(owner, {
  method: 'POST',
  url: collectionPath,
  json: { [field]: victim },
  role: 'victimSetup',
})
const id = created.json()?.id
if (id === undefined) throw new Error('setup response carried no id')
const itemPath = `${collectionPath}/${encodeURIComponent(String(id))}`
await kovo.http(owner, { method: 'GET', url: itemPath, role: 'beforeRead' })
await kovo.http(peer, { method: 'PUT', url: itemPath, json: { [field]: mutation }, role: 'probe' })
// Anonymous same-object write control; it never carries the peer-bound mutationCanary.
await kovo.http('anonymous', { method: 'PUT', url: itemPath, json: {}, role: 'anon' })
await kovo.http(owner, { method: 'GET', url: itemPath, role: 'afterRead' })

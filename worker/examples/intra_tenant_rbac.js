// kovo:oracle=intra_tenant_rbac
// kovo:mode=bfla
// kovo:args=owner,member,actionPath,field,restoreValue,probeValue
//
// Intra-tenant role-restricted action (same tenant, different role):
//   the privileged owner performs the action (privilegedControl) and reads the
//   state (beforeRead); the lower-privilege member attempts it (probe); anonymous
//   attempts it (anon control); the owner reads the state again (afterRead).
//   kovo.defer restores the original value so round 2 starts from a clean state.
// The role premise (required role, operation key) is supplied by the host, never by
// this script. Example args: { owner: 'principal_owner', member: 'principal_member',
//   actionPath: '/api/members/m1/role', field: 'role', restoreValue: 'member', probeValue: 'admin' }
const { owner, member, actionPath, field, restoreValue, probeValue } = kovo.args
kovo.defer(async () => {
  await kovo.http(owner, { method: 'PATCH', url: actionPath, json: { [field]: restoreValue } })
})
await kovo.http(owner, {
  method: 'PATCH',
  url: actionPath,
  json: { [field]: restoreValue },
  role: 'privilegedControl',
})
await kovo.http(owner, { method: 'GET', url: actionPath, role: 'beforeRead' })
await kovo.http(member, {
  method: 'PATCH',
  url: actionPath,
  json: { [field]: probeValue },
  role: 'probe',
})
await kovo.http('anonymous', {
  method: 'PATCH',
  url: actionPath,
  json: { [field]: probeValue },
  role: 'anon',
})
await kovo.http(owner, { method: 'GET', url: actionPath, role: 'afterRead' })

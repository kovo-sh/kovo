const POLICY = {
  members: { read: 'any_signed_in_user', write: 'tenant_admin' },
  notes: { read: 'same_tenant', write: 'same_tenant' },
}

function allowed(user, entity, action, record) {
  if (user === null) return false
  switch (POLICY[entity][action]) {
    case 'any_signed_in_user':
      return true
    case 'tenant_admin':
      return record.tenant_id === user.tenantId && user.role === 'admin'
    case 'same_tenant':
      return record.tenant_id === user.tenantId
    default:
      return false
  }
}

module.exports = { allowed }

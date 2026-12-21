const ROLE_GRANTS = {
  owner: {
    actions: ['records.read', 'records.edit'],
    fields: ['id', 'title', 'status', 'budget', 'owner_note'],
  },
  scoped_role: {
    actions: ['records.read'],
    fields: ['id', 'title', 'status'],
  },
}

function can(user, action) {
  const grant = ROLE_GRANTS[user.role]
  return grant !== undefined && grant.actions.includes(action)
}

function readableFields(user) {
  const grant = ROLE_GRANTS[user.role]
  return grant === undefined ? [] : grant.fields
}

module.exports = { can, readableFields }

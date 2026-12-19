function canReadDoc(user, doc) {
  if (doc.ownerId === user.id) return true
  return doc.collaborators.some(c => c.userId === user.id)
}

module.exports = { canReadDoc }

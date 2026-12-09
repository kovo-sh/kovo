// Review-lead cutover fixture: the white-box source declares an owner-only guard on API-key rotation, so the host
// derives a verified role premise for the operation (the deployed twin is the drifted, vulnerable build). The guard
// is same-file so the host AST guard-anchor verifier resolves its deny-exit body (auto-resolved route guard).
async function requireRole(req, role) {
  if (req.headers.get('x-role') !== role) throw new Response(null, { status: 403 })
}

export async function POST(req) {
  await requireRole(req, 'owner')
  return Response.json({ rotated: true })
}

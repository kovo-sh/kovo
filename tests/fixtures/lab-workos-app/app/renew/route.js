import { refreshSession } from '@workos-inc/authkit-nextjs'

export async function GET() {
  const { user, organizationId } = await refreshSession({ ensureSignedIn: true })
  return new Response(`<p id="renewed">${user.email} ${organizationId}</p>`, {
    headers: { 'content-type': 'text/html' },
  })
}

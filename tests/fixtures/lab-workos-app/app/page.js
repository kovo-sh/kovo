import { withAuth } from '@workos-inc/authkit-nextjs'

export default async function Home() {
  const { user, organizationId, role } = await withAuth({ ensureSignedIn: true })
  return <p id="who">{[user.email, organizationId, role].join(' ')}</p>
}

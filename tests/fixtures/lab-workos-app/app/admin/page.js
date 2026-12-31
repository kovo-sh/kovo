import { withAuth } from '@workos-inc/authkit-nextjs'
import { notFound } from 'next/navigation'

export default async function Admin() {
  const { organizationId, permissions } = await withAuth({ ensureSignedIn: true })
  if (!permissions?.includes('members:manage')) notFound()
  return <p id="admin">{`members of ${organizationId}`}</p>
}

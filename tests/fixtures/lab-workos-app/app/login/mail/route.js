import { getWorkOS } from '@workos-inc/authkit-nextjs'

export async function POST(request) {
  const email = String((await request.formData()).get('email'))
  await getWorkOS().userManagement.createMagicAuth({ email })
  const location = `/login/code?${new URLSearchParams({ email })}`
  return new Response(null, { status: 303, headers: { location } })
}

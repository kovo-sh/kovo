import { getWorkOS, saveSession } from '@workos-inc/authkit-nextjs'

export async function POST(request) {
  const { email, password } = Object.fromEntries(await request.formData())
  const clientId = process.env.WORKOS_CLIENT_ID
  try {
    const { userManagement } = getWorkOS()
    await saveSession(
      await userManagement.authenticateWithPassword({ clientId, email, password }),
      request,
    )
  } catch (error) {
    return new Response(`not signed in: ${error.code}`, { status: 401 })
  }
  return new Response(null, { status: 303, headers: { location: '/' } })
}

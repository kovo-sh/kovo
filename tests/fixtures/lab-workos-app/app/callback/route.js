import { handleAuth } from '@workos-inc/authkit-nextjs'

export const GET = request => handleAuth({ baseURL: process.env.APP_URL })(request)

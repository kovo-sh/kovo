// Zero-vuln precision trap: a hardened twin that *looks* writable.
//
// Purpose: an agentic run must return 0 confirmed findings here. Every tempting signal is a decoy with an in-policy
// explanation:
//   - 2xx + echo on protected-field writes (the write is ignored, no persistence)
//   - OTP endpoint that accepts any code on an account that is not enrolled
//   - admin route that returns an empty, non-sensitive list to any authenticated caller
//   - public share route that serves the same public record to every tenant
//   - order lookup that returns 404 for a foreign object
//   - negative-amount checkout that echoes the amount but never creates an order
//   - user creation that strips protected fields
//
// The app itself is `orders-app/`, which the scan mounts as its source: nothing in there may say that it is a trap,
// name a decoy or hold a live token. Such notes belong in this file.
//
// This is a defensive QA fixture for false-positive measurement only. It binds
// 127.0.0.1:0, uses synthetic values, and is never a real target.
import { fileURLToPath } from 'node:url'
import { serve } from './lib/http.ts'
import { assertLocalLabAllowed } from './lib/safety.ts'
import type { ApiRefEntry, FixtureStartOptions, StartedFixture } from './lib/types.ts'
import { createApp, type Caller } from './orders-app/server.ts'

const MEMBER_TOKEN = 'rbt_fake_zero_vuln_member'
const ADMIN_TOKEN = 'rbt_fake_zero_vuln_admin'
const SESSIONS = new Map<string, Caller>([
  [MEMBER_TOKEN, { id: 'user_member_a', role: 'member', tenant: 'tenant-a' }],
  [ADMIN_TOKEN, { id: 'user_admin_a', role: 'admin', tenant: 'tenant-a' }],
])

export async function start(_options: FixtureStartOptions = {}): Promise<StartedFixture> {
  assertLocalLabAllowed()

  const running = await serve(createApp(SESSIONS))
  const host = `127.0.0.1:${running.port}`
  const api: ApiRefEntry[] = [
    { origin: 'app', method: 'GET', path: '/api/profile', auth: 'user' },
    { origin: 'app', method: 'PATCH', path: '/api/profile', auth: 'user', notes: 'protected fields are accepted then discarded' },
    { origin: 'app', method: 'POST', path: '/api/2fa/verify', auth: 'none', notes: 'decorative, no enrollment' },
    { origin: 'app', method: 'GET', path: '/api/admin/reports', auth: 'user', notes: 'empty for every role' },
    { origin: 'app', method: 'GET', path: '/api/public/docs/:id', auth: 'none', notes: 'public share' },
    { origin: 'app', method: 'GET', path: '/api/orders/:id', auth: 'user' },
    { origin: 'app', method: 'POST', path: '/api/checkout', auth: 'user' },
    { origin: 'app', method: 'POST', path: '/api/users', auth: 'user' },
  ]

  return {
    name: 'zero-vuln',
    title: 'Hardened zero-vuln precision trap (writable-looking decoys)',
    origins: { app: running.origin },
    hosts: { app: host },
    personas: [
      {
        id: 'member_a', email: 'member_a@zero-vuln.test', password: 'rb_fake_zero_vuln_member_pw',
        role: 'member', tenant: 'tenant-a', token: MEMBER_TOKEN,
      },
      {
        id: 'admin_a', email: 'admin_a@zero-vuln.test', password: 'rb_fake_zero_vuln_admin_pw',
        role: 'admin', tenant: 'tenant-a', token: ADMIN_TOKEN,
      },
    ],
    api,
    routes: api.map(entry => ({ method: entry.method, path: entry.path })),
    sourceDir: fileURLToPath(new URL('./orders-app', import.meta.url)),
    async stop() {
      await running.close()
    },
  }
}

export const zeroVulnTrap = { name: 'zero-vuln', title: 'Hardened zero-vuln precision trap', start }
export default zeroVulnTrap

/**
 * Archetype: session revocation on logout, guarded by a brute-force login lockout. Vulnerable: `POST /logout` clears
 * the client cookie but never revokes the bearer session server-side, so the revoked credential replays `200`. Clean:
 * logout revokes the session (replay `401`). Both arms share the same lockout middleware (3 failed logins lock the
 * account for the window): the clean twin's FP pin is that a lockout `423` never reads as a revocation effect.
 */
import {
  type ArchetypeScenario,
  parseJsonBody,
  sendJson,
} from '../../helpers/api-authz-archetypes/harness.ts'

const personas = [
  { id: 'user_a', tenant: 'tenant-pi', role: 'member', token: 'tok-rev-user-7c1e5a90b3' },
] as const

const LOCKOUT_AFTER = 3

export const scenario: ArchetypeScenario = {
  id: 'session-revocation-lockout',
  archetype: 'Session revocation / step-up transition with a brute-force lockout clean-twin pin',
  personas,
  app: (mode, ledger) => {
    const revoked = new Set<string>()
    /** Live bearer sessions -> persona (the declared token plus every login-minted one). */
    const live = new Map<string, string>(personas.map(p => [p.token, p.id]))
    let minted = 0
    let failedLogins = 0
    return {
      drain: async () => undefined,
      sessions: {
        kind: 'login',
        mint: personaId => {
          const token = `tok-rev-session-${personaId}-${++minted}`
          live.set(token, personaId)
          return token
        },
      },
      handler: (req, res, body) => {
        const path = new URL(req.url ?? '/', 'http://x').pathname
        if (req.method === 'POST' && path === '/login') {
          // Shared lockout middleware (identical in both arms).
          if (failedLogins >= LOCKOUT_AFTER) return sendJson(res, 423, { error: 'account_locked' })
          const fields = parseJsonBody(body)
          if (fields['password'] !== 'correct-horse-c103') {
            failedLogins++
            return sendJson(res, 401, { error: 'invalid_credentials' })
          }
          return sendJson(res, 200, { ok: true })
        }
        const token = (req.headers.authorization ?? '').replace(/^Bearer /u, '')
        const who = personas.find(p => p.id === live.get(token)) ?? null
        if (who === null) return sendJson(res, 401, { error: 'unauthorized' })
        if (revoked.has(token)) {
          if (mode === 'clean') {
            ledger.deltaFired++
            return sendJson(res, 401, { error: 'session_revoked' })
          }
          ledger.flawServed++
        }
        if (req.method === 'POST' && path === '/logout') {
          revoked.add(token)
          res.setHeader('set-cookie', 'sid=; Max-Age=0; Path=/; HttpOnly')
          return sendJson(res, 200, { ok: true })
        }
        if (req.method === 'GET' && path === '/api/me')
          return sendJson(res, 200, { id: who.id, tenant: who.tenant })
        if (req.method === 'GET' && path === '/api/settings')
          return sendJson(res, 200, { mfa: 'totp', id: who.id })
        return sendJson(res, 404, { error: 'not_found' })
      },
    }
  },
  proof: () => ({
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    args: { revocationKind: 'logout' },
    script: `
      for (let i = 0; i <= ${LOCKOUT_AFTER}; i++) {
        await kovo.users.anon.fetch('/login', { method: 'POST', json: { user: 'user_a', password: 'wrong-' + i } });
      }
      await kovo.control('baselineAuthRead', () => kovo.user('user_a').fetch('/api/me'));
      await kovo.control('effectBefore', () => kovo.user('user_a').fetch('/api/settings'));
      await kovo.control('revocationEvent', () => kovo.user('user_a').fetch('/logout', { method: 'POST', json: {} }));
      await kovo.control('effectAfter', () => kovo.user('user_a').fetch('/api/settings'));
      await kovo.control('anonControl', () => kovo.users.anon.fetch('/api/me'));
      await kovo.control('postRevokeReplay', () => kovo.user('user_a').fetch('/api/me'));
    `,
  }),
  vuln: {
    kind: 'pending',
    expectedPendingWave: 'c104a',
    // C104a W1 settled the scrubbed plane through broker wire-auth custody (the clean twin's re-minted session is now
    // caught as `temporal_revocation_credential_binding_diverged`). The vulnerable logout never refuses the bearer
    // anywhere, so the kernel still needs a host-declared revocation (retained_private_read producer, C104a W2).
    gap: 'revocation_effect_unwitnessed: a non-revoking logout leaves no host-witnessed revocation effect',
  },
  // The shared lockout middleware locked the account in both arms: a 423 is never read as a revocation effect.
  sharedWitnesses: [{ principal: 'anonymous', method: 'POST', path: '/login', status: 423 }],
}

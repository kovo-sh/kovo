// The final `kovo setup` "ready" envelope: when the browser did not open, it carries a fresh one-time sign-in link
// itself (no second call), and over SSH it says the dashboard port must be forwarded to the user's computer.
import { isRemoteSession } from './openrouter-auth.mjs'
import { remediation } from './setup-recovery.mjs'

export const LOGIN = 'kovo login --json'

/**
 * @param {{ env: Record<string, string | undefined> }} ctx
 * @param {{ dashboardUrl: string, delivered: boolean }} ready the recorded `ready` step details
 * @param {() => Promise<{ url: string, expiresAt?: string | null }>} mintLink mints a one-time dashboard sign-in link
 * @returns {Promise<{ message: string, data: { remote: boolean, signInUrl: string | null,
 *   signInExpiresAt: string | null }, fixes: { text: string, command: string | null }[] }>}
 */
export async function readyReport(ctx, ready, mintLink) {
  const remote = isRemoteSession(ctx.env)
  const dashboard = new URL(ready.dashboardUrl)
  const port = dashboard.port || (dashboard.protocol === 'https:' ? '443' : '80')
  const forward = remote
    ? ` This is a remote (SSH) session: ${dashboard.origin} is on this server, so forward its port to your computer ` +
      `first (for example \`ssh -L ${port}:127.0.0.1:${port} <this server>\`), then open the link in your own browser.`
    : ''
  if (ready.delivered)
    return {
      message: `Kovo is ready. Dashboard ${ready.dashboardUrl}${forward}`,
      data: { remote, signInUrl: null, signInExpiresAt: null },
      fixes: remote ? [remediation('Get a one-time sign-in link for your own browser', LOGIN)] : [],
    }
  const link = await mintLink()
  return {
    message:
      'Kovo is ready, but the browser did not open, so the dashboard is not open. ' +
      `Open this one-time sign-in link (it expires in a few minutes): ${link.url}${forward} ` +
      `If it expired, run \`${LOGIN}\` and open its link.`,
    data: { remote, signInUrl: link.url, signInExpiresAt: link.expiresAt ?? null },
    fixes: [remediation('Get a fresh one-time sign-in link', LOGIN)],
  }
}

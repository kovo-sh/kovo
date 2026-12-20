import assert from 'node:assert/strict'
import test from 'node:test'

type Report = {
  message: string
  data: { signInUrl: string | null; forwardCommand: string | null }
  fixes: { command: string | null }[]
}
type ReadyModule = {
  sshForwardCommand: (env: Record<string, string>, user: string, port: string) => unknown
  readyReport: (
    ctx: { env: Record<string, string> },
    ready: { dashboardUrl: string; delivered: boolean },
    mint: () => Promise<{ url: string; expiresAt?: string | null }>,
    user?: string,
  ) => Promise<Report>
  remoteDashboardSteps: (
    env: Record<string, string>,
    dashboardUrl: string,
    user?: string,
  ) => { command: string; message: string }
}
const { readyReport, remoteDashboardSteps, sshForwardCommand } = (await import(
  '../packages/cli/src/setup-ready.mjs' as string
)) as ReadyModule

test('the forward command names the SSH port when it is not 22', () => {
  const env = { SSH_CONNECTION: '192.168.1.9 51000 10.0.0.5 2222' }
  assert.deepEqual(sshForwardCommand(env, 'ryan', '8000'), {
    kind: 'known',
    host: '10.0.0.5',
    command: 'ssh -N -L 8000:127.0.0.1:8000 -p 2222 ryan@10.0.0.5',
  })
})

test('the forward command omits -p for port 22', () => {
  const r = sshForwardCommand({ SSH_CONNECTION: '1.2.3.4 5 10.0.0.5 22' }, 'ryan', '8000')
  assert.equal((r as { command: string }).command, 'ssh -N -L 8000:127.0.0.1:8000 ryan@10.0.0.5')
})

test('an IPv6 server address is bracketed', () => {
  const r = sshForwardCommand({ SSH_CONNECTION: 'fe80::2 5 2001:db8::5 22' }, 'ryan', '8000')
  assert.equal(
    (r as { command: string }).command,
    'ssh -N -L 8000:127.0.0.1:8000 ryan@[2001:db8::5]',
  )
})

test('without SSH_CONNECTION the host is a placeholder', () => {
  const r = sshForwardCommand({ SSH_TTY: '/dev/pts/1' }, 'ryan', '8000')
  assert.deepEqual(r, {
    kind: 'unknown_host',
    command: 'ssh -N -L 8000:127.0.0.1:8000 ryan@<your-ssh-host>',
  })
})

test('the remote ready envelope leads with the first scan, keeps the forward in data and spends no link', async () => {
  let minted = 0
  const report = await readyReport(
    { env: { SSH_CONNECTION: '1.2.3.4 5 10.0.0.5 2222' } },
    { dashboardUrl: 'http://127.0.0.1:8000', delivered: false },
    async () => {
      minted++
      return { url: 'http://127.0.0.1:8000/?pair=x' }
    },
    'ryan',
  )
  assert.equal(minted, 0)
  assert.equal(report.data.signInUrl, null)
  assert.equal(report.data.forwardCommand, 'ssh -N -L 8000:127.0.0.1:8000 -p 2222 ryan@10.0.0.5')
  const m = report.message
  assert.ok(m.startsWith('Kovo is ready. Next, set up the test accounts and run the first scan'), m)
  assert.ok(m.indexOf('first scan') < m.indexOf('dashboard'), m)
  assert.ok(!m.includes('(1) On YOUR OWN COMPUTER'), 'no numbered forward steps up front')
  assert.ok(
    !m.includes(report.data.forwardCommand as string),
    'the forward waits in data.forwardCommand',
  )
  assert.deepEqual(
    report.fixes.map(f => f.command),
    ['kovo persona list --json'],
  )
})

test('the numbered forward steps stay available for when the user asks for the dashboard', () => {
  const steps = remoteDashboardSteps(
    { SSH_CONNECTION: '1.2.3.4 5 10.0.0.5 2222' },
    'http://127.0.0.1:8000',
    'ryan',
  )
  assert.equal(steps.command, 'ssh -N -L 8000:127.0.0.1:8000 -p 2222 ryan@10.0.0.5')
  const order = [
    '(1) On YOUR OWN COMPUTER',
    steps.command,
    '(2)',
    'kovo login --json',
    '(3) Open',
  ].map(s => steps.message.indexOf(s))
  assert.ok(
    order.every((i, k) => i >= 0 && (k === 0 || i > order[k - 1])),
    steps.message,
  )
  assert.match(steps.message, /usual SSH host/)
  assert.match(steps.message, /VS Code Remote-SSH/)
})

test('a local session that did not open the browser still gets a link', async () => {
  const report = await readyReport(
    { env: {} },
    { dashboardUrl: 'http://127.0.0.1:8000', delivered: false },
    async () => ({ url: 'http://127.0.0.1:8000/?pair=x', expiresAt: null }),
  )
  assert.equal(report.data.signInUrl, 'http://127.0.0.1:8000/?pair=x')
  assert.equal(report.data.forwardCommand, null)
})

test('a local session whose dashboard opened keeps the short ready message', async () => {
  const report = await readyReport(
    { env: {} },
    { dashboardUrl: 'http://127.0.0.1:8000', delivered: true },
    async () => assert.fail('no link minted when the dashboard opened'),
  )
  assert.equal(report.message, 'Kovo is ready. Dashboard http://127.0.0.1:8000')
  assert.deepEqual(report.fixes, [])
})

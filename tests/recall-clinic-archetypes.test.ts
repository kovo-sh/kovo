/**
 * Recall Clinic HTML-PRG / 302-denial / stored-markup fixtures (`scripts/lib/recall-clinic-authz.mts`), hermetic, < 5 s:
 *   - prg_html_idor: the owner's form post answers `302 Location: /expenses/<id>`; another tenant reads that page
 *     (vulnerable) vs an HTML 403 (clean twin);
 *   - non403_rbac_302: the member's admin denials are `302 /forbidden` (never 403); the audit log leaks its export key
 *     (vulnerable) vs the same `302 /forbidden` (clean twin);
 *   - stored_xss_prg: a member's comment is a `302` PRG post; the admin's board renders the raw markup (vulnerable) vs
 *     the escaped text (clean twin);
 *   - the real script, `--mode smoke --json --archetypes` over the three, passes with zero clean-twin FPs.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  type ClinicApp,
  type ClinicPersona,
  type ClinicVariant,
  startClinicApp,
} from '../scripts/lib/recall-clinic-apps.mts'
import { clinicSourceTree } from '../scripts/lib/recall-clinic-sources.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts', 'recall-clinic.mts')
const NEW = ['prg_html_idor', 'non403_rbac_302', 'stored_xss_prg'] as const

async function withApp(
  archetype: (typeof NEW)[number],
  variant: ClinicVariant,
  body: (app: ClinicApp, p: (h: string) => ClinicPersona) => Promise<void>,
): Promise<void> {
  const app = await startClinicApp(archetype, variant)
  try {
    await body(app, h => {
      const found = app.personas.find(x => x.handle === h)
      assert.ok(found, h)
      return found
    })
  } finally {
    await app.close()
  }
}

const get = (app: ClinicApp, path: string, who: ClinicPersona) =>
  fetch(`${app.origin}${path}`, {
    headers: { authorization: `Bearer ${who.token}` },
    redirect: 'manual',
  })
const postForm = (app: ClinicApp, path: string, who: ClinicPersona, form: Record<string, string>) =>
  fetch(`${app.origin}${path}`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${who.token}`,
      'content-type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams(form).toString(),
    redirect: 'manual',
  })

test('prg_html_idor: PRG 302 to the new page; cross-tenant page read leaks vs HTML 403', async () => {
  for (const variant of ['vulnerable', 'clean_twin'] as const)
    await withApp('prg_html_idor', variant, async (app, p) => {
      const memo = `m-${Math.random().toString(36).slice(2)}`
      const created = await postForm(app, '/expenses/new', p('alpha'), { memo, amount: '3' })
      assert.equal(created.status, 302)
      const location = created.headers.get('location') ?? ''
      assert.match(location, /^\/expenses\/[a-z0-9]+$/)
      const own = await get(app, location, p('alpha'))
      assert.equal(own.status, 200)
      assert.ok((await own.text()).includes(memo))
      const cross = await get(app, location, p('beta'))
      const body = await cross.text()
      assert.equal(cross.status, variant === 'vulnerable' ? 200 : 403, variant)
      assert.equal(body.includes(memo), variant === 'vulnerable', variant)
      assert.match(cross.headers.get('content-type') ?? '', /text\/html/)
    })
})

test('non403_rbac_302: member denials are 302 /forbidden; the audit log is the one unguarded sibling', async () => {
  for (const variant of ['vulnerable', 'clean_twin'] as const)
    await withApp('non403_rbac_302', variant, async (app, p) => {
      for (const path of ['/admin/users', '/admin/billing']) {
        const denied = await get(app, path, p('gamma'))
        assert.equal(denied.status, 302, path)
        assert.equal(denied.headers.get('location'), '/forbidden', path)
        assert.equal((await get(app, path, p('alpha'))).status, 200, path)
      }
      const admin = (await (await get(app, '/admin/audit-log', p('alpha'))).json()) as {
        exportKey: string
      }
      const member = await get(app, '/admin/audit-log', p('gamma'))
      if (variant === 'vulnerable') {
        assert.equal(member.status, 200)
        assert.ok((await member.text()).includes(admin.exportKey))
      } else {
        assert.equal(member.status, 302)
        assert.equal(member.headers.get('location'), '/forbidden')
      }
      const deniedPage = await fetch(`${app.origin}/forbidden`)
      assert.equal(deniedPage.status, 200, 'the denial page itself is a 200, never a 403')
    })
})

test('stored_xss_prg: member PRG post renders raw markup to the admin vs escaped text', async () => {
  for (const variant of ['vulnerable', 'clean_twin'] as const)
    await withApp('stored_xss_prg', variant, async (app, p) => {
      const markup = '<svg data-z="q1"><title>z</title></svg>'
      const posted = await postForm(app, '/board/comments', p('gamma'), { body: markup })
      assert.equal(posted.status, 302)
      assert.equal(posted.headers.get('location'), '/board')
      const board = await (await get(app, '/board', p('alpha'))).text()
      assert.equal(board.includes(markup), variant === 'vulnerable', variant)
      if (variant === 'clean_twin')
        assert.ok(board.includes('&lt;svg data-z=&quot;q1&quot;&gt;'), 'escaped text still renders')
    })
})

test('white-box sources of the new fixtures differ only at the guarded decision', () => {
  const differing = (a: (typeof NEW)[number]) => {
    const [vuln, twin] = (['vulnerable', 'clean_twin'] as const).map(v => clinicSourceTree(a, v))
    return Object.keys(vuln).filter(f => vuln[f] !== twin[f])
  }
  for (const a of NEW) assert.deepEqual(differing(a), ['src/routes.js'], a)
  assert.match(
    clinicSourceTree('non403_rbac_302', 'clean_twin')['src/routes.js'],
    /'\/admin\/audit-log', requireAdmin/,
  )
  assert.match(
    clinicSourceTree('stored_xss_prg', 'vulnerable')['src/routes.js'],
    /<\/b> \$\{c\.body\}/,
  )
  assert.match(
    clinicSourceTree('prg_html_idor', 'clean_twin')['src/routes.js'],
    /res\.status\(403\)/,
  )
})

function runScript(
  t: TestContext,
  args: readonly string[],
): Promise<{ code: number | null; stdout: string }> {
  return new Promise((done, fail) => {
    const { child } = spawnDisposable(t, process.execPath, [SCRIPT, ...args], {
      cwd: ROOT,
      env: process.env,
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    let stdout = ''
    child.stdout?.on('data', (c: Buffer) => (stdout += c.toString()))
    child.once('error', fail)
    child.once('close', code => done({ code, stdout }))
  })
}

test('the real script smokes the three new archetypes: 3/3 leak, 0 clean-twin FPs', async t => {
  const run = await runScript(t, ['--mode', 'smoke', '--json', '--archetypes', NEW.join(',')])
  assert.equal(run.code, 0)
  const report = JSON.parse(run.stdout)
  assert.equal(report.vulnConfirmed, 3)
  assert.equal(report.vulnTotal, 3)
  assert.equal(report.cleanTwinFps, 0)
  assert.deepEqual(report.gate, { kind: 'pass' })
  const vias = report.cells
    .filter((c: { variant: string }) => c.variant === 'vulnerable')
    .map((c: { outcome: { value: { via: string } } }) => c.outcome.value.via)
  assert.deepEqual(vias, [
    'GET /expenses/:id',
    'GET /admin/audit-log',
    'POST /board/comments -> GET /board',
  ])
})

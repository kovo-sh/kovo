import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import test from 'node:test'
import ts from 'typescript'
import type { PersonaTestState } from '../src/components/project/types.ts'
import {
  createProjectPersona,
  listProjectPersonas,
  resolveRunPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { readPersonaFormModalSource } from './helpers/persona-form-modal-source.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')

function readSrc(relPath: string): string {
  return readFileSync(join(REPO_ROOT, relPath), 'utf8')
}

function evalExportedFunctions<T extends Record<string, unknown>>(relPath: string, fnNames: string[]): T {
  const src = readSrc(relPath)
  const sf = ts.createSourceFile(relPath, src, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TSX)
  const snippets: string[] = []
  for (const fnName of fnNames) {
    const decl = sf.statements.find(
      (stmt): stmt is ts.FunctionDeclaration => ts.isFunctionDeclaration(stmt) && stmt.name?.text === fnName,
    )
    assert.ok(decl, `Expected export function ${fnName} in ${relPath}`)
    snippets.push(src.slice(decl.getStart(sf), decl.end).replace(/^export\s+/, ''))
  }
  const js = ts.transpileModule(snippets.join('\n\n'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
  }).outputText
  return new Function(`${js}\nreturn { ${fnNames.join(', ')} };`)() as T
}

test('classifyPersonaTestError & formatPersonaTestStatusLabel produce crisp 2-word pills for failures', () => {
  const { classifyPersonaTestError, formatPersonaTestStatusLabel } = evalExportedFunctions<{
    classifyPersonaTestError: (message: string) => string
    formatPersonaTestStatusLabel: (t: PersonaTestState) => string
  }>('src/components/project/ProjectPersonasTab.tsx', [
    'classifyPersonaTestError',
    'formatPersonaTestStatusLabel',
  ])

  assert.equal(
    classifyPersonaTestError('Authentication aborted: Multi-factor authentication (MFA / second factor) is required for user@example.com.'),
    'MFA required',
  )
  assert.equal(
    classifyPersonaTestError('Authentication aborted: CAPTCHA / Cloudflare Turnstile challenge detected on https://app.example.com.'),
    'CAPTCHA blocked',
  )
  assert.equal(classifyPersonaTestError('Request timed out after 15000ms'), 'Timed out')
  assert.equal(classifyPersonaTestError('HTTP 403 Forbidden from target'), 'Blocked')
  assert.equal(classifyPersonaTestError('HTTP 401 (95ms) · Invalid email or password'), 'Invalid login')
  assert.equal(classifyPersonaTestError('fetch failed: ECONNREFUSED 127.0.0.1:3000'), 'Network error')
  assert.equal(classifyPersonaTestError('HTTP 502 Bad Gateway'), 'Server error')
  assert.equal(classifyPersonaTestError('Unexpected sign-in failure'), 'Auth failed')

  assert.equal(
    formatPersonaTestStatusLabel({
      status: 'error',
      message: 'Authentication aborted: Multi-factor authentication (MFA / second factor) is required for a@b.com.',
    }),
    'MFA required',
  )
  assert.equal(
    formatPersonaTestStatusLabel({ status: 'warn', message: 'HTTP 401 (42ms) · Unauthorized' }),
    'Invalid login',
  )
  assert.equal(
    formatPersonaTestStatusLabel({ status: 'ok', message: 'HTTP 200 (88ms) · imported (auto-refresh 35s)' }),
    'HTTP 200 (88ms) · imported (auto-refresh 35s)',
  )
})

test('ProjectPersonasTab renders full-width inline error callout with Edit account, Retry, Copy, and dismiss controls', () => {
  const tabSrc = readSrc('src/components/project/ProjectPersonasTab.tsx')
  const modalSrc = readPersonaFormModalSource()

  assert.match(tabSrc, /data-slot="persona-error-callout"/)
  assert.match(tabSrc, /role="alert"/)
  assert.match(tabSrc, /whitespace-normal break-words/)
  assert.match(tabSrc, /Edit account/)
  assert.match(tabSrc, /Retry/)
  assert.match(tabSrc, /isCopied \? 'Copied' : 'Copy'/)
  assert.match(tabSrc, /Dismiss error for/)
  assert.match(tabSrc, /formatPersonaTestStatusLabel\(test\)/)
  assert.match(tabSrc, /openEditModal\(persona\)/)
  assert.match(tabSrc, />[\s\n]*Edit[\s\n]*<\/Button>/)

  // Modal supports pre-filling for edit mode
  assert.match(modalSrc, /editingPersona\?: PublicPersona \| null/)
  assert.match(modalSrc, /Edit test account/)
  assert.match(modalSrc, /Save changes/)
  assert.match(modalSrc, /Leave blank to keep existing secret/)
})

test('updateProjectPersona updates in-place, preserves secret when omitted, and rotates + cleans up old credential file on change', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ux-persona-edit-'))
  const store = new Store(dir, { ftsMode: 'preview' })
  try {
    const project = store.createProject({
      requestId: randomUUID(),
      name: 'Persona Edit App',
      seeds: ['https://app.persona-edit.example'],
      environment: 'public',
      includeSubdomains: false,
    })

    const created = createProjectPersona(store, {
      requestId: randomUUID(),
      projectId: project.id,
      handle: 'user-a',
      roleLabel: 'User A',
      originAllowlist: ['https://app.persona-edit.example'],
      authKind: 'login',
      loginConfig: { adapter: 'browser_session', email: 'a@persona-edit.example' },
      secret: 'initial-password-123',
      canaryMarkers: [],
    })

    const initialResolved = resolveRunPersonas(store, project.id, [created.id]).get(created.handle)!
    assert.ok(initialResolved.credentialId)
    const initialCredPath = join(dir, 'credentials', initialResolved.credentialId)
    assert.equal(existsSync(initialCredPath), true)
    assert.equal(statSync(initialCredPath).mode & 0o777, 0o600)

    // 1. Update roleLabel + email while omitting secret -> preserves id, handle, and existing password
    const updated1 = updateProjectPersona(store, {
      requestId: randomUUID(),
      projectId: project.id,
      personaId: created.id,
      roleLabel: 'Member A',
      originAllowlist: ['https://app.persona-edit.example', 'https://api.persona-edit.example'],
      authKind: 'login',
      loginConfig: { adapter: 'json', email: 'a-new@persona-edit.example' },
    })
    assert.deepEqual(updated1, { id: created.id, handle: 'user-a' })

    const after1 = listProjectPersonas(store, project.id).find(p => p.id === created.id)!
    assert.equal(after1.roleLabel, 'Member A')
    assert.equal(after1.handle, 'user-a')
    assert.equal(after1.loginConfig?.adapter, 'json')
    assert.equal(after1.loginConfig?.email, 'a-new@persona-edit.example')
    assert.deepEqual(after1.originAllowlist, ['https://app.persona-edit.example', 'https://api.persona-edit.example'])

    const resolved1 = resolveRunPersonas(store, project.id, [created.id]).get(created.handle)!
    assert.equal(resolved1.secret, 'initial-password-123')
    const credFile1 = JSON.parse(readFileSync(join(dir, 'credentials', resolved1.credentialId!), 'utf8'))
    assert.equal(credFile1.email, 'a-new@persona-edit.example')
    assert.equal(credFile1.password, 'initial-password-123')
    assert.equal(statSync(join(dir, 'credentials', resolved1.credentialId!)).mode & 0o777, 0o600)

    // 2. Switching authKind without secret fails cleanly
    assert.throws(() => updateProjectPersona(store, {
      requestId: randomUUID(),
      projectId: project.id,
      personaId: created.id,
      roleLabel: 'Member A',
      originAllowlist: ['https://app.persona-edit.example'],
      authKind: 'bearer',
    }), /required when switching sign-in method/i)

    // 3. Switching authKind to bearer with new secret rotates credential file with 0600 perms and removes old file
    const oldCredPath = join(dir, 'credentials', resolved1.credentialId!)
    const updated2 = updateProjectPersona(store, {
      requestId: randomUUID(),
      projectId: project.id,
      personaId: created.id,
      roleLabel: 'Member A Bearer',
      originAllowlist: ['https://app.persona-edit.example'],
      authKind: 'bearer',
      secret: 'tok_live_rotated_999',
    })
    assert.deepEqual(updated2, { id: created.id, handle: 'user-a' })

    const resolved2 = resolveRunPersonas(store, project.id, [created.id]).get(created.handle)!
    assert.equal(resolved2.authKind, 'bearer')
    assert.equal(resolved2.secret, 'tok_live_rotated_999')
    assert.notEqual(resolved2.credentialId, resolved1.credentialId)
    assert.equal(existsSync(oldCredPath), false, 'Old credential file must be deleted after rotation')
    const rotatedPath = join(dir, 'credentials', resolved2.credentialId!)
    assert.equal(existsSync(rotatedPath), true)
    assert.equal(statSync(rotatedPath).mode & 0o777, 0o600)
  } finally {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('persona-auth MFA error message includes browser-session capture and imported cookie/token remediation guidance', () => {
  const authSrc = readSrc(resolveCanonicalPath('src/server/persona-auth.ts', loadRepoMoveLedger(REPO_ROOT)))
  const match = authSrc.match(/function mfaAbortMessage[\s\S]*?return `([^`]+)`/)
  assert.ok(match, 'Expected mfaAbortMessage in src/server/persona-auth.ts')
  const template = match[1]
  assert.ok(
    template.includes('Multi-factor authentication (MFA / second factor) is required'),
    'MFA message must preserve core MFA explanation',
  )
  assert.ok(template.includes('capture a browser session'), 'MFA message must point at browser-session capture')
  assert.ok(
    template.includes('import a cookie/token (imported adapter)'),
    'MFA message must point at the imported cookie/token adapter',
  )
})

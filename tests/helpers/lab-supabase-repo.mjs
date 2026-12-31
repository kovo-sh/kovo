/**
 * A temp repo whose lab turns Supabase on, and the compose override a boot of it starts (`packages/cli/src/lab-supabase.mjs`).
 * No engine.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { egressOverride } from '../../packages/cli/src/lab-egress.mjs'
import { readLabSignIn } from '../../packages/cli/src/lab-idp.mjs'
import { readLabSecrets } from '../../packages/cli/src/lab-repo-config.mjs'
import { readLabSupabase } from '../../packages/cli/src/lab-supabase-config.mjs'
import { mintLabSupabase, withLabSupabase } from '../../packages/cli/src/lab-supabase.mjs'

export const NOW = Date.UTC(2026, 0, 2)
export const ALIAS = 'app-a-0123abcd-supabase'
export const URL_ = `http://${ALIAS}:8000`
export const ORIGIN = 'http://app-a-0123abcd-web:3000'
export const ADA = { email: 'ada@app-a.test', password: 'lab-ada$1' }
export const NET = {
  subnet: '10.9.8.0/24',
  ipRange: '10.9.8.0/25',
  gateway: '10.9.8.1',
  gate: '10.9.8.254',
}

/** A repo with `files` and a `.kovo/lab.json`; `read()` reads its Supabase block as a boot does. */
export function lab(t, manifest, files = {}) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-supabase-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  for (const [path, text] of Object.entries({
    '.kovo/lab.json': JSON.stringify(manifest),
    ...files,
  })) {
    mkdirSync(join(repo, path, '..'), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  const signIn = readLabSignIn(repo)
  assert.notEqual(signIn.kind, 'invalid', signIn.reason)
  const secrets = () => Object.fromEntries(readLabSecrets(repo).map(s => [s.name, s.value]))
  return { repo, signIn, secrets, read: () => readLabSupabase(repo, signIn, [ALIAS]) }
}
export const block = (more = {}) => ({ supabase: { accounts: [ADA], ...more } })

/** The override a boot of `world` starts, as parsed YAML, with its text. */
export function override(world) {
  const supabase = world.read()
  assert.equal(supabase.kind, 'on', supabase.reason)
  mintLabSupabase(world.repo, supabase, NOW)
  const model = {
    services: {
      web: { image: 'app-a', networks: { default: null } },
      worker: { image: 'app-a', networks: { default: null } },
    },
    networks: { default: { name: 'kovo-lab-app-a_default' } },
  }
  const full = withLabSupabase('{"services":{}}', model, supabase, {
    origin: ORIGIN,
    inRepo: path => `/repo/${path}`,
  })
  const text = egressOverride(full.aliases, full.model, [], { default: NET }, { kind: 'off' })
  const doc = JSON.parse(text.replaceAll(/!override (\[[^\]]*\])/g, '$1'))
  return { text, doc, supabase }
}

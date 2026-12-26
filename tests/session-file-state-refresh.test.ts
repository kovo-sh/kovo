/**
 * A persona session file that says "signed out" ends the session its holder cached (real vault files): a mid-run edit
 * drops the minted session but keeps the browser capture beside it, and a holder that read this as "no news" went on
 * sending the invalidated credential.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { decodeCapture } from '../src/server/boundary/custody/session-snapshot-codec.ts'
import {
  commitCapturedSession,
  commitPersonaSessionSnapshot,
  dropMintedSession,
  sessionPathOf,
} from '../src/server/boundary/custody/session-snapshot-store.ts'
import {
  LEGACY_SESSION_SUFFIX,
  readSessionFileState,
  refreshPersonaSession,
} from '../src/server/boundary/custody/vault-credential-files.ts'
import {
  type MintedPersonaSession,
  personaSecrets,
  type ResolvedPersona,
} from '../src/server/boundary/custody/vault.ts'

const ORIGIN = 'https://app-a.test'
const TOKEN = 'Zk4vQ9sLw2Xn7Rb1'
const NEXT = 'Tk1qVx7Lm2Rz9Wb4'

const bearer = (value: string): MintedPersonaSession => ({
  headerType: 'bearer',
  value,
  adapterUsed: 'browser_session',
})
const capture = decodeCapture({
  ...{ v: 1, kind: 'browser_session', targetOrigin: ORIGIN, capturedAt: 1 },
  storageState: { cookies: [], origins: [] },
})

function holder(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-session-state-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const credentialPath = join(dir, 'cred')
  const sessionPath = sessionPathOf(credentialPath)
  const persona: ResolvedPersona = {
    ...{ id: 'p', handle: 'ada', roleLabel: 'Member', originAllowlist: [ORIGIN] },
    ...{ authKind: 'login', headerName: null, secret: 'login-pass-51c9', canaryMarkers: [] },
    sessionPath,
  }
  const needles = () =>
    personaSecrets(new Map([[persona.handle, persona]])).map(({ value }) => value)
  return { credentialPath, sessionPath, persona, needles }
}

test('a signed-out file ends the cached session, and the next sign-in is picked up', t => {
  const { credentialPath, sessionPath, persona, needles } = holder(t)
  commitCapturedSession(credentialPath, { capture, session: bearer(TOKEN) })
  assert.equal(refreshPersonaSession(persona)?.value, TOKEN)

  dropMintedSession(credentialPath)
  const state = readSessionFileState(sessionPath)
  assert.ok(state.kind === 'signed_out')
  assert.equal(refreshPersonaSession(persona), null)
  assert.equal(persona.session, undefined)
  // The stamp advances, so the unchanged file is not parsed again.
  assert.deepEqual([persona.sessionMtimeMs, persona.sessionIno], Object.values(state.stamp))
  assert.ok(needles().includes(TOKEN), 'the ended session stays redacted')

  commitPersonaSessionSnapshot(sessionPath, bearer(NEXT))
  assert.equal(refreshPersonaSession(persona)?.value, NEXT)
})

test('a drained legacy file ends the cached session, and what it recorded is redacted', t => {
  const { credentialPath, sessionPath, persona, needles } = holder(t)
  commitPersonaSessionSnapshot(sessionPath, bearer(TOKEN))
  assert.equal(refreshPersonaSession(persona)?.value, TOKEN)

  const legacy = credentialPath + LEGACY_SESSION_SUFFIX
  const issuedHeaders = { [ORIGIN]: { 'x-pin': 's_17' } }
  writeFileSync(legacy, JSON.stringify({ ...bearer(NEXT), issuedHeaders }), { mode: 0o600 })
  const later = statSync(sessionPath).mtimeMs / 1000 + 5
  utimesSync(legacy, later, later)

  assert.equal(readSessionFileState(sessionPath).kind, 'drained_legacy')
  assert.equal(refreshPersonaSession(persona), null)
  assert.equal(persona.session, undefined)
  for (const value of [TOKEN, NEXT, 's_17']) assert.ok(needles().includes(value), value)
})

test('clean twin: an unchanged or absent file keeps the cached session', t => {
  const { credentialPath, sessionPath, persona } = holder(t)
  commitPersonaSessionSnapshot(sessionPath, bearer(TOKEN))
  const held = refreshPersonaSession(persona)
  assert.equal(refreshPersonaSession(persona), held)
  rmSync(sessionPath)
  assert.equal(readSessionFileState(sessionPathOf(credentialPath)).kind, 'absent')
  assert.equal(refreshPersonaSession(persona), held)
})

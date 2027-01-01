import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import {
  accessSync,
  chmodSync,
  constants,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  unlinkSync,
} from 'node:fs'
import type { Stats } from 'node:fs'
import { join, resolve } from 'node:path'
import type { ProviderSettings } from '../../../domain.ts'
import { runtimeConfigEnv, type ConfigEnv } from '../../core/config/index.ts'
import { kovoCredentialsDir } from '../../core/config/kovo-paths.ts'
import { writeFileDurable } from '../../core/fs/durable-file.ts'

// M-15 credential endpoint pins + HMAC-authenticated pin ledger (filesystem-only; no storage imports).

export function normalizeModelEndpoint(endpoint: string): string {
  const trimmed = endpoint.trim()
  try {
    const url = new URL(trimmed)
    return `${url.origin.toLowerCase()}${url.pathname.replace(/\/+$/, '')}`
  } catch {
    return trimmed.replace(/\/+$/, '')
  }
}

/**
 * Compute a SHA-256 binding pin for `(normalizedEndpoint, protocol)` so a stored
 * API key cannot be silently redirected to another host or protocol (M-15).
 */
export function computeCredentialEndpointPin(
  endpoint: string,
  protocol: ProviderSettings['protocol'],
): string {
  const normalizedEndpoint = normalizeModelEndpoint(endpoint)
  return createHash('sha256')
    .update(`kovo.model-credential-pin.v1\0${normalizedEndpoint}\0${protocol}`, 'utf8')
    .digest('hex')
}

export function pinsEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a.toLowerCase(), 'utf8')
  const bb = Buffer.from(b.toLowerCase(), 'utf8')
  return ab.length === bb.length && timingSafeEqual(ab, bb)
}

const SAFE_CREDENTIAL_ID_RE = /^[A-Za-z0-9._-]{1,128}$/
const PIN_LEDGER_FILENAME = '.pin-ledger.json'
const PIN_HMAC_KEY_FILENAME = '.pin-hmac.key'
/** In a rebuilt ledger, for a key whose endpoint nobody knows any more. No endpoint has this pin, so the key goes nowhere. */
export const LOST_PIN = '0'.repeat(64)

const isSafeCredentialId = (id: string): boolean =>
  SAFE_CREDENTIAL_ID_RE.test(id) && id !== '.' && id !== '..'

export function assertSafeCredentialId(credentialId: string): string {
  if (typeof credentialId !== 'string' || !isSafeCredentialId(credentialId)) {
    throw new Error('The workspace credential identifier is invalid.')
  }
  return credentialId
}

export function assertNotSymlinkIfExists(path: string, label: string): Stats | null {
  try {
    const st = lstatSync(path)
    if (st.isSymbolicLink()) {
      throw new Error(`The workspace ${label} must not be a symbolic link.`)
    }
    return st
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

export function ensureCredentialsDir(directory: string): string {
  const dir = kovoCredentialsDir(directory)
  const existing = assertNotSymlinkIfExists(dir, 'credentials directory')
  if (existing && !existing.isDirectory()) {
    throw new Error('The workspace credentials path is not a directory.')
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  chmodSync(dir, 0o700)
  const st = lstatSync(dir)
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error('The workspace credentials directory is invalid.')
  }
  return dir
}

/** `lost`: the file is there without a whole key, as a power cut left it in versions that did not force it to the disk. */
type PinHmacKey =
  | { readonly kind: 'key'; readonly key: Buffer }
  | { readonly kind: 'missing' }
  | { readonly kind: 'lost' }

function readPinHmacKeyFromDir(credDir: string): PinHmacKey {
  const keyPath = join(credDir, PIN_HMAC_KEY_FILENAME)
  const st = assertNotSymlinkIfExists(keyPath, 'credential pin key')
  if (!st) return { kind: 'missing' }
  if (!st.isFile() || (st.mode & 0o077) !== 0) {
    throw new Error('The workspace credential pin key has invalid permissions.')
  }
  const raw = readFileSync(keyPath, 'utf8').trim()
  return /^[0-9a-f]{64}$/i.test(raw)
    ? { kind: 'key', key: Buffer.from(raw, 'hex') }
    : { kind: 'lost' }
}

function loadOrCreatePinHmacKey(credDir: string): Buffer {
  const existing = readPinHmacKeyFromDir(credDir)
  if (existing.kind === 'key') return existing.key
  const key = randomBytes(32)
  writeFileDurable(join(credDir, PIN_HMAC_KEY_FILENAME), key.toString('hex'))
  return key
}

function computePinLedgerHmac(key: Buffer, pins: ReadonlyMap<string, string>): string {
  const sortedEntries = [...pins.keys()].sort().map(k => [k, pins.get(k)!.toLowerCase()])
  return createHmac('sha256', key)
    .update(`kovo.model-pin-ledger.v1\0${JSON.stringify(sortedEntries)}`, 'utf8')
    .digest('hex')
}

/**
 * The pins of a ledger that a power cut left empty or cut off, or whose key it did: those the keys' own `.pin` files hold. A key without
 * one is bound to no endpoint, so that it is asked for again: the next use must not bind it to whatever the database names then.
 */
function pinsOfLostLedger(credDir: string): Map<string, string> {
  const pins = new Map<string, string>()
  for (const name of readdirSync(credDir)) {
    if (!name.startsWith('model-') || !isSafeCredentialId(name)) continue
    if (name.endsWith('.pin') || name.endsWith('.tmp')) continue
    const pin = readCredentialPinFromDir(credDir, name)
    pins.set(name, pin.kind === 'pinned' ? pin.pinSha256 : LOST_PIN)
  }
  return pins
}

/** The pins by credential. A ledger that is whole but was not signed with this key was changed by somebody, and throws. */
export function readPinLedgerFromDir(credDir: string): Map<string, string> {
  const dirSt = assertNotSymlinkIfExists(credDir, 'credentials directory')
  if (dirSt && !dirSt.isDirectory()) {
    throw new Error('The workspace credentials path is not a directory.')
  }
  const ledgerPath = join(credDir, PIN_LEDGER_FILENAME)
  const st = assertNotSymlinkIfExists(ledgerPath, 'credential pin ledger')
  if (!st) {
    return new Map()
  }
  if (!st.isFile() || (st.mode & 0o077) !== 0) {
    throw new Error('The workspace credential pin ledger has invalid permissions.')
  }
  const key = readPinHmacKeyFromDir(credDir)
  if (key.kind === 'missing') {
    throw new Error('The workspace credential pin key is missing.')
  }
  const text = readFileSync(ledgerPath, 'utf8')
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return pinsOfLostLedger(credDir)
  }
  if (key.kind === 'lost') return pinsOfLostLedger(credDir)
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('The workspace credential pin ledger is malformed.')
  }
  const rec = parsed as { version?: unknown; pins?: unknown; hmac?: unknown }
  if (
    rec.version !== 1 ||
    !rec.pins ||
    typeof rec.pins !== 'object' ||
    Array.isArray(rec.pins) ||
    typeof rec.hmac !== 'string' ||
    !/^[0-9a-f]{64}$/i.test(rec.hmac)
  ) {
    throw new Error('The workspace credential pin ledger is malformed.')
  }
  const pins = new Map<string, string>()
  for (const [k, v] of Object.entries(rec.pins as Record<string, unknown>)) {
    if (!isSafeCredentialId(k) || typeof v !== 'string' || !/^[0-9a-f]{64}$/i.test(v)) {
      throw new Error('The workspace credential pin ledger contains invalid entries.')
    }
    pins.set(k, v.toLowerCase())
  }
  const expectedHmac = computePinLedgerHmac(key.key, pins)
  if (!pinsEqual(rec.hmac, expectedHmac)) {
    throw new Error('The workspace credential pin ledger integrity check failed.')
  }
  return pins
}

export function updatePinLedger(
  directory: string,
  mutate: (pins: Map<string, string>) => void,
): void {
  const dir = ensureCredentialsDir(directory)
  const ledgerPath = join(dir, PIN_LEDGER_FILENAME)
  assertNotSymlinkIfExists(ledgerPath, 'credential pin ledger')
  const existing = readPinLedgerFromDir(dir)
  mutate(existing)
  const key = loadOrCreatePinHmacKey(dir)
  const pins = new Map([...existing].map(([k, v]) => [k, v.toLowerCase()] as const))
  const payload = JSON.stringify({
    version: 1,
    pins: Object.fromEntries(pins),
    hmac: computePinLedgerHmac(key, pins),
  })
  writeFileDurable(ledgerPath, payload)
}

export function credentialPinPath(directory: string, credentialId: string): string {
  const safeId = assertSafeCredentialId(credentialId)
  return join(kovoCredentialsDir(directory), `${safeId}.pin`)
}

/** `lost`: the file is there and names no pin, as after a power cut. The ledger may still know it. */
type CredentialPin =
  | { readonly kind: 'absent' }
  | { readonly kind: 'lost' }
  | { readonly kind: 'pinned'; readonly pinSha256: string }

export function readCredentialPinFromDir(credDir: string, credentialId: string): CredentialPin {
  const dirSt = assertNotSymlinkIfExists(credDir, 'credentials directory')
  if (dirSt && !dirSt.isDirectory()) {
    throw new Error('The workspace credentials path is not a directory.')
  }
  const safeId = assertSafeCredentialId(credentialId)
  const path = join(credDir, `${safeId}.pin`)
  const st = assertNotSymlinkIfExists(path, 'credential pin metadata')
  if (!st) return { kind: 'absent' }
  if (!st.isFile() || (st.mode & 0o077) !== 0) {
    throw new Error('The workspace credential pin metadata has invalid permissions.')
  }
  const text = readFileSync(path, 'utf8')
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return { kind: 'lost' }
  }
  const pinSha256 =
    parsed && typeof parsed === 'object' ? (parsed as { pinSha256?: unknown }).pinSha256 : null
  if (typeof pinSha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(pinSha256)) {
    return { kind: 'lost' }
  }
  return { kind: 'pinned', pinSha256: pinSha256.toLowerCase() }
}

export function writeCredentialPin(
  directory: string,
  credentialId: string,
  endpoint: string,
  protocol: ProviderSettings['protocol'],
): string {
  ensureCredentialsDir(directory)
  const path = credentialPinPath(directory, credentialId)
  assertNotSymlinkIfExists(path, 'credential pin metadata')
  const pinSha256 = computeCredentialEndpointPin(endpoint, protocol)
  const payload = JSON.stringify({
    version: 1,
    pinSha256,
    pinnedAt: Date.now(),
  })
  writeFileDurable(path, payload)
  updatePinLedger(directory, pins => {
    pins.set(assertSafeCredentialId(credentialId), pinSha256)
  })
  return path
}

function unlinkIfPresent(path: string): void {
  try {
    unlinkSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
  }
}

/**
 * Remove a credential's secret file, pin sidecar, and ledger entry. The identifier is validated before any
 * filesystem path is built, so a tampered row can never steer an unlink outside the credentials directory.
 * Already-absent files are fine; every other failure propagates so a stale secret is never left silently.
 */
export function removeCredentialArtifacts(directory: string, credentialId: string): void {
  const safeId = assertSafeCredentialId(credentialId)
  unlinkIfPresent(join(kovoCredentialsDir(directory), safeId))
  unlinkIfPresent(credentialPinPath(directory, safeId))
  updatePinLedger(directory, pins => {
    pins.delete(safeId)
  })
}

/** What the dashboard and a refused scan say of a key whose file is there without it, and of one whose file is not there. */
const LOST_KEY =
  'The saved API key is gone, as after a power cut. Enter it again in Settings > Providers.'
const NO_KEY_FILE =
  'The saved API key is gone (ENOENT: no such file). Enter it again in Settings > Providers.'

/** The key in a credential file. Throws {@link LOST_KEY} when a power cut left the file without one. */
export function readCredentialKey(credDir: string, credentialId: string): string {
  const key = readFileSync(credentialPathInDir(credDir, credentialId), 'utf8').trim()
  // A file system can give a file its size before its bytes: they read as zeros.
  if (key === '' || key.includes('\0')) throw new Error(LOST_KEY)
  return key
}

export function credentialPathInDir(credDir: string, credentialId: string): string {
  const safeId = assertSafeCredentialId(credentialId)
  const dirSt = assertNotSymlinkIfExists(credDir, 'credentials directory')
  if (dirSt && !dirSt.isDirectory()) {
    throw new Error('The workspace credentials path is not a directory.')
  }
  const path = join(credDir, safeId)
  const file = assertNotSymlinkIfExists(path, 'credential')
  if (!file) throw new Error(NO_KEY_FILE)
  if ((file.mode & 0o077) !== 0)
    throw new Error('The workspace credential must have owner-only permissions.')
  if (!file.isFile()) throw new Error('The workspace credential is not a regular file.')
  if (file.size === 0) throw new Error(LOST_KEY)
  accessSync(path, constants.R_OK)
  return path
}

export const CREDENTIALS_DIR_ENV = 'KOVO_CREDENTIALS_DIR'

export interface ResolvedCredentialsDir {
  dir: string
  isOverride: boolean
}

/**
 * Resolve the active credentials directory for reading model API keys and pins.
 *
 * When `KOVO_CREDENTIALS_DIR` is set, it acts as a strictly read-only host-side
 * credentials directory override (used by isolated benchmark cells so secrets are
 * neither copied nor symlinked). M-15 anti-symlink and owner-only permission
 * checks (mode 0700 or read-only 0500) are enforced identically and never weakened.
 */
export function resolveCredentialsDir(
  directory: string,
  env: ConfigEnv = runtimeConfigEnv(),
): ResolvedCredentialsDir {
  const overrideRaw = env[CREDENTIALS_DIR_ENV]?.trim()
  if (overrideRaw) {
    const resolved = resolve(overrideRaw)
    const st = assertNotSymlinkIfExists(resolved, `${CREDENTIALS_DIR_ENV} credentials directory`)
    if (!st) {
      throw new Error(`The ${CREDENTIALS_DIR_ENV} credentials directory does not exist.`)
    }
    if (!st.isDirectory()) {
      throw new Error(`The ${CREDENTIALS_DIR_ENV} credentials path is not a directory.`)
    }
    const modeBits = st.mode & 0o7777
    if (modeBits !== 0o700 && modeBits !== 0o500) {
      throw new Error(
        `The ${CREDENTIALS_DIR_ENV} credentials directory must have owner-only permissions (mode 0700 or 0500).`,
      )
    }
    accessSync(resolved, constants.R_OK | constants.X_OK)
    return { dir: resolved, isOverride: true }
  }
  const dir = kovoCredentialsDir(directory)
  const st = assertNotSymlinkIfExists(dir, 'credentials directory')
  if (st && !st.isDirectory()) {
    throw new Error('The workspace credentials path is not a directory.')
  }
  return { dir, isOverride: false }
}

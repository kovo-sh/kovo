/**
 * `user.loginAs` spec surface for `prove-auth-handshake.ts`: the closed `AuthHandshakeSpec` ADT and its fail-closed
 * parser (every malformed spec throws `ProveSandboxApiMisuseError`).
 */
import type { RoundlessHttpRequest } from '../../core/ports/kovo-scan-runtime.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

const USAGE =
  'await anon.loginAs(owner) | anon.loginAs({ label, steps: [{ request, capture? }] }); ' +
  'user.secret(slot) -> placeholder (header / body only, persona login origins only)'

export const misuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`user.loginAs: ${problem}`, USAGE)

/** Where a step's minted session credential lives and how later sends carry it. */
export type CredentialCapture =
  | { readonly kind: 'set_cookie' }
  | {
      readonly kind: 'json_leaf'
      readonly path: readonly string[]
      readonly carrier:
        | { readonly kind: 'bearer' }
        | { readonly kind: 'header'; readonly name: string }
    }
  | { readonly kind: 'id_token'; readonly path: readonly string[] }

export interface HandshakeStep {
  readonly request: RoundlessHttpRequest
  readonly captures: readonly CredentialCapture[]
}

export type AuthHandshakeSpec =
  | { readonly mode: 'persona_login'; readonly persona: string; readonly repeat: number }
  | {
      readonly mode: 'external_flow'
      readonly label: string
      readonly steps: readonly HandshakeStep[]
    }

export const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

function str(rec: Record<string, unknown>, key: string): string {
  const v = rec[key]
  if (typeof v !== 'string' || v.trim() === '') throw misuse(`${key} must be a non-empty string`)
  return v.trim()
}

/** Refuses every key of `rec` outside `accepted`: a dropped key would send another request than the script wrote. */
function onlyKeys(rec: Record<string, unknown>, what: string, accepted: readonly string[]): void {
  const unknown = Object.keys(rec).filter(k => !accepted.includes(k))
  if (unknown.length > 0)
    throw misuse(`unknown ${what} key(s): ${unknown.join(', ')} (accepted: ${accepted.join(', ')})`)
}

function stringPath(raw: unknown): readonly string[] {
  if (!Array.isArray(raw) || raw.length === 0 || !raw.every(s => typeof s === 'string')) {
    throw misuse('capture path must be a non-empty string array')
  }
  return Object.freeze([...raw])
}

function parseCapture(raw: unknown): CredentialCapture {
  if (!isRecord(raw)) throw misuse('capture must be an object')
  const kind = raw['kind']
  if (kind === 'set_cookie') {
    onlyKeys(raw, 'set_cookie capture', ['kind'])
    return { kind }
  }
  if (kind === 'id_token') {
    onlyKeys(raw, 'id_token capture', ['kind', 'path'])
    return { kind, path: stringPath(raw['path']) }
  }
  if (kind === 'json_leaf') {
    onlyKeys(raw, 'json_leaf capture', ['kind', 'path', 'carrier'])
    const carrier = raw['carrier']
    if (!isRecord(carrier)) throw misuse('json_leaf capture needs a carrier')
    if (carrier['kind'] === 'bearer') {
      onlyKeys(carrier, 'bearer carrier', ['kind'])
      return { kind, path: stringPath(raw['path']), carrier: { kind: 'bearer' } }
    }
    if (carrier['kind'] === 'header') {
      onlyKeys(carrier, 'header carrier', ['kind', 'name'])
      const name = str(carrier, 'name').toLowerCase()
      return { kind, path: stringPath(raw['path']), carrier: { kind: 'header', name } }
    }
    throw misuse("carrier.kind must be 'bearer' or 'header'")
  }
  throw misuse("capture.kind must be 'set_cookie', 'json_leaf' or 'id_token'")
}

function parseRequest(raw: unknown): RoundlessHttpRequest {
  if (!isRecord(raw)) throw misuse('step.request must be an object')
  onlyKeys(raw, 'step.request', ['method', 'url', 'headers', 'body'])
  const headers = raw['headers']
  if (headers !== undefined) {
    if (!isRecord(headers) || !Object.values(headers).every(v => typeof v === 'string')) {
      throw misuse('step.request.headers must map names to strings')
    }
  }
  const body = raw['body']
  if (body !== undefined && typeof body !== 'string')
    throw misuse('step.request.body must be a string')
  return {
    method: str(raw, 'method').toUpperCase(),
    url: str(raw, 'url'),
    ...(headers === undefined ? {} : { headers: { ...(headers as Record<string, string>) } }),
    ...(body === undefined ? {} : { body }),
  }
}

export function parseAuthHandshakeSpec(raw: unknown): AuthHandshakeSpec {
  if (!isRecord(raw)) throw misuse('spec must be a plain object')
  const mode = raw['mode']
  if (mode === 'persona_login') {
    onlyKeys(raw, 'persona_login', ['mode', 'persona', 'repeat'])
    const repeat = raw['repeat'] ?? 1
    if (typeof repeat !== 'number' || !Number.isSafeInteger(repeat) || repeat < 1) {
      throw misuse('repeat must be a positive integer')
    }
    return { mode, persona: str(raw, 'persona'), repeat }
  }
  if (mode === 'external_flow') {
    onlyKeys(raw, 'external_flow', ['mode', 'label', 'steps'])
    const steps = raw['steps']
    if (!Array.isArray(steps) || steps.length === 0) throw misuse('steps must be a non-empty array')
    return {
      mode,
      label: str(raw, 'label'),
      steps: steps.map(step => {
        if (!isRecord(step)) throw misuse('each step must be an object')
        onlyKeys(step, 'step', ['request', 'capture'])
        const captures = step['capture'] === undefined ? [] : [step['capture']].flat()
        return { request: parseRequest(step['request']), captures: captures.map(parseCapture) }
      }),
    }
  }
  throw misuse("mode must be 'persona_login' or 'external_flow'")
}

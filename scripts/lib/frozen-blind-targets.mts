#!/usr/bin/env node
/**
 * Admission preflight for target labels, repo slugs, and remote URLs.
 *
 * ~/.config/kovo/frozen-blind-targets.json must contain {"targets": ["owner/name", "https://host/path"]}.
 * Run before provisioning or starting a scan: node scripts/lib/frozen-blind-targets.mts <target>...
 */
import { closeSync, constants, fstatSync, openSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { resolveKovoStateDir } from './kovo-state-dir.mts'

const require = createRequire(import.meta.url)
const {
  fail,
}: { fail: (message: string) => Error & { exitCode: number } } = require('./fingerprint-ledger.mjs')
const {
  loadHeldOutRepoSlugs,
}: { loadHeldOutRepoSlugs: () => string[] } = require('./oss-corpus-manifest.mjs')

const REFUSAL = 'FROZEN_BLIND_TARGET_REFUSED'
const SEALED_MANIFEST_NAME = 'frozen-blind-targets.json'
// The sealed manifest stays in the canonical state directory even if the corpus manifest is relocated.
const SEALED_MANIFEST = join(resolveKovoStateDir({ HOME: process.env.HOME }), SEALED_MANIFEST_NAME)
const REMOTE_PROTOCOLS = new Set(['http:', 'https:', 'ssh:', 'git:', 'git+ssh:'])
const SLUG = /^[a-z0-9][a-z0-9_.-]*(?:\/[a-z0-9][a-z0-9_.-]*)?$/
const SCP_REMOTE = /^(?:[^@/:]+@)?([a-z0-9.-]+):\/?([^/]+\/.*)$/i

const refused = (reason: string) => Object.assign(fail(`${REFUSAL}: ${reason}`), { code: REFUSAL })

interface TargetIdentity {
  authority: string | null
  path: string
}

function targetIdentity(raw: unknown): TargetIdentity {
  if (typeof raw !== 'string') throw new Error('target identity must be a string')
  const value = raw.trim()
  if (!value || /[\s\\\u0000-\u001f\u007f]/u.test(value)) throw new Error('invalid target identity')
  if (SLUG.test(value.toLowerCase())) {
    return { authority: null, path: value.toLowerCase().replace(/\.git$/, '') }
  }

  // Git accepts the SCP remote syntax as well as URLs.
  const protocolPrefix = value.slice(0, value.indexOf(':') + 1).toLowerCase()
  const scp = REMOTE_PROTOCOLS.has(protocolPrefix) ? null : SCP_REMOTE.exec(value)
  const url = new URL(scp ? `ssh://${scp[1]}/${scp[2]}` : value)
  if (!REMOTE_PROTOCOLS.has(url.protocol) || !url.hostname) throw new Error('invalid target URL')
  const path = decodeURIComponent(url.pathname)
    .toLowerCase()
    .replace(/^\/+|\/+$/g, '')
    .replace(/\.git$/, '')
  if (/[\\\u0000-\u001f\u007f]/u.test(path)) throw new Error('invalid target URL path')
  const hostname = url.hostname.toLowerCase().replace(/\.$/, '')
  const port = url.protocol.endsWith('ssh:') && url.port === '22' ? '' : url.port
  return { authority: port ? `${hostname}:${port}` : hostname, path }
}

function matchesTarget(left: TargetIdentity, right: TargetIdentity) {
  if (left.authority && right.authority) {
    return (
      left.authority === right.authority && (!left.path || !right.path || left.path === right.path)
    )
  }
  return (
    left.path === right.path ||
    (!left.authority && left.path === right.path.split('/').at(-1)) ||
    (!right.authority && right.path === left.path.split('/').at(-1))
  )
}

function loadSealedTargets(): TargetIdentity[] {
  let raw: string
  try {
    const fd = openSync(
      SEALED_MANIFEST,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    )
    try {
      if (!fstatSync(fd).isFile()) throw refused('sealed manifest must be a regular file')
      raw = readFileSync(fd, 'utf8')
    } finally {
      closeSync(fd)
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code
    if (code === REFUSAL) throw err
    throw refused(`cannot read ${SEALED_MANIFEST_NAME} (${code ?? 'read failed'})`)
  }

  try {
    const doc: unknown = JSON.parse(raw)
    if (
      !doc ||
      typeof doc !== 'object' ||
      !('targets' in doc) ||
      !Array.isArray(doc.targets) ||
      !doc.targets.length ||
      Object.keys(doc).length !== 1
    ) {
      throw new Error('expected a nonempty targets array')
    }
    return doc.targets.map(targetIdentity)
  } catch {
    // JSON parser errors can quote sealed values.
    throw refused(
      'malformed sealed manifest (expected a nonempty array of target identities under "targets")',
    )
  }
}

/** Throws with a redacted refusal reason if any requested identity is frozen or held out. */
export function assertNotFrozenBlindTarget(requested: unknown) {
  const excluded = loadSealedTargets()
  let heldOutSlugs: string[]
  try {
    heldOutSlugs = loadHeldOutRepoSlugs()
  } catch {
    throw refused('OSS corpus manifest is missing, unreadable, or malformed')
  }
  for (const slug of heldOutSlugs) excluded.push(targetIdentity(slug))

  const targets = Array.isArray(requested) ? requested : [requested]
  if (!targets.length) throw refused('at least one target is required')
  for (const raw of targets) {
    let target
    try {
      target = targetIdentity(raw)
    } catch {
      throw refused('invalid requested target identity')
    }
    if (excluded.some(identity => matchesTarget(identity, target))) {
      throw refused('requested target is sealed or held out')
    }
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    assertNotFrozenBlindTarget(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`)
    process.exitCode = 1
  }
}

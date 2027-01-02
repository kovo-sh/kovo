#!/usr/bin/env node
/**
 * OSS coverage-loop corpus manifest + cohort firewall (`~/.config/kovo/oss-corpus-manifest.json`,
 * `--manifest` / `KOVO_STATE_DIR` override; owner-only mode 600, atomic writes).
 *
 * Cohorts: `train | clean_twin | held_out_cve | held_out_sealed | graduated_eval`. Unpinned repos are
 * split by HMAC-SHA256(`KOVO_RB_HELDOUT_SALT`, repo slug): the salted bucket decides train vs held-out,
 * so nobody can steer a repo into `train` without the salt. The salt is read from the env only and is
 * never printed, stored, or hashed into the manifest.
 *
 * Firewall (fail-closed, one predicate `isHeldOutRepo`): a repo is held out when it is not in the manifest,
 * sits in a `held_out_*` cohort, or is the clean twin of a held-out repo (a vulnerable member and all its clean
 * twins are split as ONE unit: the twin inherits its member's held-out status and `wasHeldOut` provenance, and
 * one sealed twin holds out the member and every sibling twin; twins of twins are refused). `graduated_eval`
 * repos and any repo with `wasHeldOut` provenance stay held out (sealed),
 * and so do their twins. Run labels resolve through `resolveLabelCohort`: an unmatched or ambiguous label is
 * held out. Offline code-review audits (gap-analysis / fix-diff authoring) refuse every held-out repo; a
 * held-out repo can only be promoted to
 * `graduated_eval`, never re-pinned into `train` / `clean_twin`. Held-out provenance is permanent: any
 * repo ever assigned/pinned held-out carries `wasHeldOut: true` across every later pin, and neither it
 * nor any `graduated_eval` repo can be demoted into `train` / `clean_twin`.
 *
 * Standalone Flash scan budget (documented pool config): `$8.00/repo` default, `$10.00/repo` ceiling,
 * 30m default / 45m ceiling. Requests above a ceiling fail fast; they are never silently clamped.
 *
 *   node scripts/lib/oss-corpus-manifest.mjs [--manifest p] --assign <slug> [--cve] [--clean-twin-of <slug>]
 *     | --pin <slug> --cohort <cohort> | --check-audit <slug> | --budget [--usd n] [--minutes n] | --list
 */
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { atomicWriteFile, fail, isObj } from './fingerprint-ledger.mjs'

const MANIFEST_SCHEMA = 'kovo.oss-corpus-manifest/v1'
const COHORTS = Object.freeze([
  ...['train', 'clean_twin', 'held_out_cve', 'held_out_sealed', 'graduated_eval'],
])
const HELD_OUT_COHORTS = new Set(['held_out_cve', 'held_out_sealed'])
/** Documented pool config for standalone Flash per-repo scans (USD / minutes). */
const FLASH_SCAN_BUDGET = Object.freeze({
  ...{ defaultUsdPerRepo: 8, maxUsdPerRepo: 10 },
  ...{ defaultMinutes: 30, maxMinutes: 45 },
})
const DEFAULT_HELD_OUT_PCT = 20
const MIN_SALT_CHARS = 16
const SLUG_RE = /^[a-z0-9][a-z0-9_.-]{0,99}(?:\/[a-z0-9][a-z0-9_.-]{0,99})?$/

const STATE_DIR = process.env.KOVO_STATE_DIR || join(homedir(), '.config', 'kovo')
/** Canonical manifest path; consumers default to it so the firewall never silently runs without one. */
export const DEFAULT_MANIFEST = join(STATE_DIR, 'oss-corpus-manifest.json')

const isHeldOut = cohort => HELD_OUT_COHORTS.has(cohort)
/** Cohorts a held-out (or graduated) repo must never be (re-)pinned into. */
const TRAINING_COHORTS = new Set(['train', 'clean_twin'])
/** Permanent held-out provenance: currently held-out, or marked as ever held-out. */
const hasHeldOutProvenance = entry => isHeldOut(entry?.cohort) || entry?.wasHeldOut === true
/** Sealed from training and offline audits: held-out provenance, or the `graduated_eval` eval cohort. */
const isSealed = entry => hasHeldOutProvenance(entry) || entry?.cohort === 'graduated_eval'
/** Own-property manifest lookup: inherited `Object.prototype` members (e.g. `constructor`) are never entries. */
const repoEntry = (manifest, slug) =>
  Object.hasOwn(manifest.repos, slug) ? manifest.repos[slug] : undefined

/** Canonical lower-case `owner/name` (or bare `name`) slug; anything else fails fast. */
export function normalizeSlug(raw) {
  const s = String(raw ?? '')
    .trim()
    .toLowerCase()
  if (!SLUG_RE.test(s)) throw fail(`invalid repo slug (expected owner/name)`)
  return s
}

/** Exact join keys for a run label: the full slug and its repo-name segment (no substring matching). */
export function repoLabelKeys(slug) {
  const s = normalizeSlug(slug)
  const name = s.split('/').pop()
  return name === s ? [s] : [s, name]
}

const emptyManifest = () => ({
  schema: MANIFEST_SCHEMA,
  heldOutPct: DEFAULT_HELD_OUT_PCT,
  repos: {},
})

export function loadManifest(path, { required = false } = {}) {
  let raw
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    if (err.code === 'ENOENT') {
      if (!required) return emptyManifest()
      throw fail('missing OSS corpus manifest', 2)
    }
    throw fail(`corrupt corpus manifest: ${err.message} (fix or delete it)`, 2)
  }
  if (!isObj(raw) || raw.schema !== MANIFEST_SCHEMA || !isObj(raw.repos))
    throw fail(`corrupt corpus manifest: expected schema ${MANIFEST_SCHEMA}`, 2)
  for (const [slug, entry] of Object.entries(raw.repos)) {
    if (normalizeSlug(slug) !== slug)
      throw fail('corrupt corpus manifest: noncanonical repo slug', 2)
    if (!isObj(entry) || !COHORTS.includes(entry.cohort))
      throw fail(`corrupt corpus manifest: repo ${normalizeSlug(slug)} has no valid cohort`, 2)
    if ('wasHeldOut' in entry && entry.wasHeldOut !== true)
      throw fail(`corrupt corpus manifest: repo ${normalizeSlug(slug)} has invalid wasHeldOut`, 2)
    if ('cleanTwinOf' in entry) entry.cleanTwinOf = normalizeSlug(entry.cleanTwinOf)
    if (isHeldOut(entry.cohort)) entry.wasHeldOut = true
  }
  const pct = raw.heldOutPct
  const heldOutPct = Number.isInteger(pct) && pct >= 0 && pct <= 100 ? pct : DEFAULT_HELD_OUT_PCT
  return { schema: MANIFEST_SCHEMA, heldOutPct, repos: raw.repos }
}

function saveManifest(path, manifest) {
  atomicWriteFile(path, `${JSON.stringify(manifest, null, 2)}\n`)
}

function requireSalt(env) {
  const salt = env.KOVO_RB_HELDOUT_SALT ?? ''
  if (salt.length < MIN_SALT_CHARS)
    throw fail(`cohort split requires KOVO_RB_HELDOUT_SALT (>= ${MIN_SALT_CHARS} chars)`)
  return salt
}

/** Salted bucket in [0, 100): first 32 bits of HMAC-SHA256(salt, slug). */
function saltedBucket(slug, salt) {
  return createHmac('sha256', salt).update(normalizeSlug(slug)).digest().readUInt32BE(0) % 100
}

/**
 * Idempotent: an already-assigned repo keeps its split. Registering an existing repo as a clean twin is allowed
 * only when both sides sit on the train side (the pair is split as ONE unit): the repo becomes `clean_twin`.
 */
export function assignRepo(
  manifest,
  rawSlug,
  { cve = false, cleanTwinOf = null, env = process.env } = {},
) {
  const slug = normalizeSlug(rawSlug)
  const existing = repoEntry(manifest, slug)
  if (existing && cleanTwinOf === null)
    return { slug, ...existing, heldOut: isHeldOutRepo(manifest, slug), created: false }

  const memberSlug = cleanTwinOf === null ? null : normalizeSlug(cleanTwinOf)
  if (existing?.cohort === 'clean_twin' && existing.cleanTwinOf === memberSlug)
    return { slug, ...existing, heldOut: isHeldOutRepo(manifest, slug), created: false }
  let cohort
  let member = null
  if (memberSlug !== null) {
    if (memberSlug === slug) throw fail('--clean-twin-of: a repo cannot be its own twin')
    // An existing assignment may already have been exposed in its own split. Require a recorded link.
    if (existing && existing.cleanTwinOf !== memberSlug)
      throw fail(
        `cohort firewall: ${slug} is already assigned (${existing.cohort}) without that twin link`,
      )
    member = repoEntry(manifest, memberSlug)
    if (!member) throw fail('--clean-twin-of: the vulnerable twin must be assigned first')
    if (member.cohort === 'clean_twin' || 'cleanTwinOf' in member)
      throw fail('--clean-twin-of: the vulnerable member must not itself be a clean twin')
    if (
      existing?.cleanTwinOf === undefined &&
      Object.values(manifest.repos).some(entry => entry.cleanTwinOf === slug)
    )
      throw fail('--clean-twin-of: this repo already has clean twins')
    if (existing) assertExistingTwinSameSplit(existing, member)
    cohort = 'clean_twin'
  } else {
    const heldOut = saltedBucket(slug, requireSalt(env)) < manifest.heldOutPct
    cohort = heldOut ? (cve ? 'held_out_cve' : 'held_out_sealed') : 'train'
  }
  const entry = existing
    ? { ...existing, cohort }
    : { cohort, assignedAt: new Date().toISOString() }
  if (isHeldOut(entry.cohort) || hasHeldOutProvenance(member)) entry.wasHeldOut = true
  if (memberSlug !== null) entry.cleanTwinOf = memberSlug
  manifest.repos[slug] = entry
  return { slug, ...entry, heldOut: isHeldOutRepo(manifest, slug), created: !existing }
}

/**
 * Pair-split firewall for re-registering an assigned repo as a clean twin: the repo must be train-side with no
 * held-out provenance (the `pinCohort` rule) and its member must be a plain `train` repo with no held-out
 * provenance, otherwise the pair would straddle train and held-out / eval.
 */
function assertExistingTwinSameSplit(existing, member) {
  if (!TRAINING_COHORTS.has(existing.cohort) || hasHeldOutProvenance(existing))
    throw fail(`cohort firewall: an assigned ${existing.cohort} repo can never become a clean twin`)
  if (member.cohort !== 'train' || hasHeldOutProvenance(member))
    throw fail(
      `cohort firewall: an assigned repo can only become the clean twin of a train member (pair split as one unit)`,
    )
}

/**
 * Explicit cohort pin; held-out repos may only graduate to `graduated_eval`, and a repo with held-out
 * provenance (`wasHeldOut`) or in `graduated_eval` can never be demoted into `train` / `clean_twin`.
 * A vulnerable / clean-twin pair is ONE unit: a twin inherits its member's held-out / graduated provenance, and
 * pinning a member held out stamps `wasHeldOut` on every twin it has. A clean twin may only be pinned into a
 * `held_out_*` cohort when its vulnerable member is already held out (never straddling train / held-out).
 */
export function pinCohort(manifest, rawSlug, cohort) {
  const slug = normalizeSlug(rawSlug)
  if (!COHORTS.includes(cohort)) throw fail(`--cohort must be ${COHORTS.join('|')}`)
  const prev = repoEntry(manifest, slug)
  if (prev && isHeldOut(prev.cohort) && !isHeldOut(cohort) && cohort !== 'graduated_eval')
    throw fail(`cohort firewall: a held-out repo can only graduate to graduated_eval`)
  const member = prev && 'cleanTwinOf' in prev ? repoEntry(manifest, prev.cleanTwinOf) : undefined
  // The pair moves as ONE unit: a clean twin can sit held out only beside a held-out vulnerable member, else
  // the member stays train-side (auditable) while its twin is held out. Pin the vulnerable member instead.
  if (member && isHeldOut(cohort) && !isHeldOut(member.cohort))
    throw fail(
      `cohort firewall: pin the vulnerable member held out first (a clean twin follows its member's split)`,
    )
  if ((isSealed(prev) || isSealed(member)) && TRAINING_COHORTS.has(cohort))
    throw fail(
      `cohort firewall: a held-out or graduated repo (or its twin) can never re-enter ${cohort}`,
    )
  const entry = { ...prev, cohort, pinned: true, assignedAt: new Date().toISOString() }
  const heldOutProvenance = hasHeldOutProvenance(prev) || hasHeldOutProvenance(member)
  if (heldOutProvenance || isHeldOut(cohort)) entry.wasHeldOut = true
  manifest.repos[slug] = entry
  if (entry.wasHeldOut)
    for (const twin of Object.values(manifest.repos))
      if (twin.cleanTwinOf === slug) twin.wasHeldOut = true
  return { slug, ...entry }
}

/**
 * THE authoritative held-out predicate (fail-closed): unknown repos, sealed repos (`held_out_*`, ever held out
 * via `wasHeldOut`, or `graduated_eval`), clean twins whose vulnerable member is sealed, unknown, or itself a
 * twin, and every repo in a group (a vulnerable member plus all its clean twins, ONE unit) with a sealed twin
 * are all held out.
 */
export function isHeldOutRepo(manifest, rawSlug) {
  const slug = normalizeSlug(rawSlug)
  const entry = repoEntry(manifest, slug)
  if (!entry || isSealed(entry)) return true
  const memberSlug = 'cleanTwinOf' in entry ? entry.cleanTwinOf : slug
  const member = repoEntry(manifest, memberSlug)
  if (!member || 'cleanTwinOf' in member || isSealed(member)) return true
  return Object.values(manifest.repos).some(t => t.cleanTwinOf === memberSlug && isSealed(t))
}

/** Known exclusions for admission checks that also handle targets outside the OSS corpus. */
export function loadHeldOutRepoSlugs() {
  const manifest = loadManifest(DEFAULT_MANIFEST, { required: true })
  return Object.keys(manifest.repos).filter(slug => isHeldOutRepo(manifest, slug))
}

/**
 * Run label -> `{ cohort, heldOut, cleanTwin }` via exact slug / repo-name join (no substring matching). `cleanTwin`
 * follows the declared `cleanTwinOf` link, so a twin pinned to another cohort stays a negative control. Fail-closed: an
 * unmatched or ambiguous label (several slugs share the key) is `{ cohort: null, heldOut: true, cleanTwin: null }`.
 */
export function resolveLabelCohort(manifest, label) {
  const key = String(label).toLowerCase()
  const hits = Object.keys(manifest.repos).filter(slug => repoLabelKeys(slug).includes(key))
  if (hits.length !== 1) return { cohort: null, heldOut: true, cleanTwin: null }
  const entry = manifest.repos[hits[0]]
  return {
    cohort: entry.cohort,
    heldOut: isHeldOutRepo(manifest, hits[0]),
    cleanTwin: entry.cohort === 'clean_twin' || Boolean(entry.cleanTwinOf),
  }
}

/** Fail-closed guard for offline code-review audits: every `isHeldOutRepo` repo is refused. */
export function assertOfflineAuditAllowed(manifest, rawSlug) {
  const slug = normalizeSlug(rawSlug)
  const entry = repoEntry(manifest, slug)
  if (!entry) throw fail(`cohort firewall: repo is not in the corpus manifest (assign it first)`)
  if (isHeldOutRepo(manifest, slug))
    throw fail(
      isSealed(entry)
        ? `cohort firewall: offline audit refused for ${entry.cohort} repos`
        : `cohort firewall: offline audit refused for a member of a held-out vulnerable / clean-twin pair`,
    )
  return { slug, cohort: entry.cohort }
}

/** Standalone Flash scan budget: defaults $8.00 / 30m; above-ceiling requests fail fast. */
export function resolveFlashBudget({ usd, minutes } = {}) {
  const b = FLASH_SCAN_BUDGET
  const usdPerRepo = usd ?? b.defaultUsdPerRepo
  const mins = minutes ?? b.defaultMinutes
  if (!(usdPerRepo > 0 && usdPerRepo <= b.maxUsdPerRepo))
    throw fail(`--usd must be in (0, ${b.maxUsdPerRepo}] per repo`)
  if (!(Number.isInteger(mins) && mins > 0 && mins <= b.maxMinutes))
    throw fail(`--minutes must be an integer in [1, ${b.maxMinutes}]`)
  return {
    usdPerRepo,
    minutes: mins,
    ceiling: { usdPerRepo: b.maxUsdPerRepo, minutes: b.maxMinutes },
  }
}

/**
 * Target-identity tokens (repo owner + name, lower-case, >= 3 chars) that must never be hardcoded
 * into Kovo source (R4). Used to reject fix diffs that special-case a corpus repo by name.
 */
export function extractForbiddenTokens(manifest) {
  const tokens = new Set()
  for (const slug of Object.keys(manifest.repos)) {
    for (const part of normalizeSlug(slug).split('/')) if (part.length >= 3) tokens.add(part)
  }
  return [...tokens].sort()
}

const OPTIONS = {
  manifest: { type: 'string', default: DEFAULT_MANIFEST },
  assign: { type: 'string' },
  cve: { type: 'boolean', default: false },
  'clean-twin-of': { type: 'string' },
  pin: { type: 'string' },
  cohort: { type: 'string' },
  'check-audit': { type: 'string' },
  budget: { type: 'boolean', default: false },
  usd: { type: 'string' },
  minutes: { type: 'string' },
  list: { type: 'boolean', default: false },
}

const numFlag = (raw, flag) => {
  if (raw === undefined) return undefined
  const n = Number(raw)
  if (!Number.isFinite(n)) throw fail(`${flag} must be a number`)
  return n
}

export function main(argv = process.argv.slice(2), out = s => process.stdout.write(s)) {
  try {
    const { values: v } = parseArgs({ args: argv, options: OPTIONS, strict: true })
    const path = resolve(v.manifest)
    const modes = ['assign', 'pin', 'check-audit', 'budget', 'list'].filter(k => v[k])
    if (modes.length !== 1)
      throw fail('pass exactly one of --assign/--pin/--check-audit/--budget/--list')
    let result
    if (v.budget) {
      result = resolveFlashBudget({
        usd: numFlag(v.usd, '--usd'),
        minutes: numFlag(v.minutes, '--minutes'),
      })
    } else {
      const manifest = loadManifest(path)
      if (v.assign) {
        result = assignRepo(manifest, v.assign, {
          cve: v.cve,
          cleanTwinOf: v['clean-twin-of'] ?? null,
        })
        saveManifest(path, manifest)
      } else if (v.pin) {
        result = pinCohort(manifest, v.pin, v.cohort)
        saveManifest(path, manifest)
      } else if (v['check-audit']) {
        result = {
          action: 'AUDIT_ALLOWED',
          ...assertOfflineAuditAllowed(manifest, v['check-audit']),
        }
      } else {
        const counts = Object.fromEntries(COHORTS.map(c => [c, 0]))
        for (const e of Object.values(manifest.repos)) counts[e.cohort] += 1
        result = { schema: MANIFEST_SCHEMA, heldOutPct: manifest.heldOutPct, cohorts: counts }
      }
    }
    out(`${JSON.stringify(result)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`oss-corpus-manifest: ${err.message}\n`)
    return err.exitCode ?? (String(err.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}

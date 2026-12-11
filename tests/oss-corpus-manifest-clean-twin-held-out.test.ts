/**
 * OSS corpus cohort firewall: a clean twin is split with its vulnerable member as one unit. The clean twin of a
 * held-out repo inherits held-out status (refused by `--check-audit`, `isHeldOutRepo` true) and carries the
 * permanent `wasHeldOut` provenance; the twin of a `train` repo stays auditable (clean-twin positive). Twins of
 * twins are refused, and an unknown repo is held out. Real CLI processes against a temp manifest; synthetic salt.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'lib', 'oss-corpus-manifest.mjs')
type Fn = (...args: any[]) => any
const corpus = (await import(pathToFileURL(CLI).href)) as Record<string, Fn>
const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'corpus-twin-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
const SYNTHETIC_SALT = 'cd'.repeat(24)

const cliAt =
  (path: string) =>
  (...args: string[]) =>
    spawnSync(process.execPath, [CLI, '--manifest', path, ...args], {
      encoding: 'utf8',
      env: { ...process.env, KOVO_RB_HELDOUT_SALT: SYNTHETIC_SALT },
    })

describe('clean twin inherits the held-out status of its vulnerable member', () => {
  it('refuses offline audits of a held-out repo clean twin via the real CLI', () => {
    const path = join(ROOT, 'held.json')
    writeFileSync(
      path,
      JSON.stringify({ schema: 'kovo.oss-corpus-manifest/v1', heldOutPct: 100, repos: {} }),
    )
    const cli = cliAt(path)
    const vuln = cli('--assign', 'acme/sealed-app', '--cve')
    assert.equal(vuln.status, 0, vuln.stderr)
    assert.equal(JSON.parse(vuln.stdout).cohort, 'held_out_cve')
    const twin = cli('--assign', 'acme/sealed-app-clean', '--clean-twin-of', 'acme/sealed-app')
    assert.equal(twin.status, 0, twin.stderr)
    const out = JSON.parse(twin.stdout)
    assert.equal(out.cohort, 'clean_twin')
    assert.equal(out.heldOut, true)
    assert.equal(out.wasHeldOut, true)
    const audit = cli('--check-audit', 'acme/sealed-app-clean')
    assert.equal(audit.status, 1, audit.stdout)
    assert.doesNotMatch(audit.stdout, /AUDIT_ALLOWED/)
    assert.match(audit.stderr, /offline audit refused/)
    const twinOfTwin = cli('--assign', 'acme/third', '--clean-twin-of', 'acme/sealed-app-clean')
    assert.equal(twinOfTwin.status, 1)
    assert.match(twinOfTwin.stderr, /clean twin/)
    assert.ok(!readFileSync(path, 'utf8').includes(SYNTHETIC_SALT))
  })

  it('keeps the clean twin of a train repo auditable (clean-twin positive)', () => {
    const path = join(ROOT, 'train.json')
    writeFileSync(
      path,
      JSON.stringify({ schema: 'kovo.oss-corpus-manifest/v1', heldOutPct: 0, repos: {} }),
    )
    const cli = cliAt(path)
    assert.equal(JSON.parse(cli('--assign', 'acme/widget-shop').stdout).cohort, 'train')
    const twin = JSON.parse(
      cli('--assign', 'acme/widget-shop-clean', '--clean-twin-of', 'acme/widget-shop').stdout,
    )
    assert.equal(twin.heldOut, false)
    assert.equal(twin.wasHeldOut, undefined)
    const audit = cli('--check-audit', 'acme/widget-shop-clean')
    assert.equal(audit.status, 0, audit.stderr)
    assert.equal(JSON.parse(audit.stdout).action, 'AUDIT_ALLOWED')
  })

  it('re-firewalls an existing twin when its vulnerable member is later pinned held out', () => {
    const m = { schema: 'kovo.oss-corpus-manifest/v1', heldOutPct: 0, repos: {} }
    corpus.assignRepo(m, 'acme/app', { env: { KOVO_RB_HELDOUT_SALT: SYNTHETIC_SALT } })
    corpus.assignRepo(m, 'acme/app-clean', { cleanTwinOf: 'acme/app', env: {} })
    assert.equal(corpus.isHeldOutRepo(m, 'acme/app-clean'), false)
    corpus.pinCohort(m, 'acme/app', 'held_out_sealed')
    assert.equal(corpus.isHeldOutRepo(m, 'acme/app-clean'), true)
    assert.throws(() => corpus.assertOfflineAuditAllowed(m, 'acme/app-clean'), /refused/)
    assert.equal(corpus.isHeldOutRepo(m, 'acme/never-assigned'), true)
    assert.deepEqual(corpus.resolveLabelCohort(m, 'app-clean'), {
      cohort: 'clean_twin',
      heldOut: true,
    })
  })

  it('treats inherited Object.prototype keys (bare `constructor` slug) as unknown, hence held out', () => {
    const m = corpus.loadManifest(join(ROOT, 'absent.json'))
    assert.equal(corpus.isHeldOutRepo(m, 'constructor'), true)
    assert.throws(() => corpus.assertOfflineAuditAllowed(m, 'constructor'), /not in the corpus/)
    assert.throws(
      () => corpus.assignRepo(m, 'acme/x-clean', { cleanTwinOf: 'constructor', env: {} }),
      /assigned first/,
    )
    const pinned = corpus.pinCohort(m, 'constructor', 'train')
    assert.equal(pinned.cohort, 'train')
    assert.equal(corpus.isHeldOutRepo(m, 'constructor'), false)
  })
})

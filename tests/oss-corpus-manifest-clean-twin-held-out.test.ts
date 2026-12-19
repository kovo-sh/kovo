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

  it('refuses adding a twin link to an already-assigned repo before and after its member is held out', () => {
    const path = join(ROOT, 'existing.json')
    writeFileSync(
      path,
      JSON.stringify({ schema: 'kovo.oss-corpus-manifest/v1', heldOutPct: 0, repos: {} }),
    )
    const cli = cliAt(path)
    assert.equal(JSON.parse(cli('--assign', 'acme/patched').stdout).cohort, 'train')
    assert.equal(JSON.parse(cli('--assign', 'acme/vuln', '--cve').stdout).cohort, 'train')
    const retroactive = cli('--assign', 'acme/patched', '--clean-twin-of', 'acme/vuln')
    assert.equal(retroactive.status, 1, retroactive.stdout)
    assert.match(retroactive.stderr, /already assigned/)
    assert.equal(cli('--pin', 'acme/vuln', '--cohort', 'held_out_cve').status, 0)
    const bypass = cli('--assign', 'acme/patched', '--clean-twin-of', 'acme/vuln')
    assert.equal(bypass.status, 1, bypass.stdout)
    assert.match(bypass.stderr, /already assigned/)
    assert.doesNotMatch(bypass.stdout, /"created"/)
    const m = corpus.loadManifest(path)
    assert.equal(m.repos['acme/patched'].cleanTwinOf, undefined)
    // A properly linked twin stays idempotent under the same flag.
    corpus.assignRepo(m, 'acme/vuln-clean', { cleanTwinOf: 'acme/vuln', env: {} })
    const again = corpus.assignRepo(m, 'acme/vuln-clean', { cleanTwinOf: 'acme/vuln', env: {} })
    assert.equal(again.created, false)
    assert.equal(again.heldOut, true)
    assert.throws(
      () => corpus.assignRepo(m, 'acme/vuln-clean', { cleanTwinOf: 'acme/patched', env: {} }),
      /already assigned/,
    )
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

describe('re-registering an assigned repo as a clean twin keeps the pair in one split', () => {
  const seeded = (name: string, repos: Record<string, unknown>) => {
    const path = join(ROOT, `${name}.json`)
    writeFileSync(path, JSON.stringify({ schema: 'kovo.oss-corpus-manifest/v1', repos }))
    return { path, cli: cliAt(path) }
  }

  it('refuses twinning a held-out repo to a train member and a train repo to a held-out member', () => {
    const repos = {
      'acme/open': { cohort: 'train' },
      'acme/sealed': { cohort: 'held_out_sealed', wasHeldOut: true },
      'acme/sealed-sibling': { cohort: 'held_out_cve', wasHeldOut: true },
      'acme/open-sibling': { cohort: 'train' },
      'acme/graduated': { cohort: 'graduated_eval', wasHeldOut: true },
    }
    const { path, cli } = seeded('split', repos)
    const before = readFileSync(path, 'utf8')
    for (const [slug, member] of [
      ['acme/sealed-sibling', 'acme/open'],
      ['acme/open-sibling', 'acme/sealed'],
      ['acme/open-sibling', 'acme/graduated'],
      ['acme/graduated', 'acme/open'],
    ]) {
      const res = cli('--assign', slug, '--clean-twin-of', member)
      assert.notEqual(res.status, 0, `${slug} -> ${member}: ${res.stdout}`)
      assert.match(res.stderr, /cohort firewall/)
    }
    assert.equal(readFileSync(path, 'utf8'), before)
    const m = corpus.loadManifest(path)
    assert.throws(() => corpus.assertOfflineAuditAllowed(m, 'acme/sealed-sibling'), /refused/)
  })

  it('converts a train-side repo twinned to a train member into a clean_twin FP control', () => {
    const { path, cli } = seeded('convert', {
      'acme/shop': { cohort: 'train' },
      'acme/shop-clean': { cohort: 'train', cleanTwinOf: 'acme/shop' },
    })
    const res = cli('--assign', 'acme/shop-clean', '--clean-twin-of', 'acme/shop')
    assert.equal(res.status, 0, res.stderr)
    const out = JSON.parse(res.stdout)
    assert.equal(out.cohort, 'clean_twin')
    assert.equal(out.cleanTwinOf, 'acme/shop')
    assert.equal(out.heldOut, false)
    assert.equal(out.created, false)
    const saved = JSON.parse(readFileSync(path, 'utf8')).repos['acme/shop-clean']
    assert.equal(saved.cohort, 'clean_twin')
  })

  it('is idempotent for an existing clean twin of a held-out member', () => {
    const { cli } = seeded('idem', {
      'acme/vault': { cohort: 'held_out_cve', wasHeldOut: true },
      'acme/vault-clean': { cohort: 'clean_twin', cleanTwinOf: 'acme/vault', wasHeldOut: true },
    })
    const res = cli('--assign', 'acme/vault-clean', '--clean-twin-of', 'acme/vault')
    assert.equal(res.status, 0, res.stderr)
    const out = JSON.parse(res.stdout)
    assert.equal(out.cohort, 'clean_twin')
    assert.equal(out.heldOut, true)
    assert.equal(out.created, false)
  })
})

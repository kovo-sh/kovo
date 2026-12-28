// A container can have a /lib/modules with no kernel in it (stock Fedora and Rocky images). Setup must not read that as "the
// system was updated, restart": no restart helps there, and the real firewall error would stay hidden. The module folders
// are real ones in a temp dir; commands and other files are fakes: no Docker, network, root or real home is used.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const RUNTIME = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src', 'runtime')
const { firewallFailure } = await import(pathToFileURL(join(RUNTIME, 'linux-root-fixes.mjs')).href)

const RUNNING = '6.17.1-200.fc43.x86_64'
const NEWER = '6.17.2-200.fc43.x86_64'
const FATAL =
  'failed to start daemon: Error initializing network controller: error obtaining controller instance: ' +
  'running nft: Error: Could not process rule: Operation not permitted exit status 1'
const LOADED = 'nf_tables 356352 0 - Live 0x0\n'

/** A host with nft whose `/lib/modules` holds `folders` (name to file names); `modules` is its /proc/modules. */
function fakeHost(t, { folders, modules = '' }) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-module-folder-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'proc'))
  writeFileSync(join(root, 'proc/modules'), modules)
  mkdirSync(join(root, 'lib/modules'), { recursive: true })
  for (const [name, files] of Object.entries(folders)) {
    mkdirSync(join(root, 'lib/modules', name))
    for (const file of files) writeFileSync(join(root, 'lib/modules', name, file), '')
  }
  const inRoot = path => join(root, path)
  return {
    homedir: '/fake-home',
    env: { PATH: '/usr/bin' },
    fs: {
      access: path => fsp.access(inRoot(path)),
      readFile: (path, enc) => fsp.readFile(inRoot(path), enc),
      readdir: path => fsp.readdir(inRoot(path)),
    },
    exec: async (cmd, args) => {
      if (cmd === 'uname') return { code: 0, stdout: `${RUNNING}\n`, stderr: '' }
      return { code: args.at(-1) === 'nft' ? 0 : 1, stdout: '', stderr: '' }
    },
  }
}

// A folder without depmod's list is a leftover (a removed kernel's extra modules), not a kernel to restart into.
const NO_KERNEL = [{}, { [NEWER]: [] }, { [NEWER]: ['extra.ko'] }]

test('no kernel in /lib/modules and the module is loaded: the firewall error is shown, not a restart', async t => {
  for (const folders of NO_KERNEL) {
    const result = await firewallFailure(fakeHost(t, { folders, modules: LOADED }), FATAL)
    assert.equal(result.kind, 'blocked', JSON.stringify(result))
    assert.ok(result.reason.includes(FATAL), result.reason)
  }
})

test('no kernel in /lib/modules and the module is not loaded: the modprobe step, not a restart', async t => {
  for (const folders of NO_KERNEL) {
    const result = await firewallFailure(fakeHost(t, { folders }), FATAL)
    assert.equal(result.kind, 'fixes', JSON.stringify(result))
    assert.equal(result.steps[0].lines[0], 'modprobe nf_tables')
  }
})

test('only another kernel is installed: a restart, also when the module itself is loaded', async t => {
  for (const modules of ['', LOADED]) {
    const host = fakeHost(t, { folders: { [NEWER]: ['modules.dep'] }, modules })
    const result = await firewallFailure(host, FATAL)
    assert.equal(result.kind, 'restart_required', JSON.stringify(result))
    assert.ok(result.reason.includes(RUNNING), result.reason)
  }
})

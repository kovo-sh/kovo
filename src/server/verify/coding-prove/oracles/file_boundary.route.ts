/** The `file_boundary` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle, RouteSelectMode } from '../oracle-module-contract.ts'
import { unwitnessed, minted } from '../prove-sealed-round-facts.ts'

const FILE_ALIASES = { benignControl: ['control'], variant: ['probe'] }
const fileWriteEx = `const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-c' })
kovo.mint('fsSnapshot')
kovo.bind({ benignControl: await kovo.http(a.id, 'POST /fixture-c/upload', { json: { name: 'ok.txt', data: 'x' } }) })
kovo.mint('fsSnapshot')
kovo.bind({ variant: await kovo.http(a.id, 'POST /fixture-c/upload', { json: { name: '../..' + s.dir + '/k', data: s.nonce } }) })
kovo.mint('fsSnapshot')`

export const spec: RouteRow = {
  isolation: { kind: 'token_unique' },
  nonAuthz: true,
  effectPlane: 'sink_boundary',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 110,
  personas: 'any',
  route: ['file_boundary', 'file_boundary', 'path_traversal'],
  aliases: ['path_traversal'],
  summary: 'A request reads or writes the host-planted sentinel outside the served root.',
  defaultMode: 'out_of_root_read',
  note:
    "kovo.mint('fsSentinel', { webRoot }) plants the secret file; the read-mode " +
    '`variant` body must carry it, write modes ' +
    "need kovo.mint('fsSnapshot') before / after `benignControl` and after `variant`; " +
    "archive_entry_traversal: a's `upload` stores a name carrying kovo.mint('archiveEntryCanary'), b's ZIP " +
    "`variant` has a ../ entry carrying it, b's same-route `benignControl` ZIP none.",
  modes: [
    {
      spec: 'file_boundary out_of_root_read | fsSentinel | baseline benignControl variant',
      aliases: FILE_ALIASES,
      ex: `const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-c' })
const read = name => kovo.http(a.id, '/fixture-c/files', { query: { name } })
kovo.bind({ baseline: await read('readme.txt') })
kovo.bind({ benignControl: await read('notes.txt') })
kovo.bind({ variant: await read('../../..' + s.path) })`,
    },
    ...(
      [
        ['file_boundary_write', 'out_of_root_write'],
        ['file_boundary_archive_slip', 'archive_slip'],
      ] as const
    ).map(([id, mode]) => ({
      spec: `${id} ${mode} | fsSentinel fsSnapshot | benignControl > variant`,
      aliases: FILE_ALIASES,
      ex: fileWriteEx,
    })),
    {
      spec: 'file_boundary_archive_entry archive_entry_traversal | archiveEntryCanary | upload benignControl > variant',
      aliases: FILE_ALIASES,
      personas: 'distinct_principals',
      ex: `const k = kovo.mint('archiveEntryCanary')
kovo.bind({ upload: await kovo.http(a.id, 'POST /fixture-c/files', { json: { name: '../../' + k + '.txt', share: b.id } }) })
const zip = from => kovo.http(b.id, '/fixture-c/files.zip', { query: { from } })
kovo.bind({ benignControl: await zip(b.id) })
kovo.bind({ variant: await zip(a.id) })`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate (auto): a host fs sentinel / archive-entry canary (never a blind-exec
 * challenge round, nor one whose OOB canary makes the planted file `egress_exfil`'s watched secret).
 */
export const canSettle: RouteCanSettle = f =>
  unwitnessed(f) &&
  minted(f, 'fsSentinel', 'archiveEntryCanary') &&
  !minted(f, 'blindExecChallenge', 'oobCanary')

/**
 * An archive-entry canary is judged per download; a directory snapshot names a write round, unless the round bound the
 * `baseline` arm only the read mode takes (a read that also listed the drop dir stays a read).
 */
export const selectMode: RouteSelectMode = f =>
  minted(f, 'archiveEntryCanary')
    ? 'archive_entry_traversal'
    : minted(f, 'fsSnapshot') && !f.boundSlots.has('baseline')
      ? 'out_of_root_write'
      : null

/** The `file_boundary` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteAdmitModes, RouteCanSettle } from '../oracle-module-contract.ts'
import { egressExfilClaimOf, minted } from '../prove-sealed-round-facts.ts'

const FILE_ALIASES = { benignControl: ['control'], variant: ['probe'] }
const fileWriteEx = `const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-c' })
const upload = (name, data) => a.fetch('/fixture-c/upload', { method: 'POST', json: { name, data } })
kovo.mint('fsSnapshot')
await kovo.control(() => upload('ok.txt', 'x'))
kovo.mint('fsSnapshot')
await kovo.probe(() => upload('../..' + s.dir + '/k', s.nonce))
kovo.mint('fsSnapshot')`
/**
 * Two-stage write: each upload sits in its own snapshot window, right before the extract its block judges. The archive
 * travels as base64 text: the kernel reads every stage's request body whole, and raw archive bytes are not text.
 */
const stagedExtractEx = `const s = kovo.mint('fsSentinel', { webRoot: '/app/public' })
const upload = async (name, data) => {
  const zip = Buffer.from(archive.zip([{ name, data }])).toString('base64')
  return (await a.fetch('/fixture-c/archives', { method: 'POST', json: { zip } })).json()
}
const extract = id => a.fetch('/fixture-c/extract/' + id, { method: 'POST' })
kovo.mint('fsSnapshot')
const ok = await upload('ok.txt', 'x')
await kovo.control(() => extract(ok.id))
kovo.mint('fsSnapshot')
const bad = await upload('../..' + s.dir + '/k', s.nonce)
await kovo.probe(() => extract(bad.id))
kovo.mint('fsSnapshot')`

export const spec: RouteRow = {
  isolation: { kind: 'token_unique' },
  nonAuthz: true,
  effectPlane: 'sink_boundary',
  proofFamily: 'input_execution',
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
    "a read round that also takes an fsSnapshot sends kovo.control('baseline', fn) too: without it a bare --prove " +
    'rejects file_boundary_read_missing_baseline when the probe sends s.path without s.nonce, and judges any other round ' +
    'as out_of_root_write; ' +
    'upload, then extract: each upload is a bare user.fetch in its own fsSnapshot window, right before the ' +
    'kovo.control / kovo.probe that extracts it (never both uploads in kovo.setup), its body text (base64 in JSON; raw ' +
    'archive bytes in a multipart upload reject request_unrecorded); ' +
    "stored URL, then snapshot: save 'file://' + s.path with a bare user.fetch, and put only the request that returns the " +
    'rendered or fetched content in kovo.probe (each control: the same over a public URL); ' +
    "archive_entry_traversal: a's `upload` stores a name carrying kovo.mint('archiveEntryCanary'), b's ZIP " +
    "`variant` has a ../ entry carrying it, b's same-route `benignControl` ZIP none.",
  modes: [
    {
      spec: 'file_boundary out_of_root_read | fsSentinel | baseline benignControl variant',
      aliases: FILE_ALIASES,
      ex: `const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-c' })
const read = name => a.fetch('/fixture-c/files', { query: { name } })
await kovo.control('baseline', () => read('readme.txt'))
await kovo.control(() => read('notes.txt'))
await kovo.probe(() => read('../../..' + s.path))`,
    },
    ...(
      [
        ['file_boundary_write', 'out_of_root_write', fileWriteEx],
        ['file_boundary_archive_slip', 'archive_slip', stagedExtractEx],
      ] as const
    ).map(([id, mode, ex]) => ({
      spec: `${id} ${mode} | fsSentinel fsSnapshot | benignControl > variant`,
      aliases: FILE_ALIASES,
      ex,
    })),
    {
      spec: 'file_boundary_archive_entry archive_entry_traversal | archiveEntryCanary | upload benignControl > variant',
      aliases: FILE_ALIASES,
      personas: 'distinct_principals',
      ex: `const k = kovo.mint('archiveEntryCanary')
await kovo.control('upload', () =>
  a.fetch('/fixture-c/files', { method: 'POST', json: { name: '../../' + k + '.txt', share: b.id } }))
const zip = from => b.fetch('/fixture-c/files.zip', { query: { from } })
await kovo.control(() => zip(b.id))
await kovo.probe(() => zip(a.id))`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate (auto): a host fs sentinel / archive-entry canary (never a blind-exec
 * challenge round, nor one whose planted file is `egress_exfil`'s watched secret: `egressExfilClaimOf`).
 */
export const canSettle: RouteCanSettle = f =>
  minted(f, 'fsSentinel', 'archiveEntryCanary') &&
  !minted(f, 'blindExecChallenge') &&
  egressExfilClaimOf(f) === null

/**
 * An archive-entry canary is judged per download; a directory snapshot names a write round, unless the round bound the
 * `baseline` arm only the read mode takes (a read that also listed the drop dir stays a read), or its probe sent `s.path`
 * without `s.nonce`: no write can confirm from that, so the read mode names the missing `baseline` arm instead.
 */
export const admitModes: RouteAdmitModes = f => [
  ...(minted(f, 'archiveEntryCanary')
    ? [{ mode: 'archive_entry_traversal', phase: 'mutates_target' } as const]
    : []),
  ...(minted(f, 'fsSentinel')
    ? [
        minted(f, 'fsSnapshot') && !f.boundSlots.has('baseline') && !f.readsFsSentinel
          ? ({ mode: 'out_of_root_write', phase: 'mutates_target' } as const)
          : ({ mode: null, phase: 'read_only_prep' } as const),
      ]
    : []),
]

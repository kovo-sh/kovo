/**
 * The host-generated `/kovo-shared/README.md`: ONE table naming every file the host writes into the run-shared plane,
 * its writer, its record schema and a `jq` / `rg` one-liner, so a worker learns the plane by reading one file instead
 * of guessing shapes. Written beside the SDK when the plane is prepared (`seam-workspace.ts`), and served from the same
 * renderer by the unmounted read-only fallback (`run-artifacts.ts`, `listSharedPlaneDir` / `readSharedPlaneFile`).
 */
import { readdir, readFile, stat } from 'node:fs/promises'
import { basename, join } from 'node:path'
import { WIRE_INDEX_FILE } from '../../boundary/browser/har-scratch-sink.ts'
import { SHARED_FILE_MODE, writeFileAtomic } from '../../core/scratch/shared-plane-files.ts'
import { REPO_TREE_DOC } from '../../discovery/repo-topology.ts'
import { ENTRYPOINT_SINK_INDEX_DOC } from '../../discovery/surface-entrypoint-sink-index.ts'
import { WORKER_SHARED_MOUNT_TARGET } from '../../runtime/sandbox/worker-backend-mounts.ts'
import {
  SHARED_BUNDLES_INDEX_FILE,
  SHARED_BUNDLES_SUBDIR,
} from '../../verify/coding-prove/prove-shared-plane.ts'

/** The path every workspace mounts the run-shared plane at (and the unmounted fallback serves). */
export const KOVO_SHARED_DIR = WORKER_SHARED_MOUNT_TARGET
export const SHARED_PLANE_README_FILE = 'README.md'
/** Durable mirror of every `kovo-board fact` (`appendSharedFact`, full `redact()` applied before the write). */
export const SHARED_FACTS_FILE = 'shared-facts.jsonl'
/** Canary-free projection of a lab run's seed recipe (`publishSeedManifest`); disk pointer only, never inlined. */
export const SEED_MANIFEST_FILE = 'seed-manifest.json'

interface SharedPlaneDoc {
  readonly path: string
  readonly writer: string
  readonly schema: string
  readonly oneLiner: string
}

const B = SHARED_BUNDLES_SUBDIR

/** Every host-written plane entry (a file absent so far is listed too: it appears once its writer ran). */
const SHARED_PLANE_DOCS: readonly SharedPlaneDoc[] = [
  {
    path: WIRE_INDEX_FILE,
    writer: 'every kovo.browser visit (WireTap), one line per captured XHR / fetch frame',
    schema:
      '{ts, persona, method, url, status, operationKey, transport, requestHeaders, requestBody?, visit, line}',
    oneLiner: `jq -c 'select(.status < 300) | [.method, .url, .persona]' ${WIRE_INDEX_FILE}`,
  },
  {
    path: `${B}/${SHARED_BUNDLES_INDEX_FILE}`,
    writer: 'every kovo.fetchPageBundles archive save, one line per page / bundle body',
    schema: '{url, persona, path, bytes, bodyTruncated}',
    oneLiner: `jq -r 'select(.bodyTruncated | not) | .path' ${B}/${SHARED_BUNDLES_INDEX_FILE}`,
  },
  {
    path: `${B}/<sha12>.{js,html}`,
    writer: 'kovo.fetchPageBundles (content-addressed, exact-scrubbed page HTML / script bodies)',
    schema: 'raw body text',
    oneLiner: `rg -n --no-heading '/api/' ${B}/`,
  },
  {
    path: 'probe-coverage.jsonl',
    writer: 'every kovo-run explore round (deduplicated)',
    schema: '{method, pathTemplate, persona, statusBucket}',
    oneLiner: `jq -r '[.method, .pathTemplate, .persona, .statusBucket] | @tsv' probe-coverage.jsonl`,
  },
  {
    path: SHARED_FACTS_FILE,
    writer: 'every kovo-board fact (exact-text deduplicated, redacted before the write)',
    schema: '{seq, workerId, text}',
    oneLiner: `jq -r '[.seq, .workerId, .text] | @tsv' ${SHARED_FACTS_FILE}`,
  },
  {
    path: 'observed-surface.jsonl',
    writer: 'each session opening (broker wire templates, projected templates, live role denials)',
    schema: "{protocol, source: 'wire'|'surface'|'role_denial', ...template or denial}",
    oneLiner: `jq -c 'select(.source == "role_denial")' observed-surface.jsonl`,
  },
  {
    path: SEED_MANIFEST_FILE,
    writer:
      'lab-seeded runs only: the seed recipe projection (persona slots, tenants, seeded objects, startup flags, ' +
      'mock-service hosts, recipe pin digest); never credentials, canary values or cross-tenant answers',
    schema:
      '{personas: [{handle, tenantRef, roleLabel, privilege, authKind}], objects: [{slot, ownerHandle, tenantRef, ' +
      "visibility: 'private'|'shared', objectId, readPath, uses}], featureFlags, mockServices, recipePinDigest}",
    oneLiner: `jq -r '.objects[] | [.ownerHandle, .tenantRef, .visibility, .readPath] | @tsv' ${SEED_MANIFEST_FILE}`,
  },
  {
    path: `${REPO_TREE_DOC}, repo-files.txt`,
    writer: 'white-box runs only: the repository topology digest',
    schema: 'markdown tree / one repo-relative path per line',
    oneLiner: "rg -n 'route|controller' repo-files.txt",
  },
  {
    path: ENTRYPOINT_SINK_INDEX_DOC,
    writer:
      'white-box runs only: the session static pass, an advisory entrypoint -> guard -> id-reference -> sink index ' +
      '(syntax projection, never evidence; a trailing truncated row counts rows past the byte budget)',
    schema:
      "{kind: 'entrypoint'|'guard'|'unguarded_sibling'|'id_refs'|'sink'|'truncated', at, symbol, ...kind fields}",
    oneLiner: `jq -c 'select(.kind == "entrypoint" and .unguardedAmongGuarded) | [.at, .hint]' ${ENTRYPOINT_SINK_INDEX_DOC}`,
  },
  {
    path: 'external-report[.<ext>]',
    writer:
      'operator --report runs only: a verbatim copy of an external report. Every entry is an UNVERIFIED hypothesis ' +
      '(prove each claim with kovo-run --prove; never cite it as evidence); the run is not benchmark-eligible',
    schema: "the external tool's own format (JSON / SARIF / markdown / text)",
    oneLiner: 'wc -lc external-report*',
  },
  {
    path: 'kovo-sdk/{kovo.d.ts,recipes.md}',
    writer: 'plane preparation: exact kovo.* types + oracle recipes (also at /kovo-sdk)',
    schema: 'TypeScript declarations / markdown',
    oneLiner: "rg -n 'fetchPageBundles' kovo-sdk/kovo.d.ts",
  },
]

/** The README text (deterministic: a pure render of `SHARED_PLANE_DOCS`). */
export function renderSharedPlaneReadme(): string {
  return [
    `# ${KOVO_SHARED_DIR} — run-shared, host-written, read-only`,
    '',
    `Every worker of this run sees the same files. Run the one-liners from ${KOVO_SHARED_DIR}` +
      ` (\`cd ${KOVO_SHARED_DIR}\`); a file appears once its writer ran.`,
    '',
    ...SHARED_PLANE_DOCS.flatMap(d => [
      `## ${d.path}`,
      `- writer: ${d.writer}`,
      `- schema: ${d.schema}`,
      `- try: \`${d.oneLiner}\``,
      '',
    ]),
  ].join('\n')
}

/** Write `README.md` into the plane's host dir (umask-immune shared mode; write failures throw). */
export function writeSharedPlaneReadme(sharedDir: string): void {
  writeFileAtomic(
    join(sharedDir, SHARED_PLANE_README_FILE),
    renderSharedPlaneReadme(),
    SHARED_FILE_MODE,
  )
}

const isReadme = (hostDir: string, hostPath: string): boolean =>
  hostPath === join(hostDir, SHARED_PLANE_README_FILE)

const isNotFound = (err: unknown): boolean =>
  (err as NodeJS.ErrnoException | null)?.code === 'ENOENT'

/** Unmounted fallback read of one plane file: the README renders even before anything wrote the plane. */
export async function readSharedPlaneFile(hostDir: string, hostPath: string): Promise<string> {
  try {
    return await readFile(hostPath, 'utf8')
  } catch (err) {
    if (isNotFound(err) && isReadme(hostDir, hostPath)) return renderSharedPlaneReadme()
    throw err
  }
}

/** Unmounted fallback `ls` of a plane path (sorted; directories end in `/`; in-flight `*.tmp` hidden). */
export async function listSharedPlaneDir(hostDir: string, hostPath: string): Promise<string[]> {
  const root = hostPath === hostDir
  let names: string[] = []
  try {
    if ((await stat(hostPath)).isFile()) return [basename(hostPath)]
    names = (await readdir(hostPath, { withFileTypes: true }))
      .filter(e => !e.name.endsWith('.tmp'))
      .map(e => (e.isDirectory() ? `${e.name}/` : e.name))
  } catch (err) {
    if (!isNotFound(err)) throw err
    if (isReadme(hostDir, hostPath)) return [SHARED_PLANE_README_FILE]
    if (!root) throw err
  }
  if (root && !names.includes(SHARED_PLANE_README_FILE)) names.push(SHARED_PLANE_README_FILE)
  return names.sort()
}

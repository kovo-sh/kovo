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
import { WORKER_SHARED_MOUNT_TARGET } from '../../runtime/sandbox/worker-backend-mounts.ts'
import {
  SHARED_BUNDLES_INDEX_FILE,
  SHARED_BUNDLES_SUBDIR,
} from '../../verify/coding-prove/prove-shared-plane.ts'

/** The path every workspace mounts the run-shared plane at (and the unmounted fallback serves). */
export const KOVO_SHARED_DIR = WORKER_SHARED_MOUNT_TARGET
export const SHARED_PLANE_README_FILE = 'README.md'
/** Subdirectory holding a copy of the projected `/surface/` JSON documents (`publishSurfaceToSharedPlane`). */
export const SHARED_SURFACE_SUBDIR = 'surface'

interface SharedPlaneDoc {
  readonly path: string
  readonly writer: string
  readonly schema: string
  readonly oneLiner: string
}

const B = SHARED_BUNDLES_SUBDIR
const S = SHARED_SURFACE_SUBDIR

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
    path: 'observed-surface.jsonl',
    writer: 'each session opening (broker wire templates, projected templates, live role denials)',
    schema: "{protocol, source: 'wire'|'surface'|'role_denial', ...template or denial}",
    oneLiner: `jq -c 'select(.source == "role_denial")' observed-surface.jsonl`,
  },
  {
    path: `${S}/*.json`,
    writer:
      'the run-start /surface/ projection (route-ir.json, role-denials.json, wire-templates.json, ...)',
    schema: "one JSON document per file, each with schema 'kovo-coding-surface/v1'",
    oneLiner: `jq -c '.records[]? | [.method, .pathTemplate, .sourceFile, .line]' ${S}/route-ir.json`,
  },
  {
    path: 'sink-hypotheses.jsonl, source-modules.jsonl',
    writer: 'the projected static layers, one record per line',
    schema:
      '{id, family, kind, file, line, operationKey, suggestedOracle, ...} / ranked source modules',
    oneLiner: `jq -c '[.family, .operationKey, .file, .line]' sink-hypotheses.jsonl`,
  },
  {
    path: `${REPO_TREE_DOC}, repo-files.txt`,
    writer: 'white-box runs only: the repository topology digest',
    schema: 'markdown tree / one repo-relative path per line',
    oneLiner: "rg -n 'route|controller' repo-files.txt",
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

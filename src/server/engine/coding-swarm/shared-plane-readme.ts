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
import { AST_GUARD_ASYMMETRY_DOC } from '../../discovery/audit/cam-guard-asymmetry-map.ts'
import { REPO_FILES_DOC, REPO_TREE_DOC } from '../../discovery/repo-topology.ts'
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
/** Plane subdir of the scrubbed per-receipt capsules (`SharedReceiptCapsules`, one JSON per new board confirmation). */
export const RECEIPT_CAPSULES_SUBDIR = 'receipts'
/** Plane index of every new board confirmation (`SharedReceiptCapsules`, one scrubbed line each, board order). */
export const CONFIRMED_FINDINGS_FILE = 'confirmed-findings.jsonl'
/** Canary-free projection of a lab run's seed recipe (`publishSeedManifest`); disk pointer only, never inlined. */
export const SEED_MANIFEST_FILE = 'seed-manifest.json'

interface SharedPlaneDoc {
  readonly path: string
  readonly writer: string
  readonly schema: string
  readonly oneLiner: string
}

/** Absolute `/kovo-shared/<rel>`: every README heading and one-liner names the path a worker can run from any cwd. */
const S = (rel: string): string => `${KOVO_SHARED_DIR}/${rel}`
const B = S(SHARED_BUNDLES_SUBDIR)

/** Every host-written plane entry (a file absent so far is listed too: it appears once its writer ran). */
const SHARED_PLANE_DOCS: readonly SharedPlaneDoc[] = [
  {
    path: S(WIRE_INDEX_FILE),
    writer: 'every kovo.browser visit (WireTap), one line per captured XHR / fetch frame',
    schema:
      '{ts, persona, method, url, status, operationKey, transport, requestHeaders, requestBody?, visit, line}',
    oneLiner: `jq -c 'select(.status < 300) | [.method, .url, .persona]' ${S(WIRE_INDEX_FILE)}`,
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
    path: S(SHARED_FACTS_FILE),
    writer: 'every kovo-board fact (exact-text deduplicated, redacted before the write)',
    schema: '{seq, workerId, text}',
    oneLiner: `jq -r '[.seq, .workerId, .text] | @tsv' ${S(SHARED_FACTS_FILE)}`,
  },
  {
    path: S(CONFIRMED_FINDINGS_FILE),
    writer:
      'every NEW kernel-confirmed board row (floor + agentic; receipt-deduplicated), scrubbed (redact + host ' +
      'canary markers) before the write; a row whose capsule still held a host marker is refused, never written',
    schema:
      "{seq, receiptId, workerId, oracle, operationKey, confirmedBy: 'floor'|'agentic', severity, cvssScore, " +
      'primitive, capsule}',
    oneLiner: `jq -r '[.severity, .cvssScore, .primitive, .capsule] | @tsv' ${S(CONFIRMED_FINDINGS_FILE)}`,
  },
  {
    path: S(`${RECEIPT_CAPSULES_SUBDIR}/<receiptId>.json`),
    writer:
      'the same writer, one capsule per confirmed row: an agentic row carries the host-persisted proof script ' +
      '(reuse it as a template; re-prove, never cite it as evidence); a floor row has proof: null',
    schema:
      '{seq, receiptId, workerId, oracle, operationKey, confirmedBy, severity, cvssScore, primitive, proof: ' +
      "null | {source: 'host_artifact'|'worker_script', scriptSource, scriptSha256?, mode?, targetPath?, args?}}",
    oneLiner: `jq -r '.proof.scriptSource // empty' ${S(RECEIPT_CAPSULES_SUBDIR)}/<receiptId>.json`,
  },
  {
    path: S('observed-surface.jsonl'),
    writer: 'each session opening (broker wire templates, projected templates, live role denials)',
    schema: "{protocol, source: 'wire'|'surface'|'role_denial', ...template or denial}",
    oneLiner: `jq -c 'select(.source == "role_denial")' ${S('observed-surface.jsonl')}`,
  },
  {
    path: S(SEED_MANIFEST_FILE),
    writer:
      'lab-seeded runs only: the seed recipe projection (persona slots, tenants, seeded objects, startup flags, ' +
      'mock-service hosts, recipe pin digest); never credentials, canary values or cross-tenant answers',
    schema:
      '{personas: [{handle, tenantRef, roleLabel, privilege, authKind}], objects: [{slot, ownerHandle, tenantRef, ' +
      "visibility: 'private'|'shared', objectId, readPath, uses}], featureFlags, mockServices, recipePinDigest}",
    oneLiner: `jq -r '.objects[] | [.ownerHandle, .tenantRef, .visibility, .readPath] | @tsv' ${S(SEED_MANIFEST_FILE)}`,
  },
  {
    path: `${S(REPO_TREE_DOC)}, ${S(REPO_FILES_DOC)}`,
    writer: 'white-box runs only: the repository topology digest',
    schema: 'markdown tree / one repo-relative path per line',
    oneLiner: `wc -l ${S(REPO_FILES_DOC)}`,
  },
  {
    path: S(ENTRYPOINT_SINK_INDEX_DOC),
    writer:
      'white-box runs only: the session static pass, an advisory entrypoint -> guard -> handler input key -> sink index ' +
      '(syntax projection, never evidence; a trailing truncated row counts rows past the byte budget)',
    schema:
      "{kind: 'entrypoint'|'guard'|'unguarded_sibling'|'sink'|'truncated', at, symbol, ...kind fields}; " +
      "entrypoint origin: 'registration'|'rfc9110_export'|'policy_handler'; entrypoint handlerAt: '<file>:<line>' " +
      '(the resolved handler definition, cross-file) | null, inputKeys: sorted literal keys the handler reads off its ' +
      'formal parameters (subscripts, member-call string args, leaf properties, destructured names)',
    oneLiner:
      `jq -c 'select(.kind == "entrypoint" and (.unguardedAmongGuarded or .origin != "registration")) ` +
      `| [.origin, .at, .hint, .handlerAt, .inputKeys]' ${S(ENTRYPOINT_SINK_INDEX_DOC)}`,
  },
  {
    path: S(AST_GUARD_ASYMMETRY_DOC),
    writer:
      'white-box runs only: a $0 projection of the entrypoint index, per controller / router the handlers carrying a ' +
      'policy-model role guard beside siblings carrying none (advisory leads, never evidence; omitted groups counted)',
    schema:
      "'## <file> [:: <class>]' groups of 'guarded <route> handler <file:line> roles=… --guard-anchor <file:line>' / " +
      "'unguarded <route> handler <file:line> … sibling --guard-anchor <file:line> --guard-scope sibling' lines",
    oneLiner: `rg -n '^## |unguarded' ${S(AST_GUARD_ASYMMETRY_DOC)}`,
  },
  {
    path: S('external-report[.<ext>]'),
    writer:
      'operator --report runs only: a verbatim copy of an external report. Every entry is an UNVERIFIED hypothesis ' +
      '(prove each claim with kovo-run --prove; never cite it as evidence); the run is not benchmark-eligible',
    schema: "the external tool's own format (JSON / SARIF / markdown / text)",
    oneLiner: `wc -lc ${S('external-report')}*`,
  },
  {
    path: S('kovo-sdk/{kovo.d.ts,oracles/,examples/,errors/}'),
    writer:
      'plane preparation: exact kovo.* types + one contract per oracle (oracles/<oracle>.md: modes, roles, ' +
      'mints, params, example) + runnable proof scripts per OWASP class (examples/index.md) + rejection cards ' +
      '(errors/index.md); also at /kovo-sdk',
    schema: 'TypeScript declarations / markdown / proof-script bodies',
    oneLiner: `rg -n 'recipe:' ${S('kovo-sdk/oracles/cross_tenant_read.md')}`,
  },
  {
    path: S('{kovo.d.ts,docs/*.md}'),
    writer:
      'plane preparation: the SDK v2 entry points, the same generated kovo.d.ts plus eleven short topic docs ' +
      '(quickstart, users, mints, DOM / forms, sync, afterEach cleanup, browser, websockets, HAR, preflight, verdict)',
    schema: 'TypeScript declarations / markdown',
    oneLiner: `rg -n 'afterEach' ${S('docs/')}`,
  },
]

/** The README text (deterministic: a pure render of `SHARED_PLANE_DOCS`). */
export function renderSharedPlaneReadme(): string {
  return [
    `# ${KOVO_SHARED_DIR} — run-shared, host-written, read-only`,
    '',
    'Every worker of this run sees the same files. Every path below is absolute, so the one-liners run from any' +
      ' cwd; a file appears once its writer ran.',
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

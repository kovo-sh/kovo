/**
 * SDK v2 topic docs (`layer: verify`): eleven short, deterministic Markdown pages materialized read-only at
 * `/kovo-shared/docs/*.md` beside `/kovo-shared/kovo.d.ts` (`seam-workspace.ts`). Each page is one topic a worker
 * reads with `cat` / `rg` instead of a `--docs` flag. This module only renders: the page text is `sdk-docs-pages.ts`,
 * the minimal scripts a page ends with are `prove-sdk-hints.ts`.
 */
import { renderV2MinimalSnippet } from './prove-sdk-hints.ts'
import { SDK_DOCS_PAGES, type ProveSdkDocFile, type ProveSdkDocPage } from './sdk-docs-pages.ts'

export type { ProveSdkDocFile }

/** The topic docs' directory under the run-shared plane (`/kovo-shared/docs`). */
export const PROVE_SDK_DOCS_DIRNAME = 'docs'

/** One topic doc: its file name under `/kovo-shared/docs/` and its rendered Markdown. */
export interface ProveSdkDoc {
  readonly file: ProveSdkDocFile
  readonly markdown: string
}

const renderPage = ({ title, lines, snippets }: ProveSdkDocPage): string =>
  [
    `# ${title}`,
    '',
    ...lines(),
    '',
    ...snippets.flatMap(id => [
      `## Minimal proof script (\`${id}\`)`,
      '',
      `\`\`\`ts\n${renderV2MinimalSnippet(id)}\`\`\``,
      '',
    ]),
  ].join('\n')

/** The eleven topic docs in file order (deterministic: a pure render of the host catalogs). */
export function renderProveSdkDocs(): readonly ProveSdkDoc[] {
  return SDK_DOCS_PAGES.map(p => ({ file: p.file, markdown: renderPage(p) }))
}

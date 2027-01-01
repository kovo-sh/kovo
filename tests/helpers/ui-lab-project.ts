/** What a browser test does so that the project it creates on the Projects page can start a run: a local lab, with source. */
import type { Page } from '@playwright/test'
import { mountSourceRepo } from './source-repo.ts'

/** In the open project form: the project is a local lab, whose sites are the only ones a run may scan. */
export async function chooseLocalLab(page: Page): Promise<void> {
  await page.getByRole('button', { name: /Advanced configuration/ }).click()
  await page.locator('select[name="environment"]').selectOption('local-lab')
}

/** Mount readable source for the project whose page is open. */
export function mountOpenProjectSource(dataDir: string, page: Page): void {
  const projectId = /\/projects\/([a-f0-9-]+)/.exec(page.url())?.[1]
  if (!projectId) throw new Error(`no project page is open: ${page.url()}`)
  mountSourceRepo(dataDir, projectId)
}

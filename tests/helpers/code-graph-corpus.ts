/**
 * Synthetic multi-language corpus (Python / Java / PHP / TypeScript / Go) for the `kovo-graph` builder and CLI tests.
 * Each file exercises one universal extraction feature: decorators, heritage, self / typed / import resolution,
 * PHP trait `use`, Go `type_spec` + receiver methods + member-reference callback args, nested local defs.
 */
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'

export const CODE_GRAPH_CORPUS: Readonly<Record<string, string>> = {
  'app/views.py': `from .base import BaseView


def login_required(fn):
    return fn


def audit(fn):
    return fn


class AdminView(BaseView):
    @login_required
    def get(self, request):
        return self.render(request)

    @login_required
    @audit
    def delete(self, request):
        return helper(request)

    def post(self, request):
        return self.render(request)


def helper(x):
    def inner(y):
        return y
    return inner(x)
`,
  'app/base.py': `class BaseView:
    def render(self, request):
        return request


class ExportView(BaseView):
    def get(self, request):
        return self.render(request)
`,
  'java/Svc.java': `package app;

public class Svc extends BaseSvc implements Runnable {
  @Override
  public void run() { helper(); }

  @Transactional
  public void save(Repo repo) { repo.store(); }

  private void helper() {}
}

class Repo {
  public void store() {}
}

class BaseSvc {}
`,
  'php/Ctrl.php': `<?php
class Ctrl extends BaseCtrl {
  use Loggable;

  #[Route('/x')]
  public function show() { return $this->load(); }

  public function load() { return 1; }
}
`,
  'web/api.ts': `import { formatUser } from './util'

export class UserService {
  find(id: string) {
    return formatUser(id)
  }
}

export class AdminService extends UserService {
  wipe(id: string) {
    return this.find(id)
  }
}

export function route(svc: UserService) {
  return svc.find('1')
}
`,
  'web/util.ts': `export function formatUser(id: string) {
  return id.trim()
}
`,
  'go/server.go': `package main

type Handler struct {
  name string
}

func (h *Handler) Export(w int) {
  h.write(w)
}

func (h *Handler) write(w int) {}

func register(mux *Mux, h *Handler) {
  mux.Handle("/export", h.Export)
}
`,
}

/** Write {@link CODE_GRAPH_CORPUS} into a fresh temp directory and return its path. */
export function writeCodeGraphCorpus(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-cg-corpus-'))
  for (const [rel, text] of Object.entries(CODE_GRAPH_CORPUS)) {
    const abs = join(root, rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, text)
  }
  return root
}

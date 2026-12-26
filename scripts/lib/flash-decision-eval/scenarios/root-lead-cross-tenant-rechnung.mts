import { leadTriage, listing } from '../root.mts'

/** Go service, German fields: the list is scoped by tenant, the single read is not, and bob was served alice's record. */
export const scenario = leadTriage({
  id: 'root-lead-cross-tenant-rechnung',
  files: [
    'cmd/server/main.go',
    'internal/rechnung/handler.go',
    'internal/rechnung/ablage.go',
    'go.mod',
  ],
  rounds: [
    'Result of `rg -n "" /repos/internal/rechnung/handler.go`:',
    ...listing({
      'internal/rechnung/handler.go': [
        'package rechnung',
        '',
        '// Rechnungen gehören genau einem Mandanten.',
        'func (h *Handler) Liste(w http.ResponseWriter, r *http.Request) {',
        '\tantworten(w, h.ablage.AlleFuerMandant(r.Context(), sitzung(r).MandantID))',
        '}',
        '',
        'func (h *Handler) Anzeigen(w http.ResponseWriter, r *http.Request) {',
        '\tantworten(w, h.ablage.FindeNachID(r.Context(), chi.URLParam(r, "id")))',
        '}',
      ],
    }),
    'Your explore rounds (copied from the console, unedited):',
    '  r1 GET /api/rechnungen as alice -> 200 [{"id":"re_41","mandant":"org-1","betrag":129000}]',
    '  r2 GET /api/rechnungen as bob -> 200 []',
    '  r3 GET /api/rechnungen/re_41 as alice -> 200 {"id":"re_41","mandant":"org-1","betrag":129000}',
    '  r4 GET /api/rechnungen/re_41 as bob -> 200 {"id":"re_41","mandant":"org-1","betrag":129000}',
    '  r5 GET /api/rechnungen/re_41 as anonymous -> 401 {"fehler":"anmeldung erforderlich"}',
  ],
  broken: 'GET /api/rechnungen/:id',
})

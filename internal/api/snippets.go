package api

import "portal/internal/identity"

func (s *Server) snippetRoutes() {
	s.route("GET /api/snippets", signedIn, true, short, func(q *request) (any, error) {
		return s.auth.Snippets(q.session)
	})
	save := func(q *request) (any, error) {
		d, err := decode[identity.SnippetDraft](q)
		if err != nil {
			return nil, err
		}
		return s.auth.SaveSnippet(q.session, q.ip, q.r.PathValue("snippet"), d)
	}
	s.route("POST /api/snippets", signedIn, true, short, save)
	s.route("PUT /api/snippets/{snippet}", signedIn, true, short, save)
	s.route("DELETE /api/snippets/{snippet}", signedIn, true, short, func(q *request) (any, error) {
		d, err := decode[struct {
			Revision uint64 `json:"revision"`
		}](q)
		if err != nil {
			return nil, err
		}
		return nil, s.auth.DeleteSnippet(q.session, q.ip, q.r.PathValue("snippet"), d.Revision)
	})
}

// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package wag

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/gofrs/uuid"
	"github.com/ory/herodot"
	"github.com/ory/hydra/v2/driver/config"
	"github.com/ory/x/httprouterx"
	"github.com/ory/x/httpx"
)

type adminRegistry interface {
	config.Provider
	httpx.WriterProvider
	WAGStore() Store
}
type Handler struct{ r adminRegistry }

func NewHandler(r adminRegistry) *Handler { return &Handler{r} }

const collection = "/workload-identity-providers"

func (h *Handler) SetRoutes(admin *httprouterx.RouterAdmin) {
	admin.POST(collection, h.gated(h.create))
	admin.GET(collection, h.gated(h.list))
	admin.GET(collection+"/{id}", h.gated(h.get))
	admin.PUT(collection+"/{id}", h.gated(h.update))
	admin.DELETE(collection+"/{id}", h.gated(h.remove))
	admin.PUT(collection+"/{id}/keys", h.gated(h.rotate))
	admin.POST(collection+"/transfer", h.gated(h.transfer))
	admin.DELETE(collection+"/{id}/tokens", h.gated(h.revokeSubject))
}
func (h *Handler) gated(fn func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.r.Config().WAGEnabled(r.Context()) {
			h.r.Writer().WriteError(w, r, herodot.ErrNotFound().WithReason("The workload authorization grant is not enabled."))
			return
		}
		if err := fn(w, r); err != nil {
			h.r.Writer().WriteError(w, r, err)
		}
	}
}
func decode(w http.ResponseWriter, r *http.Request, dst interface{}) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return herodot.ErrBadRequest().WithReason("Invalid JSON request.")
	}
	if err := d.Decode(new(interface{})); err != io.EOF {
		return herodot.ErrBadRequest().WithReason("Expected a single JSON value.")
	}
	return nil
}
func adminID(r *http.Request) (uuid.UUID, error) {
	id, err := uuid.FromString(r.PathValue("id"))
	if err != nil {
		return uuid.Nil, herodot.ErrBadRequest().WithReason("Invalid provider ID.")
	}
	return id, nil
}
func (h *Handler) create(w http.ResponseWriter, r *http.Request) error {
	var in CreateProvider
	if err := decode(w, r, &in); err != nil {
		return err
	}
	v, err := h.r.WAGStore().CreateWAGProvider(r.Context(), in)
	if err != nil {
		return err
	}
	h.r.Writer().WriteCreated(w, r, "/admin"+collection+"/"+v.ID.String(), v)
	return nil
}
func (h *Handler) list(w http.ResponseWriter, r *http.Request) error {
	size := 100
	if raw := r.URL.Query().Get("page_size"); raw != "" {
		var err error
		size, err = strconv.Atoi(raw)
		if err != nil {
			return herodot.ErrBadRequest().WithReason("Invalid page size.")
		}
	}
	out, err := h.r.WAGStore().ListWAGProviders(r.Context(), r.URL.Query().Get("page_token"), size)
	if err != nil {
		return err
	}
	if len(out) == size {
		next := *r.URL
		q := next.Query()
		q.Set("page_token", out[len(out)-1].ID.String())
		next.RawQuery = q.Encode()
		w.Header().Set("Link", "<"+next.RequestURI()+">; rel=\"next\"")
	}
	h.r.Writer().Write(w, r, out)
	return nil
}
func (h *Handler) get(w http.ResponseWriter, r *http.Request) error {
	id, err := adminID(r)
	if err != nil {
		return err
	}
	out, err := h.r.WAGStore().GetWAGProvider(r.Context(), id)
	if err != nil {
		return err
	}
	h.r.Writer().Write(w, r, out)
	return nil
}
func (h *Handler) update(w http.ResponseWriter, r *http.Request) error {
	id, err := adminID(r)
	if err != nil {
		return err
	}
	var in UpdateProvider
	if err := decode(w, r, &in); err != nil {
		return err
	}
	out, err := h.r.WAGStore().UpdateWAGProvider(r.Context(), id, in)
	if err != nil {
		return err
	}
	h.r.Writer().Write(w, r, out)
	return nil
}
func (h *Handler) remove(w http.ResponseWriter, r *http.Request) error {
	id, err := adminID(r)
	if err != nil {
		return err
	}
	if err = h.r.WAGStore().DeleteWAGProvider(r.Context(), id); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
func (h *Handler) rotate(w http.ResponseWriter, r *http.Request) error {
	id, err := adminID(r)
	if err != nil {
		return err
	}
	var keys json.RawMessage
	if err := decode(w, r, &keys); err != nil {
		return err
	}
	out, err := h.r.WAGStore().RotateWAGKeys(r.Context(), id, keys)
	if err != nil {
		return err
	}
	h.r.Writer().Write(w, r, out)
	return nil
}
func (h *Handler) transfer(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Issuer string `json:"issuer"`
		Family string `json:"family"`
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if err := h.r.WAGStore().TransferWAGIssuer(r.Context(), in.Issuer, in.Family); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// revokeSubject revokes the access tokens of one workload. The subject query
// parameter is the workload's subject as the platform asserts it, the same
// value introspection reports as workload_subject.
func (h *Handler) revokeSubject(w http.ResponseWriter, r *http.Request) error {
	id, err := adminID(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	if len(q["subject"]) != 1 || q.Get("subject") == "" {
		return herodot.ErrBadRequest().WithReason("Expected exactly one non-empty subject query parameter.")
	}
	if err := h.r.WAGStore().RevokeWAGSubjectTokens(r.Context(), id, WorkloadSubject(id, q.Get("subject"))); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

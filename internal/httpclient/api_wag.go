/*
Ory Hydra API

Documentation for all of Ory Hydra's APIs.

API version:
Contact: hi@ory.sh
*/

package openapi

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
)

type WorkloadIdentitySelector struct {
	Claim string `json:"claim"`
	Value string `json:"value"`
}

type WorkloadIdentityRule struct {
	Claim  string   `json:"claim"`
	Value  string   `json:"value"`
	Scopes []string `json:"scopes"`
}

type WorkloadIdentityTarget struct {
	Resource string                 `json:"resource"`
	Rules    []WorkloadIdentityRule `json:"rules"`
}

type CreateWorkloadIdentityProvider struct {
	Issuer   string                    `json:"issuer"`
	Selector *WorkloadIdentitySelector `json:"selector,omitempty"`
	Jwks     *JsonWebKeySet            `json:"jwks,omitempty"`
	Policy   []WorkloadIdentityTarget  `json:"policy"`
	Enabled  *bool                     `json:"enabled,omitempty"`
}

type UpdateWorkloadIdentityProvider struct {
	Policy  []WorkloadIdentityTarget `json:"policy"`
	Enabled *bool                    `json:"enabled,omitempty"`
}

type WorkloadIdentityProvider struct {
	Id            string                    `json:"id"`
	Issuer        string                    `json:"issuer"`
	Selector      *WorkloadIdentitySelector `json:"selector,omitempty"`
	Policy        []WorkloadIdentityTarget  `json:"policy"`
	Enabled       bool                      `json:"enabled"`
	Version       int64                     `json:"version"`
	Generation    int64                     `json:"generation"`
	IssuedAtFloor int64                     `json:"issued_at_floor"`
	KeyGeneration int64                     `json:"key_generation"`
}

type WorkloadIdentityIssuer struct {
	Issuer        string        `json:"issuer"`
	Jwks          JsonWebKeySet `json:"jwks"`
	KeyGeneration int64         `json:"key_generation"`
}

type TransferWorkloadIdentityIssuer struct {
	Issuer string `json:"issuer"`
	Family string `json:"family"`
}

type ApiCreateWorkloadIdentityProviderRequest struct {
	ctx        context.Context
	ApiService *OAuth2APIService
	body       *CreateWorkloadIdentityProvider
}

func (r ApiCreateWorkloadIdentityProviderRequest) CreateWorkloadIdentityProvider(body CreateWorkloadIdentityProvider) ApiCreateWorkloadIdentityProviderRequest {
	r.body = &body
	return r
}

func (r ApiCreateWorkloadIdentityProviderRequest) Execute() (*WorkloadIdentityProvider, *http.Response, error) {
	return r.ApiService.CreateWorkloadIdentityProviderExecute(r)
}

func (a *OAuth2APIService) CreateWorkloadIdentityProvider(ctx context.Context) ApiCreateWorkloadIdentityProviderRequest {
	return ApiCreateWorkloadIdentityProviderRequest{ctx: ctx, ApiService: a}
}

func (a *OAuth2APIService) CreateWorkloadIdentityProviderExecute(r ApiCreateWorkloadIdentityProviderRequest) (*WorkloadIdentityProvider, *http.Response, error) {
	var out WorkloadIdentityProvider
	if r.body == nil {
		return nil, nil, reportError("body is required and must be specified")
	}
	resp, err := a.execWAGJSON(r.ctx, http.MethodPost, "/admin/workload-identity-providers", nil, r.body, &out)
	if err != nil {
		return nil, resp, err
	}
	return &out, resp, nil
}

type ApiListWorkloadIdentityProvidersRequest struct {
	ctx        context.Context
	ApiService *OAuth2APIService
	pageSize   *int64
	pageToken  *string
}

func (r ApiListWorkloadIdentityProvidersRequest) PageSize(pageSize int64) ApiListWorkloadIdentityProvidersRequest {
	r.pageSize = &pageSize
	return r
}

func (r ApiListWorkloadIdentityProvidersRequest) PageToken(pageToken string) ApiListWorkloadIdentityProvidersRequest {
	r.pageToken = &pageToken
	return r
}

func (r ApiListWorkloadIdentityProvidersRequest) Execute() ([]WorkloadIdentityProvider, *http.Response, error) {
	return r.ApiService.ListWorkloadIdentityProvidersExecute(r)
}

func (a *OAuth2APIService) ListWorkloadIdentityProviders(ctx context.Context) ApiListWorkloadIdentityProvidersRequest {
	return ApiListWorkloadIdentityProvidersRequest{ctx: ctx, ApiService: a}
}

func (a *OAuth2APIService) ListWorkloadIdentityProvidersExecute(r ApiListWorkloadIdentityProvidersRequest) ([]WorkloadIdentityProvider, *http.Response, error) {
	q := url.Values{}
	if r.pageSize != nil {
		parameterAddToHeaderOrQuery(q, "page_size", r.pageSize, "form", "")
	}
	if r.pageToken != nil {
		parameterAddToHeaderOrQuery(q, "page_token", r.pageToken, "form", "")
	}
	var out []WorkloadIdentityProvider
	resp, err := a.execWAGJSON(r.ctx, http.MethodGet, "/admin/workload-identity-providers", q, nil, &out)
	return out, resp, err
}

type ApiGetWorkloadIdentityProviderRequest struct {
	ctx        context.Context
	ApiService *OAuth2APIService
	id         string
}

func (r ApiGetWorkloadIdentityProviderRequest) Execute() (*WorkloadIdentityProvider, *http.Response, error) {
	return r.ApiService.GetWorkloadIdentityProviderExecute(r)
}

func (a *OAuth2APIService) GetWorkloadIdentityProvider(ctx context.Context, id string) ApiGetWorkloadIdentityProviderRequest {
	return ApiGetWorkloadIdentityProviderRequest{ctx: ctx, ApiService: a, id: id}
}

func (a *OAuth2APIService) GetWorkloadIdentityProviderExecute(r ApiGetWorkloadIdentityProviderRequest) (*WorkloadIdentityProvider, *http.Response, error) {
	var out WorkloadIdentityProvider
	path := strings.ReplaceAll("/admin/workload-identity-providers/{id}", "{id}", url.PathEscape(parameterValueToString(r.id, "id")))
	resp, err := a.execWAGJSON(r.ctx, http.MethodGet, path, nil, nil, &out)
	if err != nil {
		return nil, resp, err
	}
	return &out, resp, nil
}

type ApiUpdateWorkloadIdentityProviderRequest struct {
	ctx        context.Context
	ApiService *OAuth2APIService
	id         string
	body       *UpdateWorkloadIdentityProvider
}

func (r ApiUpdateWorkloadIdentityProviderRequest) UpdateWorkloadIdentityProvider(body UpdateWorkloadIdentityProvider) ApiUpdateWorkloadIdentityProviderRequest {
	r.body = &body
	return r
}

func (r ApiUpdateWorkloadIdentityProviderRequest) Execute() (*WorkloadIdentityProvider, *http.Response, error) {
	return r.ApiService.UpdateWorkloadIdentityProviderExecute(r)
}

func (a *OAuth2APIService) UpdateWorkloadIdentityProvider(ctx context.Context, id string) ApiUpdateWorkloadIdentityProviderRequest {
	return ApiUpdateWorkloadIdentityProviderRequest{ctx: ctx, ApiService: a, id: id}
}

func (a *OAuth2APIService) UpdateWorkloadIdentityProviderExecute(r ApiUpdateWorkloadIdentityProviderRequest) (*WorkloadIdentityProvider, *http.Response, error) {
	if r.body == nil {
		return nil, nil, reportError("body is required and must be specified")
	}
	var out WorkloadIdentityProvider
	path := strings.ReplaceAll("/admin/workload-identity-providers/{id}", "{id}", url.PathEscape(parameterValueToString(r.id, "id")))
	resp, err := a.execWAGJSON(r.ctx, http.MethodPut, path, nil, r.body, &out)
	if err != nil {
		return nil, resp, err
	}
	return &out, resp, nil
}

type ApiDeleteWorkloadIdentityProviderRequest struct {
	ctx        context.Context
	ApiService *OAuth2APIService
	id         string
}

func (r ApiDeleteWorkloadIdentityProviderRequest) Execute() (*http.Response, error) {
	return r.ApiService.DeleteWorkloadIdentityProviderExecute(r)
}

func (a *OAuth2APIService) DeleteWorkloadIdentityProvider(ctx context.Context, id string) ApiDeleteWorkloadIdentityProviderRequest {
	return ApiDeleteWorkloadIdentityProviderRequest{ctx: ctx, ApiService: a, id: id}
}

func (a *OAuth2APIService) DeleteWorkloadIdentityProviderExecute(r ApiDeleteWorkloadIdentityProviderRequest) (*http.Response, error) {
	path := strings.ReplaceAll("/admin/workload-identity-providers/{id}", "{id}", url.PathEscape(parameterValueToString(r.id, "id")))
	return a.execWAGJSON(r.ctx, http.MethodDelete, path, nil, nil, nil)
}

type ApiRevokeWorkloadIdentityProviderSubjectTokensRequest struct {
	ctx        context.Context
	ApiService *OAuth2APIService
	id         string
	subject    *string
}

// Subject is the workload subject (the assertion's sub claim).
func (r ApiRevokeWorkloadIdentityProviderSubjectTokensRequest) Subject(subject string) ApiRevokeWorkloadIdentityProviderSubjectTokensRequest {
	r.subject = &subject
	return r
}

func (r ApiRevokeWorkloadIdentityProviderSubjectTokensRequest) Execute() (*http.Response, error) {
	return r.ApiService.RevokeWorkloadIdentityProviderSubjectTokensExecute(r)
}

// RevokeWorkloadIdentityProviderSubjectTokens revokes every access token one workload holds under a registration.
func (a *OAuth2APIService) RevokeWorkloadIdentityProviderSubjectTokens(ctx context.Context, id string) ApiRevokeWorkloadIdentityProviderSubjectTokensRequest {
	return ApiRevokeWorkloadIdentityProviderSubjectTokensRequest{ctx: ctx, ApiService: a, id: id}
}

func (a *OAuth2APIService) RevokeWorkloadIdentityProviderSubjectTokensExecute(r ApiRevokeWorkloadIdentityProviderSubjectTokensRequest) (*http.Response, error) {
	if r.subject == nil {
		return nil, reportError("subject is required and must be specified")
	}
	path := strings.ReplaceAll("/admin/workload-identity-providers/{id}/tokens", "{id}", url.PathEscape(parameterValueToString(r.id, "id")))
	return a.execWAGJSON(r.ctx, http.MethodDelete, path, url.Values{"subject": {*r.subject}}, nil, nil)
}

type ApiRotateWorkloadIdentityProviderKeysRequest struct {
	ctx        context.Context
	ApiService *OAuth2APIService
	id         string
	body       *JsonWebKeySet
}

func (r ApiRotateWorkloadIdentityProviderKeysRequest) JsonWebKeySet(body JsonWebKeySet) ApiRotateWorkloadIdentityProviderKeysRequest {
	r.body = &body
	return r
}

func (r ApiRotateWorkloadIdentityProviderKeysRequest) Execute() (*WorkloadIdentityIssuer, *http.Response, error) {
	return r.ApiService.RotateWorkloadIdentityProviderKeysExecute(r)
}

func (a *OAuth2APIService) RotateWorkloadIdentityProviderKeys(ctx context.Context, id string) ApiRotateWorkloadIdentityProviderKeysRequest {
	return ApiRotateWorkloadIdentityProviderKeysRequest{ctx: ctx, ApiService: a, id: id}
}

func (a *OAuth2APIService) RotateWorkloadIdentityProviderKeysExecute(r ApiRotateWorkloadIdentityProviderKeysRequest) (*WorkloadIdentityIssuer, *http.Response, error) {
	if r.body == nil {
		return nil, nil, reportError("body is required and must be specified")
	}
	var out WorkloadIdentityIssuer
	path := strings.ReplaceAll("/admin/workload-identity-providers/{id}/keys", "{id}", url.PathEscape(parameterValueToString(r.id, "id")))
	resp, err := a.execWAGJSON(r.ctx, http.MethodPut, path, nil, r.body, &out)
	if err != nil {
		return nil, resp, err
	}
	return &out, resp, nil
}

type ApiTransferWorkloadIdentityIssuerRequest struct {
	ctx        context.Context
	ApiService *OAuth2APIService
	body       *TransferWorkloadIdentityIssuer
}

func (r ApiTransferWorkloadIdentityIssuerRequest) TransferWorkloadIdentityIssuer(body TransferWorkloadIdentityIssuer) ApiTransferWorkloadIdentityIssuerRequest {
	r.body = &body
	return r
}

func (r ApiTransferWorkloadIdentityIssuerRequest) Execute() (*http.Response, error) {
	return r.ApiService.TransferWorkloadIdentityIssuerExecute(r)
}

func (a *OAuth2APIService) TransferWorkloadIdentityIssuer(ctx context.Context) ApiTransferWorkloadIdentityIssuerRequest {
	return ApiTransferWorkloadIdentityIssuerRequest{ctx: ctx, ApiService: a}
}

func (a *OAuth2APIService) TransferWorkloadIdentityIssuerExecute(r ApiTransferWorkloadIdentityIssuerRequest) (*http.Response, error) {
	if r.body == nil {
		return nil, reportError("body is required and must be specified")
	}
	return a.execWAGJSON(r.ctx, http.MethodPost, "/admin/workload-identity-providers/transfer", nil, r.body, nil)
}

func (a *OAuth2APIService) execWAGJSON(ctx context.Context, method, relPath string, query url.Values, body interface{}, out interface{}) (*http.Response, error) {
	basePath, err := a.client.cfg.ServerURLWithContext(ctx, "OAuth2APIService")
	if err != nil {
		return nil, &GenericOpenAPIError{error: err.Error()}
	}
	headerParams := map[string]string{"Accept": "application/json"}
	if body != nil {
		headerParams["Content-Type"] = "application/json"
	}
	if query == nil {
		query = url.Values{}
	}
	req, err := a.client.prepareRequest(ctx, basePath+relPath, method, body, headerParams, query, url.Values{}, nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.client.callAPI(req)
	if err != nil || resp == nil {
		return resp, err
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewBuffer(raw))
	if err != nil {
		return resp, err
	}
	if resp.StatusCode >= 300 {
		newErr := &GenericOpenAPIError{body: raw, error: resp.Status}
		var v GenericError
		if err := a.client.decode(&v, raw, resp.Header.Get("Content-Type")); err == nil {
			newErr.error = formatErrorMessage(resp.Status, &v)
			newErr.model = v
		}
		return resp, newErr
	}
	if out != nil {
		if err := a.client.decode(out, raw, resp.Header.Get("Content-Type")); err != nil {
			return resp, &GenericOpenAPIError{body: raw, error: err.Error()}
		}
	}
	return resp, nil
}

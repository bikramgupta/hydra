// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gofrs/uuid"
	"github.com/ory/hydra/v2/driver/config"
	"github.com/ory/hydra/v2/fosite"
	foauth2 "github.com/ory/hydra/v2/fosite/handler/oauth2"
	"github.com/ory/hydra/v2/oauth2/wag"
	"github.com/ory/x/errorsx"
	"github.com/ory/x/sqlcon"
)

var _ fosite.AssertionProfileHandler = (*WAGGrantHandler)(nil)

type WAGGrantHandler struct {
	Config       config.Provider
	Store        func() wag.Store
	AccessTokens foauth2.AccessTokenStorageProvider
	Strategy     foauth2.AccessTokenStrategyProvider
}

// WAGAssertionGrantFactory constructs the Workload Authorization Grant profile
// handler when the backing storage provides wag.Store.
func WAGAssertionGrantFactory(cfg fosite.Configurator, storage fosite.Storage, strategy interface{}) interface{} {
	cfgProv, ok1 := cfg.(config.Provider)
	var storeFn func() wag.Store
	if wp, ok := storage.(interface{ WAGStore() wag.Store }); ok {
		storeFn = wp.WAGStore
	} else if ws, ok := storage.(wag.Store); ok {
		storeFn = func() wag.Store { return ws }
	}
	atStore, ok3 := storage.(foauth2.AccessTokenStorageProvider)
	atStrat, ok4 := strategy.(foauth2.AccessTokenStrategyProvider)
	if !ok1 || storeFn == nil || !ok3 || !ok4 {
		return nil
	}
	return &WAGGrantHandler{
		Config:       cfgProv,
		Store:        storeFn,
		AccessTokens: atStore,
		Strategy:     atStrat,
	}
}

func (h *WAGGrantHandler) now() time.Time {
	if cp, ok := h.Store().(interface{ WAGNow() time.Time }); ok {
		return cp.WAGNow().UTC()
	}
	return time.Now().UTC()
}

func (h *WAGGrantHandler) withErrorURI(ctx context.Context, rfcErr *fosite.RFC6749Error) error {
	if uri := h.Config.Config().WAGErrorURI(ctx); uri != "" {
		rfcErr = rfcErr.WithURI(uri)
	}
	return errorsx.WithStack(rfcErr)
}

func (h *WAGGrantHandler) DecorateAssertionError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	uri := h.Config.Config().WAGErrorURI(ctx)
	if uri == "" {
		return err
	}
	rfcErr := fosite.ErrorToRFC6749Error(err)
	if rfcErr == nil {
		return err
	}
	return errorsx.WithStack(rfcErr.WithURI(uri))
}

func (h *WAGGrantHandler) mapWAGError(ctx context.Context, err error, debug string) error {
	switch {
	case errors.Is(err, wag.ErrTarget):
		return h.withErrorURI(ctx, fosite.ErrInvalidTarget.
			WithHint("Check that a single registered resource parameter is provided and permitted by policy.").
			WithDebug(debug))
	case errors.Is(err, wag.ErrScope):
		return h.withErrorURI(ctx, fosite.ErrInvalidScope.
			WithHint("Check that the requested scopes are valid and permitted for the target resource.").
			WithDebug(debug))
	case errors.Is(err, wag.ErrRequest):
		return h.withErrorURI(ctx, fosite.ErrInvalidRequest.
			WithHint("Check the token request parameters for duplicate or conflicting fields.").
			WithDebug(debug))
	default:
		return h.withErrorURI(ctx, fosite.ErrInvalidGrant.
			WithHint("Check the workload assertion and the configured trust relationship.").
			WithDebug(debug))
	}
}

func (h *WAGGrantHandler) CanHandleTokenEndpointRequest(ctx context.Context, requester fosite.AccessRequester) bool {
	if !h.Config.Config().WAGEnabled(ctx) {
		return false
	}
	if !requester.GetGrantTypes().ExactOne(wag.GrantType) {
		return false
	}
	assertions := requester.GetRequestForm()["assertion"]
	return slices.ContainsFunc(assertions, wag.MatchesAssertionHeader)
}

func (h *WAGGrantHandler) CanSkipClientAuth(context.Context, fosite.AccessRequester) bool {
	return true
}

func (h *WAGGrantHandler) HandleTokenEndpointRequest(ctx context.Context, _ fosite.AccessRequester) error {
	return errorsx.WithStack(fosite.ErrUnknownRequest)
}

func (h *WAGGrantHandler) HandleAssertionProfile(ctx context.Context, requester fosite.AccessRequester, presenter fosite.Client) error {
	presenterID := ""
	if presenter != nil {
		if !presenter.GetGrantTypes().Has(wag.GrantType) {
			return h.withErrorURI(ctx, fosite.ErrUnauthorizedClient.
				WithHint("The authenticated presenter client is not authorized to use this grant type."))
		}
		presenterID = presenter.GetID()
	}

	form := requester.GetRequestForm()
	assertions := form["assertion"]
	if len(assertions) != 1 {
		return h.mapWAGError(ctx, wag.ErrRequest, "expected exactly one assertion parameter")
	}

	parsed, err := wag.ParseAssertion(assertions[0])
	if err != nil {
		return h.mapWAGError(ctx, err, "workload assertion failed syntactic or header validation")
	}

	cfg := h.Config.Config()
	now := h.now()

	store := h.Store()
	issuer, err := store.GetWAGIssuer(ctx, parsed.IssuerHint)
	if err != nil {
		if errors.Is(err, sqlcon.ErrNoRows()) {
			return h.mapWAGError(ctx, wag.ErrAssertion, "workload issuer is not registered")
		}
		return h.withErrorURI(ctx, fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	verified, err := parsed.Verify(
		issuer,
		cfg.IssuerURL(ctx).String(),
		now,
		cfg.WAGMaxAssertionLifespan(ctx),
		cfg.WAGClockSkew(ctx),
	)
	if err != nil {
		return h.mapWAGError(ctx, err, "workload assertion cryptographic or claim verification failed")
	}

	provider, err := store.MatchWAGProvider(ctx, verified.Issuer, verified.Claims)
	if err != nil {
		if errors.Is(err, sqlcon.ErrNoRows()) {
			return h.mapWAGError(ctx, wag.ErrAssertion, "no active workload identity provider matched assertion")
		}
		return h.withErrorURI(ctx, fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	// The signature was checked against the keys from the issuer read above.
	// Bind issuance to that key generation: if the provider row was read after
	// a rotation, the keys used no longer match it, and the commit-time check
	// below compares against the generation that actually verified the JWS.
	if provider.KeyGeneration != issuer.KeyGeneration {
		return h.mapWAGError(ctx, wag.ErrAssertion, "workload issuer keys rotated during verification")
	}

	target, scopes, err := verified.Authorize(provider, form)
	if err != nil {
		return h.mapWAGError(ctx, err, "workload policy or narrowing authorization failed")
	}

	deadline, err := wag.TokenDeadline(now, verified.Expiry, cfg.WAGAccessTokenTTL(ctx))
	if err != nil {
		return h.mapWAGError(ctx, err, "insufficient remaining assertion lifetime")
	}

	used, err := store.IsWAGAssertionUsed(ctx, provider.Issuer, provider.Selector, verified.ID)
	if err != nil {
		return h.withErrorURI(ctx, fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}
	if used {
		return h.mapWAGError(ctx, wag.ErrReplay, "workload assertion jti has already been consumed")
	}

	sess, ok := requester.GetSession().(*Session)
	if !ok || sess == nil {
		return h.withErrorURI(ctx, fosite.ErrServerError.WithDebug("expected *oauth2.Session on workload access request"))
	}

	issuance := &WorkloadIssuance{
		Issuer:              provider.Issuer,
		Version:             provider.Version,
		KeyGeneration:       issuer.KeyGeneration,
		AssertionID:         verified.ID,
		AssertionExpiryUnix: verified.Expiry.UTC().Unix(),
		DeadlineUnix:        deadline.UTC().Unix(),
	}
	if provider.Selector != nil {
		issuance.HasSelector = true
		issuance.SelectorClaim = provider.Selector.Claim
		issuance.SelectorValue = provider.Selector.Value
	}

	sess.SetSubject(wag.WorkloadSubject(provider.ID, verified.Subject))
	sess.SetExpiresAt(fosite.AccessToken, deadline)
	sess.ClientID = ""
	sess.Workload = &WorkloadSession{
		ProviderID:      provider.ID.String(),
		Generation:      provider.Generation,
		WorkloadSubject: verified.Subject,
		PresenterID:     presenterID,
		Issuance:        issuance,
	}

	if ar, ok := requester.(*fosite.AccessRequest); ok {
		ar.Client = &WorkloadClient{}
		// SQL backends store requested_at in whole seconds and MySQL rounds, so
		// truncate here to keep JWT iat/nbf, introspection and the stored row equal.
		ar.RequestedAt = now.Truncate(time.Second)
		ar.HandledGrantType = fosite.Arguments{wag.GrantType}
	}
	requester.SetRequestedAudience(fosite.Arguments{target})
	requester.GrantAudience(target)
	for _, scope := range scopes {
		requester.GrantScope(scope)
	}

	return nil
}

func (h *WAGGrantHandler) PopulateTokenEndpointResponse(ctx context.Context, requester fosite.AccessRequester, responder fosite.AccessResponder) error {
	sess, ok := requester.GetSession().(*Session)
	if !ok || sess == nil || sess.Workload == nil || sess.Workload.Issuance == nil {
		return errorsx.WithStack(fosite.ErrUnknownRequest)
	}

	issuance := sess.Workload.Issuance
	providerID, err := uuid.FromString(sess.Workload.ProviderID)
	if err != nil {
		return h.withErrorURI(ctx, fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	store := h.Store()
	locked, err := store.LockWAGProviderForIssuance(ctx, providerID)
	if err != nil {
		if errors.Is(err, sqlcon.ErrNoRows()) {
			return h.mapWAGError(ctx, wag.ErrAssertion, "workload provider deleted before issuance commit")
		}
		if errors.Is(sqlcon.HandleError(err), sqlcon.ErrConcurrentUpdate()) {
			return err
		}
		return h.withErrorURI(ctx, fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	if !locked.Enabled ||
		locked.Version != issuance.Version ||
		locked.Generation != sess.Workload.Generation ||
		locked.KeyGeneration != issuance.KeyGeneration {
		return h.mapWAGError(ctx, wag.ErrAssertion, "workload provider registration or issuer keys changed before issuance commit")
	}

	now := h.now()
	deadline := time.Unix(issuance.DeadlineUnix, 0).UTC()
	remaining := deadline.Sub(now)
	if remaining < time.Second {
		return h.mapWAGError(ctx, wag.ErrAssertion, "remaining token lifetime fell below one second before commit")
	}

	var selector *wag.Selector
	if issuance.HasSelector {
		selector = &wag.Selector{Claim: issuance.SelectorClaim, Value: issuance.SelectorValue}
	}
	tombstoneExpiry := time.Unix(issuance.AssertionExpiryUnix, 0).UTC().Add(h.Config.Config().WAGClockSkew(ctx))
	if err := store.ConsumeWAGAssertion(ctx, issuance.Issuer, selector, issuance.AssertionID, tombstoneExpiry); err != nil {
		if errors.Is(err, wag.ErrReplay) {
			return h.mapWAGError(ctx, wag.ErrReplay, "workload assertion jti consumed concurrently")
		}
		if errors.Is(sqlcon.HandleError(err), sqlcon.ErrConcurrentUpdate()) {
			return err
		}
		return h.withErrorURI(ctx, fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	token, signature, err := h.Strategy.AccessTokenStrategy().GenerateAccessToken(ctx, requester)
	if err != nil {
		return h.DecorateAssertionError(ctx, err)
	}

	if err := h.AccessTokens.AccessTokenStorage().CreateAccessTokenSession(ctx, signature, requester.Sanitize([]string{})); err != nil {
		if errors.Is(sqlcon.HandleError(err), sqlcon.ErrConcurrentUpdate()) {
			return err
		}
		return h.DecorateAssertionError(ctx, err)
	}

	responder.SetAccessToken(token)
	responder.SetTokenType(fosite.BearerAccessToken)
	responder.SetExpiresIn(remaining)
	responder.SetScopes(requester.GetGrantedScopes())
	return nil
}

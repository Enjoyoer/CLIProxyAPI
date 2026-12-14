package auth

import "time"

// Devin's weekly quota can block Lightning and third-party models while
// ordinary SWE-2 still completes. Do not infer an exemption for other tiers.
func isDevinQuotaExemptModel(auth *Auth, model string) bool {
	if auth == nil || executorKeyFromAuth(auth) != "devin" {
		return false
	}
	switch canonicalModelLookupKey(model) {
	case "swe-2", "devin/swe-2":
		return true
	default:
		return false
	}
}

// An unwrapped SWE-2 quota refusal is model-scoped, even when its message
// looks the same as a legacy credential-wide refusal from another model.
func isLegacyDevinCredentialQuota(auth *Auth, model, message string) bool {
	return !isDevinQuotaExemptModel(auth, model) && isDevinQuotaExhaustionMessage(message)
}

// authForModelQuota removes only the credential quota layer from the read-only
// routing snapshot for an exempt model. Independent model state, rejected
// tokens, credential retry gates and forced cooldowns still apply.
func authForModelQuota(auth *Auth, model string, now time.Time) *Auth {
	if !isDevinQuotaExemptModel(auth, model) || !auth.Quota.Exceeded || auth.Quota.Reason != credentialQuotaErrorCode || hasUnauthorizedAuthFailure(auth) {
		return auth
	}
	view := *auth
	view.Quota = QuotaState{}
	if !auth.NextRetryAfter.After(auth.Quota.NextRecoverAt) && !auth.nonQuotaCooldownUntil.After(now) && !auth.forceCooldownUntil.After(now) {
		view.NextRetryAfter = time.Time{}
		view.Unavailable = false
	}
	modelKey := canonicalModelLookupKey(model)
	var states map[string]*ModelState
	for key, state := range auth.ModelStates {
		if state == nil || state.Status == StatusDisabled || modelStateLookupKey(auth, key) != modelKey ||
			(!state.credentialQuotaPropagated && state.Quota.Reason != credentialQuotaErrorCode) {
			continue
		}
		if states == nil {
			states = make(map[string]*ModelState, len(auth.ModelStates))
			for key, state := range auth.ModelStates {
				states[key] = state
			}
		}
		states[key] = state.credentialQuotaShadow
	}
	if states != nil {
		view.ModelStates = states
	}
	return &view
}

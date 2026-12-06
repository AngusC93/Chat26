package config

import (
	"fmt"
	"slices"
)

// CheckAuthStrength checks an ID token's claims against what sign-in
// requires (ISM-0974, 1173, 1504): with acr set, the token's acr must be one
// of them; with amr set, its amr must name every one (e.g. "mfa", or "pwd"
// and "otp"). Both empty: nothing is required. The identity provider decides
// how a user signs in; this makes sure the server only accepts a sign-in
// that it says was strong enough.
func CheckAuthStrength(claims map[string]any, acr, amr []string) error {
	if len(acr) > 0 {
		got, _ := claims["acr"].(string)
		if !slices.Contains(acr, got) {
			return fmt.Errorf("authentication context %q is not one of %v", got, acr)
		}
	}
	if len(amr) > 0 {
		var got []string
		if l, ok := claims["amr"].([]any); ok {
			for _, v := range l {
				if s, ok := v.(string); ok {
					got = append(got, s)
				}
			}
		}
		for _, m := range amr {
			if !slices.Contains(got, m) {
				return fmt.Errorf("authentication methods %v do not include %q", got, m)
			}
		}
	}
	return nil
}

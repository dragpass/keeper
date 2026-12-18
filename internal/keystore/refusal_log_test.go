package keystore

import (
	"context"
	"testing"

	"github.com/dragpass/keeper/internal/keystore/proto"
)

// D5: a composed route refused because its caller left logs the refusal's
// code and reason, as the dispatch gate does.
func TestComposedRouteCallerGoneLogLineCarriesTheCode(t *testing.T) {
	noStep := func(run func([]byte) proto.BaseResponse) (proto.BaseResponse, error) {
		t.Error("a composed route ran a step for a caller that had left")
		return proto.BaseResponse{}, nil
	}
	entries := map[string]func(a *App, ctx context.Context) (proto.BaseResponse, error){
		"HandleAppSteps": func(a *App, ctx context.Context) (proto.BaseResponse, error) {
			return a.HandleAppSteps(ctx, "session", "", noStep)
		},
		"HandleAppFencedSteps": func(a *App, ctx context.Context) (proto.BaseResponse, error) {
			return a.HandleAppFencedSteps(ctx, "session", "", "", noStep)
		},
	}
	for name, entry := range entries {
		l := newLeftApp(t)
		if _, err := entry(l.app, leftContext()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		const want = "composed request refused before its first step: caller left code=internal_error reason=caller_gone"
		if !l.logs.Contains(want) {
			t.Errorf("%s: refusal line lacks its code: %q", name, l.logs.Messages())
		}
	}
}

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/distribution/distribution/v3/console/session"
	"github.com/distribution/distribution/v3/console/store"
)

const (
	testPassword = "Example!Password42" // of createTestUser
	linkURL      = "https://console.test/api/auth/oidc/link"
)

func passwordSession(t *testing.T, h *Handler, username string) *http.Cookie {
	t.Helper()
	_, token, err := h.sessions.Login(context.Background(), username, testPassword, "test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: CookieName, Value: token}
}

func alive(h *Handler, cookie *http.Cookie) bool {
	return do(h, "GET", "https://console.test/api/auth/me", cookie).StatusCode == http.StatusOK
}

func TestNothingWorksBeforeAForcedPasswordChange(t *testing.T) {
	h, s := securityHandler(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	u := &store.ConsoleUser{Username: "first", Role: store.RoleAdmin, PasswordHash: string(hash), MustChangePassword: true}
	if err := s.CreateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	cookie := passwordSession(t, h, "first")
	var pending []string
	for _, spec := range h.routeSpecs {
		if spec.Public {
			continue
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(cookie)
		called := false
		h.authorize(spec, func(http.ResponseWriter, *http.Request) { called = true })(w, r)
		if called {
			pending = append(pending, spec.Pattern)
		} else if w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", spec.Pattern, w.Code)
		}
	}
	slices.Sort(pending)
	if want := []string{"GET /api/auth/me", "POST /api/auth/logout", "POST /api/users/me/password"}; !slices.Equal(pending, want) {
		t.Fatalf("open routes: %v", pending)
	}
	if res := doWith(h, "POST", "/api/users/me/password", `{"current":"`+testPassword+`","new":"Another!Password42"}`, cookie); res.StatusCode != http.StatusOK {
		t.Fatalf("change = %d", res.StatusCode)
	}
	if res := do(h, "GET", "/api/users", cookie); res.StatusCode != http.StatusOK {
		t.Fatalf("after the change: %d", res.StatusCode)
	}
}

func TestStalePasswordChangeIsRefused(t *testing.T) {
	_, s := securityHandler(t)
	ctx := context.Background()
	u := createTestUser(t, s, "eve", store.RoleDeveloper)
	if err := s.UpdateUserPassword(ctx, u.ID, "first", u.PasswordHash); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateUserPassword(ctx, u.ID, "second", u.PasswordHash); err != store.ErrStalePassword {
		t.Fatalf("stale change: %v", err)
	}
	if got, _ := s.GetUser(ctx, u.ID); got.PasswordHash != "first" {
		t.Fatalf("password hash %q", got.PasswordHash)
	}
}

func TestOIDCLinkNeedsThePassword(t *testing.T) {
	h, s, idp := oidcHandler(t)
	createTestUser(t, s, "owner", store.RoleAdmin)
	owner := passwordSession(t, h, "owner")
	for body, want := range map[string]int{"": 400, "{}": 403, `{"current":"guess"}`: 403} {
		if res := doWith(h, "POST", linkURL, body, owner); res.StatusCode != want || cookieNamed(res, oidcFlowCookie) != nil {
			t.Fatalf("link with body %q = %d", body, res.StatusCode)
		}
	}
	idp.claims = jwt.MapClaims{"sub": "u1", "preferred_username": "sso-only", "groups": []string{"developers"}}
	if res := doWith(h, "POST", linkURL, `{"current":""}`, cookieNamed(signIn(t, h, idp), CookieName)); res.StatusCode != http.StatusConflict {
		t.Fatalf("an account without a password: %d", res.StatusCode)
	}
}

func TestOIDCLinkAndUnlinkEndOtherSessions(t *testing.T) {
	h, s, idp := oidcHandler(t)
	createTestUser(t, s, "owner", store.RoleAdmin)
	owner, elsewhere := passwordSession(t, h, "owner"), passwordSession(t, h, "owner")
	idp.claims = jwt.MapClaims{"sub": "u1", "preferred_username": "owner"}
	res := doWith(h, "POST", linkURL, `{"current":"`+testPassword+`"}`, owner)
	var body struct{ URL string }
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	do(h, "GET", "https://console.test/api/auth/oidc/callback?code=c&state="+idp.authorize(t, body.URL), cookieNamed(res, oidcFlowCookie), owner)
	if !alive(h, owner) || alive(h, elsewhere) {
		t.Fatal("linking must end the other sessions and only those")
	}
	viaSSO := cookieNamed(signIn(t, h, idp), CookieName)
	if !alive(h, viaSSO) {
		t.Fatal("no single sign-on session")
	}
	do(h, "DELETE", linkURL, owner)
	if !alive(h, owner) || alive(h, viaSSO) {
		t.Fatal("unlinking must end the other sessions and only those")
	}
}

func TestOIDCSessionsEndWithThePolicy(t *testing.T) {
	h, s, idp := oidcHandler(t)
	createTestUser(t, s, "owner", store.RoleAdmin)
	password := passwordSession(t, h, "owner")
	idp.claims = jwt.MapClaims{"sub": "u1", "preferred_username": "dev", "groups": []string{"developers"}}
	viaSSO := cookieNamed(signIn(t, h, idp), CookieName)
	restart := func() *Handler {
		sm, err := session.NewManager(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		return New(s, sm, "127.0.0.1:0", false, "")
	}
	if !alive(restart(), viaSSO) {
		t.Fatal("a plain restart ended the session")
	}
	t.Setenv(EnvOIDCDeveloperGroups, "contractors")
	if h := restart(); alive(h, viaSSO) || !alive(h, password) {
		t.Fatal("new groups must end the single sign-on session and only that")
	}
	t.Setenv(EnvOIDCIssuer, "")
	if h := restart(); alive(h, viaSSO) || !alive(h, password) {
		t.Fatal("turning single sign-on off must end its session and only that")
	}
}

// limitRegistry answers the registry requests the image limit makes.
func limitRegistry(t *testing.T, tags map[string]string, indexes map[string][]string) (*registryClient, *[]string) {
	t.Helper()
	deleted := &[]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/tags/list") {
			var names []string
			for tag := range tags {
				names = append(names, tag)
			}
			json.NewEncoder(w).Encode(map[string]any{"tags": names})
			return
		}
		ref := path.Base(r.URL.Path)
		if d, ok := tags[ref]; ok {
			ref = d
		}
		if r.Method == http.MethodDelete {
			*deleted = append(*deleted, ref)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Docker-Content-Digest", ref)
		var list []map[string]string
		for _, child := range indexes[ref] {
			list = append(list, map[string]string{"digest": child})
		}
		json.NewEncoder(w).Encode(map[string]any{"manifests": list})
	}))
	t.Cleanup(server.Close)
	return &registryClient{base: server.URL, http: server.Client()}, deleted
}

func TestImageLimitKeepsWhatAnIndexNeeds(t *testing.T) {
	const repo = "team/app"
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		pushes    []string // tags, oldest first
		indexes   map[string][]string
		immutable string
		limit     int
		want      []string
	}{
		{"immutable index", []string{"v1-amd64", "v1-arm64", "v1", "v2", "v3"},
			map[string][]string{"sha256:v1": {"sha256:v1-amd64", "sha256:v1-arm64"}}, "v1", 2, []string{"sha256:v2"}},
		{"old index goes with its images", []string{"v1-amd64", "v1-arm64", "v1", "v2", "v3"},
			map[string][]string{"sha256:v1": {"sha256:v1-amd64", "sha256:v1-arm64"}}, "", 2, []string{"sha256:v1", "sha256:v1-amd64", "sha256:v1-arm64"}},
		{"an index counts once", []string{"v1", "v2-amd64", "v2-arm64", "v2"},
			map[string][]string{"sha256:v2": {"sha256:v2-amd64", "sha256:v2-arm64"}}, "", 2, nil},
		{"plain images", []string{"v1", "v2", "v3", "v4"}, nil, "", 2, []string{"sha256:v1", "sha256:v2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, s := testSecretHandler(t)
			tags := map[string]string{}
			for i, tag := range tc.pushes {
				tags[tag] = "sha256:" + tag
				if err := s.RecordManifestPush(ctx, repo, tag, tags[tag], time.Now().Add(time.Duration(i-10)*time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.immutable != "" {
				if err := s.CreateTagImmutabilityRule(ctx, &store.TagImmutabilityRule{RepositoryGlob: repo, TagGlob: tc.immutable}); err != nil {
					t.Fatal(err)
				}
			}
			registry, deleted := limitRegistry(t, tags, tc.indexes)
			h.registry = registry
			n, err := h.enforceRepo(repo, tc.limit)
			if err != nil || n != len(tc.want) || fmt.Sprint(*deleted) != fmt.Sprint(tc.want) {
				t.Fatalf("deleted %d %v, want %v (%v)", n, *deleted, tc.want, err)
			}
		})
	}
}

package console

import (
	"bytes"
	"context"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"

	"github.com/distribution/distribution/v3/console/store"
)

func TestBootstrapCreatesOnlyInitialAdmin(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(ctx, store.SQLite, filepath.Join(t.TempDir(), "console.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	t.Setenv(EnvAdminUser, "bootstrap-admin")
	t.Setenv(EnvAdminPassword, "Example!Password42")

	if err := bootstrapAdmin(ctx, s); err != nil {
		t.Fatal(err)
	}
	u, err := s.GetUserByUsername(ctx, "bootstrap-admin")
	if err != nil {
		t.Fatal(err)
	}
	if u.MustChangePassword {
		t.Fatal("a strong given password has to be changed")
	}
	if u.Role != store.RoleAdmin {
		t.Fatalf("bootstrap role=%q, want admin", u.Role)
	}
	if err := bootstrapAdmin(ctx, s); err != nil {
		t.Fatal(err)
	}
	if count, err := s.CountUsers(ctx); err != nil || count != 1 {
		t.Fatalf("bootstrap user count=%d err=%v", count, err)
	}
}

func TestBootstrapNeverKeepsAWeakPassword(t *testing.T) {
	ctx := context.Background()
	bootstrap := func(t *testing.T, given string) (*store.ConsoleUser, string) {
		s, err := store.Open(ctx, store.SQLite, filepath.Join(t.TempDir(), "console.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		var log bytes.Buffer
		out := logrus.StandardLogger().Out
		logrus.SetOutput(&log)
		defer logrus.SetOutput(out)
		t.Setenv(EnvAdminUser, "")
		t.Setenv(EnvAdminPassword, given)
		if err := bootstrapAdmin(ctx, s); err != nil {
			t.Fatal(err)
		}
		u, err := s.GetUserByUsername(ctx, "admin")
		if err != nil {
			t.Fatal(err)
		}
		if !u.MustChangePassword {
			t.Fatal("the password does not have to be changed")
		}
		return u, log.String()
	}
	matches := func(u *store.ConsoleUser, password string) bool {
		return bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) == nil
	}
	t.Run("none given", func(t *testing.T) {
		u, log := bootstrap(t, "")
		m := regexp.MustCompile("with password ([A-Z0-9]{20,}) ").FindStringSubmatch(log)
		if m == nil || !matches(u, m[1]) || matches(u, "admin") {
			t.Fatalf("the log does not hold the password: %s", log)
		}
	})
	t.Run("weak", func(t *testing.T) {
		u, log := bootstrap(t, "hunter2")
		if !matches(u, "hunter2") || bytes.Contains([]byte(log), []byte("hunter2")) {
			t.Fatalf("log: %s", log)
		}
	})
}

package console

import (
	"context"
	"crypto/rand"

	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"

	"github.com/distribution/distribution/v3/console/api"
	"github.com/distribution/distribution/v3/console/store"
	"github.com/distribution/distribution/v3/internal/legacyenv"
)

const (
	// EnvAdminUser / EnvAdminPassword seed the first console account when the
	// console_user table is empty. Ignored afterwards.
	EnvAdminUser     = "KREMHUB_ADMIN_USER"
	EnvAdminPassword = "KREMHUB_ADMIN_PASSWORD"
)

// bootstrapAdmin creates the initial console account on an empty database.
// Without KREMHUB_ADMIN_PASSWORD it gets a random password that only the log
// shows: a fixed one would let whoever reaches the console first take it over.
// That password, and a given one the console would not accept, must be changed
// before the account can do anything else.
func bootstrapAdmin(ctx context.Context, s *store.Store) error {
	n, err := s.CountUsers(ctx)
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}

	username := legacyenv.Getenv(EnvAdminUser)
	if username == "" {
		username = "admin"
	}

	password := legacyenv.Getenv(EnvAdminPassword)
	generated := password == ""
	if generated {
		password = rand.Text()
	}
	mustChange := generated || !api.ValidConsolePassword(password)

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	if err := s.CreateUser(ctx, &store.ConsoleUser{
		Username:           username,
		DisplayName:        "Administrator",
		Role:               store.RoleAdmin,
		PasswordHash:       string(hash),
		MustChangePassword: mustChange,
	}); err != nil {
		return err
	}

	switch {
	case generated:
		logrus.Warnf("kremhub console: created initial account %q with password %s — "+
			"it must be changed on first login", username, password)
	case mustChange:
		logrus.Warnf("kremhub console: created initial account %q; %s is too weak, "+
			"so it must be changed on first login", username, EnvAdminPassword)
	default:
		logrus.Infof("kremhub console: created initial account %q", username)
	}
	return nil
}

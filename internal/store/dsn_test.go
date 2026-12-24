package store

import (
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"wiremind/config"
)

func TestPostgresDSNKeepsThePassword(t *testing.T) {
	// Without quotes, an empty password takes the next setting as its value.
	for _, password := range []string{"", "plain", "two words", `it's`, `back\slash`, `\'`, "a=b dbname=other"} {
		cfg, err := pgconn.ParseConfig(postgresDSN(config.PostgresConfig{
			Host: "db", Port: 5433, User: "sam", Password: password, DBName: "wiremind", SSLMode: "disable",
		}))
		if err != nil {
			t.Errorf("password %q: %v", password, err)
			continue
		}
		if cfg.Password != password || cfg.Database != "wiremind" || cfg.User != "sam" || cfg.Host != "db" || cfg.Port != 5433 {
			t.Errorf("password %q became %q, for user %q at %s:%d/%s", password, cfg.Password, cfg.User, cfg.Host, cfg.Port, cfg.Database)
		}
	}
}

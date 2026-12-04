package store

import (
	"slices"
	"testing"
)

func TestRedactDSN(t *testing.T) {
	for _, tt := range []struct {
		name, in, want string
	}{
		{"url password", "postgres://artex:s3cret@db:5432/ccartex?sslmode=disable", "postgres://artex:***@db:5432/ccartex?sslmode=disable"},
		{"url no password", "postgres://localhost/ccartex", "postgres://localhost/ccartex"},
		{"url user only", "postgres://artex@localhost/ccartex", "postgres://artex@localhost/ccartex"},
		{"url encoded password", "postgres://artex:p%40ss%2Fw0rd@db/ccartex", "postgres://artex:***@db/ccartex"},
		{"url raw slash in password", "postgres://artex:pa/ss@db/ccartex", "postgres://artex:***@db/ccartex"},
		{"url query password", "postgresql://artex@db/ccartex?sslmode=disable&password=s3cret", "postgresql://artex@db/ccartex?sslmode=disable&password=***"},
		{"kv password", "host=db user=artex password=s3cret dbname=ccartex", "host=db user=artex password=*** dbname=ccartex"},
		{"kv quoted password", "host=db password='s3 cr\\'et' dbname=ccartex", "host=db password=*** dbname=ccartex"},
		{"kv spaced password", "host=db password = s3cret dbname=ccartex", "host=db password = *** dbname=ccartex"},
		{"url query sslpassword", "postgres://artex@db/ccartex?sslmode=verify-full&sslpassword=k3y", "postgres://artex@db/ccartex?sslmode=verify-full&sslpassword=***"},
		{"url password and sslpassword", "postgres://artex:s3cret@db/ccartex?sslpassword=k3y&password=s3cret#frag", "postgres://artex:***@db/ccartex?sslpassword=***&password=***#frag"},
		{"kv sslpassword", "host=db sslkey=/k.pem sslpassword=k3y dbname=ccartex", "host=db sslkey=/k.pem sslpassword=*** dbname=ccartex"},
		{"kv password and sslpassword", "host=db password=s3cret SSLPASSWORD = 'k 3y' dbname=ccartex", "host=db password=*** SSLPASSWORD = *** dbname=ccartex"},
		{"kv unquoted escaped space", `host=db password=pa\ ss dbname=ccartex`, "host=db password=*** dbname=ccartex"},
		{"kv unquoted escaped backslash", `password=pa\\ss host=db`, "password=*** host=db"},
		{"kv unquoted trailing escape", `host=db password=pa\`, "host=db password=***"},
		{"kv unterminated quote", `host=db password='pa ss dbname=ccartex`, "host=db password=***"},
		{"kv unterminated quote trailing escape", `password='pa ss\`, "password=***"},
		{"kv two escaped passwords", `password=one\ a sslpassword='two\'b' host=db`, "password=*** sslpassword=*** host=db"},
		{"kv no password", "dbname=ccartex sslmode=disable", "dbname=ccartex sslmode=disable"},
		{"empty", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := RedactDSN(tt.in); got != tt.want {
				t.Errorf("RedactDSN(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestDSNEndpoints(t *testing.T) {
	for _, tc := range []struct {
		dsn  string
		want []string
	}{
		{"postgres://u:p@postgres:5432/db?sslmode=disable", []string{"postgres:5432"}},
		{"postgres://u@db.example/db", []string{"db.example:5432"}},
		{"postgres://u@a:5433,b:5434/db", []string{"a:5433", "b:5434"}},
		{"host=/var/run/postgresql dbname=x", nil},
		{"host=10.0.0.5 port=6000 dbname=x", []string{"10.0.0.5:6000"}},
	} {
		got, err := DSNEndpoints(tc.dsn)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("DSNEndpoints(%q) = %v, %v; want %v", tc.dsn, got, err, tc.want)
		}
	}
}

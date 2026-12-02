package customlogfixture

// Non-stdlib custom package named `log` must stay quiet for stdlib `log.*` sinks,
// while logrus imported under an alias must still be reported.
// OpenGrep runs this file as an additional test of log-injection.yml.

import (
	"net/http"

	"example.com/custom/log"
	lr "github.com/sirupsen/logrus"
)

func CustomAndAliasedLog(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("user")
	// Custom non-stdlib `log` package stays quiet.
	// ok: go.log-injection
	log.Println("custom:", u)
	// ok: go.log-injection
	log.Printf("custom: %s", u)
	// Aliased logrus still fires.
	// ruleid: go.log-injection
	lr.Infof("aliased logrus: %s", u)
}

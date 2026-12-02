package nonmongo

// Files that do not import go.mongodb.org/mongo-driver must stay quiet on generic
// map["$where"] assignments and map literals with a "$where" key.
// OpenGrep runs this file as an additional test of nosql-injection.yml (and requires at least
// one ruleid: annotation per test file, covered here by an explicit bson.M $where literal).

import (
	"net/http"

	"gopkg.in/mgo.v2/bson"
)

func GenericMapWhere(r *http.Request) {
	u := r.URL.Query().Get("u")
	params := map[string]any{}
	// ok: go.nosql-injection
	params["$where"] = u
	// ok: go.nosql-injection
	_ = map[string]any{"$where": u}
	// ok: go.nosql-injection
	_ = map[string]interface{}{"$where": u}

	// Explicit bson.M{"$where": ...} still fires without a mongo-driver import.
	// ruleid: go.nosql-injection
	_ = bson.M{"$where": u}
}

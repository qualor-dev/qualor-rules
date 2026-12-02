package nosqlv1fixture

// MongoDB Go driver v1 (go.mongodb.org/mongo-driver/mongo, bson, bson/primitive, bson/bsonrw).
// OpenGrep runs this file as an additional test of nosql-injection.yml.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/bsonrw"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type V1Handler struct {
	db   *mongo.Database
	coll *mongo.Collection
}

func (h *V1Handler) V1Requests(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	body, _ := io.ReadAll(r.Body)

	var extM primitive.M
	_ = bson.UnmarshalExtJSON(body, false, &extM)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, extM)

	var extD primitive.D
	_ = bson.UnmarshalExtJSON(body, true, &extD)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, extD)

	var extA primitive.A
	_ = bson.UnmarshalExtJSON(body, false, &extA)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Aggregate(ctx, extA)

	// v1 bsonrw.NewExtJSONValueReader + bson.NewDecoder (both untyped and typed struct for $where).
	vr, _ := bsonrw.NewExtJSONValueReader(r.Body, false)
	dec, _ := bson.NewDecoder(vr)
	var decM bson.M
	_ = dec.Decode(&decM)
	// ruleid: go.nosql-injection
	_, _ = h.coll.DeleteOne(ctx, decM)

	var decStruct struct{ Name string }
	_ = dec.Decode(&decStruct)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, primitive.M{"$where": decStruct.Name})

	// v1 mongo.Connect(ctx, opts).
	cli, _ := mongo.Connect(ctx, options.Client().ApplyURI("mongodb://localhost:27017"))
	var jM primitive.M
	_ = json.NewDecoder(r.Body).Decode(&jM)
	// ruleid: go.nosql-injection
	_, _ = cli.Database("app").Collection("users").Find(ctx, jM)

	// Per-field inline primitive.M / primitive.D values across direct, derived, chained, Distinct, RunCommand, and $match.
	safeUser, _ := jM["username"].(string)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, primitive.M{"username": safeUser, "role": jM["role"]})
	const v1Col = "username"
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, primitive.M{v1Col: jM["username"]})
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, primitive.D{{Key: "username", Value: safeUser}, {Key: "role", Value: jM["role"]}})
	// ruleid: go.nosql-injection
	_, _ = h.coll.Distinct(ctx, "email", primitive.M{"username": safeUser, "role": jM["role"]})
	// ruleid: go.nosql-injection
	_ = h.db.Collection("users").FindOne(ctx, primitive.M{"username": safeUser, "role": jM["role"]})
	// ruleid: go.nosql-injection
	_ = h.db.RunCommand(ctx, primitive.M{"username": safeUser, "role": jM["role"]})

	cV1 := h.db.Collection("orders")
	// ruleid: go.nosql-injection
	_ = cV1.FindOne(ctx, primitive.M{"username": safeUser, "role": jM["role"]})
	// ruleid: go.nosql-injection
	_ = cV1.FindOne(ctx, primitive.M{v1Col: jM["username"]})
	// ruleid: go.nosql-injection
	_ = cV1.FindOne(ctx, primitive.D{{Key: "username", Value: safeUser}, {Key: "role", Value: jM["role"]}})
	// ruleid: go.nosql-injection
	_, _ = cli.Database("app").Collection("users").Find(ctx, primitive.M{"username": safeUser, "role": jM["role"]})
	// ruleid: go.nosql-injection
	_, _ = cli.Database("app").Collection("users").Find(ctx, primitive.M{v1Col: jM["username"]})
	// ruleid: go.nosql-injection
	_, _ = cli.Database("app").Collection("users").Find(ctx, primitive.D{{Key: "username", Value: safeUser}, {Key: "role", Value: jM["role"]}})

	// Inline $match with mixed safe + unsafe primitive.M siblings.
	// ruleid: go.nosql-injection
	mInM := primitive.M{"$match": primitive.M{"username": safeUser, "role": jM["role"]}}
	// ruleid: go.nosql-injection
	mInD := primitive.D{{Key: "$match", Value: primitive.M{"username": safeUser, "role": jM["role"]}}}
	// ruleid: go.nosql-injection
	mInDPos := primitive.D{{"$match", primitive.M{"username": safeUser, "role": jM["role"]}}}
	// ruleid: go.nosql-injection
	mInE := primitive.E{Key: "$match", Value: primitive.M{"username": safeUser, "role": jM["role"]}}
	// ruleid: go.nosql-injection
	mInEPos := primitive.E{"$match", primitive.M{"username": safeUser, "role": jM["role"]}}
	_, _, _, _, _ = mInM, mInD, mInDPos, mInE, mInEPos

	// Exact primitive.ObjectIDFromHex and primitive.M{"$eq": ...}: nested sinks still fire.
	// ruleid: go.nosql-injection
	_, _ = primitive.ObjectIDFromHex(func() string { _, _ = h.coll.Find(ctx, jM); return "507f1f77bcf86cd799439011" }())
	// ruleid: go.nosql-injection
	_ = primitive.M{"$eq": func() any { _, _ = h.coll.Find(ctx, jM); return jM["username"] }()}

	// v1 primitive.M / primitive.D / primitive.E with $where, $function, $accumulator, $match.
	u := r.URL.Query().Get("u")
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, primitive.M{"$where": "this.name == '" + u + "'"})
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, primitive.D{{Key: "$where", Value: u}})
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, primitive.D{{"$where", u}})
	// ruleid: go.nosql-injection
	e := primitive.E{Key: "$where", Value: u}
	// ruleid: go.nosql-injection
	ePos := primitive.E{"$where", u}
	// ruleid: go.nosql-injection
	fn := primitive.M{"$function": primitive.M{"body": u, "args": primitive.A{"$x"}, "lang": "js"}}
	// ruleid: go.nosql-injection
	fnD := primitive.D{{Key: "$function", Value: primitive.D{{Key: "body", Value: u}, {Key: "lang", Value: "js"}}}}
	// ruleid: go.nosql-injection
	fnDPos := primitive.D{{"$function", primitive.D{{"body", u}, {"lang", "js"}}}}
	// ruleid: go.nosql-injection
	accM := primitive.M{"$accumulator": primitive.M{"init": u, "lang": "js"}}
	// ruleid: go.nosql-injection
	acc := primitive.D{{Key: "$accumulator", Value: primitive.D{{Key: "init", Value: u}, {Key: "lang", Value: "js"}}}}
	// ruleid: go.nosql-injection
	accPos := primitive.D{{"$accumulator", primitive.D{{"finalize", u}, {"lang", "js"}}}}
	// ruleid: go.nosql-injection
	stage := primitive.M{"$match": jM}
	// ruleid: go.nosql-injection
	stageD := primitive.D{{Key: "$match", Value: jM}}
	// ruleid: go.nosql-injection
	stageDPos := primitive.D{{"$match", jM}}
	// ruleid: go.nosql-injection
	stageE := primitive.E{Key: "$match", Value: jM}
	// ruleid: go.nosql-injection
	stageEPos := primitive.E{"$match", jM}
	_, _, _, _, _, _, _, _, _, _, _, _, _ = e, ePos, fn, fnD, fnDPos, accM, acc, accPos, stage, stageD, stageDPos, stageE, stageEPos

	// Safe v1 forms: typed string value, primitive.ObjectIDFromHex, $eq wrapper.
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, primitive.M{"username": u})
	oid, _ := primitive.ObjectIDFromHex(r.URL.Query().Get("id"))
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, primitive.M{"_id": oid})
	// ok: go.nosql-injection
	_, _ = h.coll.Find(ctx, primitive.M{"$where": "this._id == '" + oid.Hex() + "'"})
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, primitive.M{"username": primitive.M{"$eq": jM["username"]}})
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, primitive.D{{Key: "username", Value: primitive.D{{Key: "$eq", Value: jM["username"]}}}})
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, primitive.D{{"username", primitive.D{{"$eq", jM["username"]}}}})
}

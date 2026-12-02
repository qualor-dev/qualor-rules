package nosqlfixture

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	fiberv3 "github.com/gofiber/fiber/v3"
	"github.com/gorilla/mux"
	"github.com/labstack/echo/v4"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type LoginRequest struct {
	Username string `json:"username"`
	Age      int    `json:"age"`
}

type SearchRequest struct {
	Username string         `json:"username"`
	Filter   bson.M         `json:"filter"`
	Doc      bson.D         `json:"doc"`
	Extra    any            `json:"extra"`
	RawMap   map[string]any `json:"raw_map"`
}

type MongoHandler struct {
	client *mongo.Client
	db     *mongo.Database
	coll   *mongo.Collection
}

// Look-alike repository type: same method names as *mongo.Collection, not MongoDB.
type FakeRepo struct{}

func (f *FakeRepo) Find(ctx context.Context, filter any) error    { return nil }
func (f *FakeRepo) FindOne(ctx context.Context, filter any) error { return nil }
func (f *FakeRepo) DeleteOne(ctx context.Context, filter any) error {
	return nil
}

// net/http: Extended JSON, bson.Unmarshal, bson.Raw, json.Unmarshal, json.NewDecoder, and safe typed strings.
func (h *MongoHandler) NetHTTPHandlers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	body, _ := io.ReadAll(r.Body)

	// Extended JSON parsed from request body into untyped containers.
	var extM bson.M
	_ = bson.UnmarshalExtJSON(body, false, &extM)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, extM)

	var extD bson.D
	_ = bson.UnmarshalExtJSON([]byte(r.URL.Query().Get("filter")), true, &extD)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, extD)

	extMake := make(bson.M)
	_ = bson.UnmarshalExtJSON(body, false, &extMake)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOneAndUpdate(ctx, extMake, bson.M{"$set": bson.M{"seen": true}})

	extLit := bson.M{}
	_ = bson.UnmarshalExtJSON(body, false, &extLit)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOneAndReplace(ctx, extLit, bson.M{"status": "replaced"})

	extPtr := new(bson.M)
	_ = bson.UnmarshalExtJSON(body, false, extPtr)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOneAndDelete(ctx, extPtr)

	var extPipe mongo.Pipeline
	_ = bson.UnmarshalExtJSON(body, false, &extPipe)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Aggregate(ctx, extPipe)

	var extA bson.A
	_ = bson.UnmarshalExtJSON(body, false, &extA)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Aggregate(ctx, extA)

	// Binary BSON unmarshaled from request body into untyped container.
	var rawBson bson.M
	_ = bson.Unmarshal(body, &rawBson)
	// ruleid: go.nosql-injection
	_, _ = h.coll.UpdateOne(ctx, rawBson, bson.M{"$set": bson.M{"active": false}})

	// bson.NewDecoder with bson.NewExtJSONValueReader from r.Body.
	vr, _ := bson.NewExtJSONValueReader(r.Body, false)
	dec := bson.NewDecoder(vr)
	var decFilter bson.M
	_ = dec.Decode(&decFilter)
	// ruleid: go.nosql-injection
	_, _ = h.coll.UpdateMany(ctx, decFilter, bson.M{"$set": bson.M{"flag": true}})

	// Raw BSON bytes passed directly as filter.
	// ruleid: go.nosql-injection
	_, _ = h.coll.DeleteOne(ctx, bson.Raw(body))

	// encoding/json decoded into map[string]any, map[string]interface{}, any, interface{}, bson.M.
	var jMap map[string]any
	_ = json.NewDecoder(r.Body).Decode(&jMap)
	// ruleid: go.nosql-injection
	_, _ = h.coll.DeleteMany(ctx, jMap)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": jMap["username"]})
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.D{{Key: "username", Value: jMap["username"]}})
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.D{{"username", jMap["username"]}})
	// ruleid: go.nosql-injection
	_, _ = h.coll.UpdateByID(ctx, jMap["id"], bson.M{"$set": bson.M{"seen": true}})

	var jIface map[string]interface{}
	_ = json.Unmarshal(body, &jIface)
	// ruleid: go.nosql-injection
	_, _ = h.coll.ReplaceOne(ctx, jIface, bson.M{"status": "new"})

	var jAny any
	_ = json.Unmarshal(body, &jAny)
	// ruleid: go.nosql-injection
	_, _ = h.coll.CountDocuments(ctx, jAny)

	var jEmptyIface interface{}
	_ = json.Unmarshal(body, &jEmptyIface)
	// ruleid: go.nosql-injection
	_ = h.coll.Distinct(ctx, "email", jEmptyIface)

	// Database.RunCommand with untyped command document.
	// ruleid: go.nosql-injection
	_ = h.db.RunCommand(ctx, jMap)
	// ruleid: go.nosql-injection
	_, _ = h.db.RunCommandCursor(ctx, jAny)

	// Mixed safe sibling + unsafe sibling in the same bson.M literal, and fmt.Sprint* stringification.
	safeUser, _ := jMap["username"].(string)
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": safeUser})
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": safeUser, "role": jMap["role"]})
	// ruleid: go.nosql-injection
	_ = h.coll.Distinct(ctx, "email", bson.M{"username": safeUser, "role": jMap["role"]})
	// ruleid: go.nosql-injection
	_ = h.db.RunCommand(ctx, bson.M{"username": safeUser, "role": jMap["role"]})
	// ruleid: go.nosql-injection
	_, _ = h.db.RunCommandCursor(ctx, bson.M{"username": safeUser, "role": jMap["role"]})

	// fmt.Sprint / fmt.Sprintf / fmt.Sprintln produce a Go string: safe in filters, still tainted in $where.
	sSprint := fmt.Sprint(jMap["username"])
	sSprintf := fmt.Sprintf("%v", jMap["username"])
	sSprintln := fmt.Sprintln(jMap["username"])
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": sSprint})
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": sSprintf})
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": sSprintln})
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": fmt.Sprintf("%v", jMap["username"])})
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": fmt.Sprint(jMap["username"])})
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": fmt.Sprintln(jMap["username"])})
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": fmt.Sprintf("this.u == '%v'", jMap["username"])})

	// Exact CLEAN_STR, ObjectIDFromHex, and $eq sanitizers: nested sinks inside arguments still fire.
	// ruleid: go.nosql-injection
	_ = fmt.Sprintf("%v", func() any { _, _ = h.coll.Find(ctx, jMap); return jMap["username"] }())
	// ruleid: go.nosql-injection
	_ = func() any { _, _ = h.coll.Find(ctx, jMap); return jMap["username"] }().(string)
	// ruleid: go.nosql-injection
	_, _ = bson.ObjectIDFromHex(func() string { _, _ = h.coll.Find(ctx, jMap); return "507f1f77bcf86cd799439011" }())
	// ruleid: go.nosql-injection
	_ = bson.M{"$eq": func() any { _, _ = h.coll.Find(ctx, jMap); return jMap["username"] }()}
	// ruleid: go.nosql-injection
	_ = bson.D{{Key: "$eq", Value: func() any { _, _ = h.coll.Find(ctx, jMap); return jMap["username"] }()}}

	// Safe $eq wrapper prevents operator evaluation even on untyped value.
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": bson.M{"$eq": jMap["username"]}})
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.D{{Key: "username", Value: bson.D{{Key: "$eq", Value: jMap["username"]}}}})
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.D{{"username", bson.D{{"$eq", jMap["username"]}}}})

	// Untyped 3rd-arg update documents on UpdateOne, UpdateMany, UpdateByID, FindOneAndUpdate.
	oidUpd, _ := bson.ObjectIDFromHex(r.PathValue("id"))
	// ruleid: go.nosql-injection
	_, _ = h.coll.UpdateOne(ctx, bson.M{"_id": oidUpd}, jMap)
	// ruleid: go.nosql-injection
	_, _ = h.coll.UpdateMany(ctx, bson.M{"active": true}, jMap)
	// ruleid: go.nosql-injection
	_, _ = h.coll.UpdateByID(ctx, oidUpd, jMap)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOneAndUpdate(ctx, bson.M{"_id": oidUpd}, jMap)
	// ok: go.nosql-injection
	_, _ = h.coll.UpdateOne(ctx, bson.M{"_id": oidUpd}, bson.M{"$set": bson.M{"bio": safeUser}})

	// Typed Go strings in constant-key filters are safe (Go static typing blocks operator docs).
	u := r.URL.Query().Get("user")
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": u})
	safeFilter := bson.M{"username": u}
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, safeFilter)
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.D{{Key: "email", Value: r.FormValue("email")}})
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.D{{"token", r.Header.Get("X-Token")}})
	// ok: go.nosql-injection
	_, _ = h.coll.UpdateByID(ctx, r.PathValue("id"), bson.M{"$set": bson.M{"bio": r.PostFormValue("bio")}})
	oid, _ := bson.ObjectIDFromHex(r.PathValue("id"))
	// ok: go.nosql-injection
	_, _ = h.coll.UpdateByID(ctx, oid, bson.M{"$set": bson.M{"bio": u}})
	// ok: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": fmt.Sprintf("this._id == '%s'", oid.Hex())})

	// Typed struct decoded from JSON/BSON: scalar fields are safe in filters, unsafe in $where;
	// untyped fields are vulnerable in filters too (including const-identifier map keys).
	var loginReq LoginRequest
	_ = json.NewDecoder(r.Body).Decode(&loginReq)
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": loginReq.Username, "age": loginReq.Age})
	// ok: go.nosql-injection
	_, _ = h.coll.UpdateOne(ctx, bson.M{"_id": oid}, bson.M{"$set": bson.M{"bio": loginReq.Username}})
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, loginReq)

	loginPtr1 := new(LoginRequest)
	_ = json.NewDecoder(r.Body).Decode(loginPtr1)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": loginPtr1.Username})

	loginPtr2 := new(LoginRequest)
	_ = json.Unmarshal(body, loginPtr2)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": loginPtr2.Username})

	var extStruct LoginRequest
	_ = bson.UnmarshalExtJSON(body, false, &extStruct)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": extStruct.Username})

	extStructPtr := new(LoginRequest)
	_ = bson.UnmarshalExtJSON(body, false, extStructPtr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": extStructPtr.Username})

	var bsonStruct LoginRequest
	_ = bson.Unmarshal(body, &bsonStruct)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": bsonStruct.Username})

	bsonStructPtr := new(LoginRequest)
	_ = bson.Unmarshal(body, bsonStructPtr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": bsonStructPtr.Username})

	// Pointer targets for untyped json/bson decoders.
	jPtr1 := new(bson.M)
	_ = json.NewDecoder(r.Body).Decode(jPtr1)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, jPtr1)

	jPtr2 := new(bson.M)
	_ = json.Unmarshal(body, jPtr2)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, jPtr2)

	bPtr := new(bson.M)
	_ = bson.Unmarshal(body, bPtr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bPtr)

	// bson.NewDecoder into struct (both &x and pointer x) + explicitly typed *bson.Decoder.
	vr2, _ := bson.NewExtJSONValueReader(r.Body, false)
	dec2 := bson.NewDecoder(vr2)
	var decStruct LoginRequest
	_ = dec2.Decode(&decStruct)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": decStruct.Username})
	decStructPtr := new(LoginRequest)
	_ = dec2.Decode(decStructPtr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": decStructPtr.Username})
	decMapPtr := new(bson.M)
	_ = dec2.Decode(decMapPtr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, decMapPtr)

	var typedDec *bson.Decoder = bson.NewDecoder(vr2)
	var tm bson.M
	_ = typedDec.Decode(&tm)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, tm)
	tmPtr := new(bson.M)
	_ = typedDec.Decode(tmPtr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, tmPtr)
	var tReq LoginRequest
	_ = typedDec.Decode(&tReq)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": tReq.Username})
	tReqPtr := new(LoginRequest)
	_ = typedDec.Decode(tReqPtr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": tReqPtr.Username})

	var searchReq SearchRequest
	_ = json.Unmarshal(body, &searchReq)
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": searchReq.Username})
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, searchReq.Filter)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, searchReq.Doc)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"extra": searchReq.Extra})
	const extraCol = "extra"
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{extraCol: searchReq.Extra})
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, searchReq.RawMap)

	// Constant Extended JSON is safe.
	var constExt bson.M
	_ = bson.UnmarshalExtJSON([]byte(`{"status": "active"}`), false, &constExt)
	// ok: go.nosql-injection
	_, _ = h.coll.Find(ctx, constExt)

	// Constant filter and allow-list are safe.
	// ok: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"status": "active"})
	allowedFilters := map[string]bson.M{
		"open":   {"status": "open"},
		"closed": {"status": "closed"},
	}
	// ok: go.nosql-injection
	_, _ = h.coll.Find(ctx, allowedFilters[r.URL.Query().Get("state")])

	// Look-alike non-MongoDB repository stays quiet.
	fake := &FakeRepo{}
	// ok: go.nosql-injection
	_ = fake.Find(ctx, extM)
	// ok: go.nosql-injection
	_ = fake.FindOne(ctx, jMap)
	// ok: go.nosql-injection
	_ = fake.DeleteOne(ctx, jAny)

	// InsertOne with user JSON document is not query injection.
	// ok: go.nosql-injection
	_, _ = h.coll.InsertOne(ctx, jMap)

	fmt.Fprintln(w, "ok")
}

// Collection handles derived in-function from *mongo.Database, *mongo.Client, or mongo.Connect.
func (h *MongoHandler) DerivedCollectionHandles(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var filter bson.M
	_ = json.NewDecoder(r.Body).Decode(&filter)
	safeUser, _ := filter["username"].(string)
	const dynCol = "role"

	// ruleid: go.nosql-injection
	_ = h.db.Collection("users").FindOne(ctx, filter)
	// ruleid: go.nosql-injection
	_ = h.db.Collection("users").FindOne(ctx, bson.M{"username": safeUser, "role": filter["role"]})
	// ruleid: go.nosql-injection
	_ = h.db.Collection("users").Distinct(ctx, "email", filter)
	// ruleid: go.nosql-injection
	_ = h.db.Collection("users").Distinct(ctx, "email", bson.M{"username": safeUser, "role": filter["role"]})
	// ruleid: go.nosql-injection
	_, _ = h.db.Collection("users").UpdateOne(ctx, bson.M{"active": true}, filter)
	// ruleid: go.nosql-injection
	_, _ = h.client.Database("app").Collection("users").Find(ctx, filter)
	// ruleid: go.nosql-injection
	_, _ = h.client.Database("app").Collection("users").Find(ctx, bson.M{"username": safeUser, "role": filter["role"]})
	// ruleid: go.nosql-injection
	_ = h.client.Database("app").Collection("users").Distinct(ctx, "email", filter)
	// ruleid: go.nosql-injection
	_ = h.client.Database("app").Collection("users").Distinct(ctx, "email", bson.M{"username": safeUser, "role": filter["role"]})
	// ruleid: go.nosql-injection
	_, _ = h.client.Database("app").Collection("users").UpdateMany(ctx, bson.M{"active": true}, filter)

	c1 := h.db.Collection("orders")
	// ruleid: go.nosql-injection
	_, _ = c1.CountDocuments(ctx, filter)
	// ruleid: go.nosql-injection
	_ = c1.Distinct(ctx, "email", filter)
	// ruleid: go.nosql-injection
	_ = c1.FindOne(ctx, bson.M{"username": safeUser, "role": filter["role"]})
	// ruleid: go.nosql-injection
	_ = c1.FindOne(ctx, bson.M{dynCol: filter["role"]})
	// ruleid: go.nosql-injection
	_ = c1.FindOne(ctx, bson.D{{Key: "username", Value: safeUser}, {Key: "role", Value: filter["role"]}})
	// ruleid: go.nosql-injection
	_ = c1.Distinct(ctx, "email", bson.M{"username": safeUser, "role": filter["role"]})
	// ruleid: go.nosql-injection
	_, _ = c1.UpdateOne(ctx, bson.M{"active": true}, filter)
	// ok: go.nosql-injection
	_ = c1.FindOne(ctx, bson.M{"username": safeUser})
	// ok: go.nosql-injection
	_ = c1.Distinct(ctx, "email", bson.M{"username": safeUser})

	db := h.client.Database("app")
	c2 := db.Collection("orders")
	// ruleid: go.nosql-injection
	_, _ = c2.DeleteOne(ctx, filter)

	cClient := h.client.Database("app").Collection("logs")
	// ruleid: go.nosql-injection
	_, _ = cClient.Find(ctx, filter)

	cli, _ := mongo.Connect(options.Client().ApplyURI("mongodb://localhost:27017"))
	c3 := cli.Database("app").Collection("items")
	// ruleid: go.nosql-injection
	_, _ = c3.Find(ctx, filter)

	db2 := cli.Database("app")
	c4 := db2.Collection("items")
	// ruleid: go.nosql-injection
	_, _ = c4.Find(ctx, filter)

	// ruleid: go.nosql-injection
	_ = cli.Database("app").Collection("items").Distinct(ctx, "email", filter)
	// ruleid: go.nosql-injection
	_, _ = cli.Database("app").Collection("items").Find(ctx, bson.M{"username": safeUser, "role": filter["role"]})
	// ruleid: go.nosql-injection
	_, _ = cli.Database("app").Collection("items").Find(ctx, bson.M{dynCol: filter["role"]})
	// ruleid: go.nosql-injection
	_, _ = cli.Database("app").Collection("items").Find(ctx, bson.D{{Key: "username", Value: safeUser}, {Key: "role", Value: filter["role"]}})
	// ruleid: go.nosql-injection
	_ = cli.Database("app").Collection("items").Distinct(ctx, "email", bson.M{"username": safeUser, "role": filter["role"]})
	// ruleid: go.nosql-injection
	_, _ = cli.Database("app").Collection("items").UpdateOne(ctx, bson.M{"active": true}, filter)
	// ok: go.nosql-injection
	_, _ = cli.Database("app").Collection("items").Find(ctx, bson.M{"username": safeUser})

	// Aggregation $match stage built directly from untyped filter or inline mixed-sibling filter.
	// ruleid: go.nosql-injection
	stage1 := bson.M{"$match": filter}
	// ruleid: go.nosql-injection
	stage2 := bson.D{{Key: "$match", Value: filter}}
	// ruleid: go.nosql-injection
	stage3 := bson.D{{"$match", filter}}
	// ruleid: go.nosql-injection
	elem := bson.E{Key: "$match", Value: filter}
	// ruleid: go.nosql-injection
	elemPos := bson.E{"$match", filter}
	// ruleid: go.nosql-injection
	stageInlineM := bson.M{"$match": bson.M{"username": safeUser, "role": filter["role"]}}
	// ruleid: go.nosql-injection
	stageInlineD := bson.D{{Key: "$match", Value: bson.M{"username": safeUser, "role": filter["role"]}}}
	// ruleid: go.nosql-injection
	stageInlineDPos := bson.D{{"$match", bson.M{"username": safeUser, "role": filter["role"]}}}
	// ruleid: go.nosql-injection
	stageInlineE := bson.E{Key: "$match", Value: bson.M{"username": safeUser, "role": filter["role"]}}
	// ruleid: go.nosql-injection
	stageInlineEPos := bson.E{"$match", bson.M{"username": safeUser, "role": filter["role"]}}
	_, _, _, _, _, _, _, _, _, _ = stage1, stage2, stage3, elem, elemPos, stageInlineM, stageInlineD, stageInlineDPos, stageInlineE, stageInlineEPos

	// Safe $match stage with typed string or string-asserted field value.
	u := r.URL.Query().Get("u")
	// ok: go.nosql-injection
	safeStage1 := bson.M{"$match": bson.M{"user": u}}
	// ok: go.nosql-injection
	safeStage2 := bson.D{{Key: "$match", Value: bson.D{{Key: "user", Value: u}}}}
	// ok: go.nosql-injection
	safeStage3 := bson.M{"$match": bson.M{"username": safeUser}}
	_, _, _ = safeStage1, safeStage2, safeStage3
}

// Server-side JavaScript operators: $where, $function, $accumulator (vulnerable even for typed strings!).
func (h *MongoHandler) ServerSideJS(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := r.URL.Query().Get("u")

	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": "this.name == '" + u + "'"})
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.D{{Key: "$where", Value: fmt.Sprintf("this.name == '%s'", u)}})
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.D{{"$where", "this.name == '" + u + "'"}})
	// ruleid: go.nosql-injection
	elem := bson.E{Key: "$where", Value: u}
	// ruleid: go.nosql-injection
	elemPos := bson.E{"$where", u}
	_, _ = elem, elemPos

	// map[string]any and map[string]interface{} $where, plus map index assignment.
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, map[string]any{"$where": u})
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, map[string]interface{}{"$where": u})
	dynWhere := bson.M{}
	// ruleid: go.nosql-injection
	dynWhere["$where"] = "this.id == '" + u + "'"
	_, _ = h.coll.Find(ctx, dynWhere)

	// Even after type-asserting to string, it is still tainted for $where!
	var m map[string]any
	_ = json.NewDecoder(r.Body).Decode(&m)
	s, _ := m["expr"].(string)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": s})

	// $function body.
	// ruleid: go.nosql-injection
	fnM := bson.M{"$function": bson.M{"body": u, "args": bson.A{"$x"}, "lang": "js"}}
	// ruleid: go.nosql-injection
	fnD := bson.D{{Key: "$function", Value: bson.D{{Key: "body", Value: u}, {Key: "lang", Value: "js"}}}}
	// ruleid: go.nosql-injection
	fnPos := bson.D{{"$function", bson.D{{"body", u}, {"lang", "js"}}}}
	_, _, _ = fnM, fnD, fnPos

	// $accumulator init / accumulate / merge / finalize.
	// ruleid: go.nosql-injection
	accInit := bson.M{"$accumulator": bson.M{"init": u, "lang": "js"}}
	// ruleid: go.nosql-injection
	accAcc := bson.M{"$accumulator": bson.M{"accumulate": u, "lang": "js"}}
	// ruleid: go.nosql-injection
	accMerge := bson.D{{Key: "$accumulator", Value: bson.D{{Key: "merge", Value: u}, {Key: "lang", Value: "js"}}}}
	// ruleid: go.nosql-injection
	accFin := bson.D{{"$accumulator", bson.D{{"finalize", u}, {"lang", "js"}}}}
	_, _, _, _ = accInit, accAcc, accMerge, accFin

	// Safe numeric conversions and constants in $where / $function.
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	// ok: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": fmt.Sprintf("this.count > %d", n)})
	f64, _ := strconv.ParseFloat(r.URL.Query().Get("f"), 64)
	// ok: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": fmt.Sprintf("this.score > %f", f64)})
	// ok: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": "this.active === true"})
	// ok: go.nosql-injection
	_ = bson.M{"$function": bson.M{"body": "function(x) { return x > 0; }", "args": bson.A{"$v"}, "lang": "js"}}
}

// chi and gorilla/mux route variables.
func (h *MongoHandler) RouterHandlers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	slug := chi.URLParam(r, "slug")
	vars := mux.Vars(r)

	// Safe typed strings in constant-key filters.
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"slug": slug})
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"category": vars["category"]})

	// Vulnerable when parsed as Extended JSON or placed in $where.
	var f bson.M
	_ = bson.UnmarshalExtJSON([]byte(slug), false, &f)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, f)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": "this.cat == '" + vars["category"] + "'"})
}

// Gin: binders into untyped containers vs typed structs and query/param strings.
func (h *MongoHandler) GinHandlers(c *gin.Context) {
	ctx := c.Request.Context()

	var f1 bson.M
	_ = c.ShouldBindJSON(&f1)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f1)

	var f2 map[string]any
	_ = c.BindJSON(&f2)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, f2)

	var f3 bson.D
	_ = c.ShouldBind(&f3)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f3)

	var f4 bson.M
	_ = c.ShouldBindBodyWith(&f4, binding.JSON)
	// ruleid: go.nosql-injection
	_, _ = h.coll.DeleteMany(ctx, f4)

	fPtr := new(bson.M)
	_ = c.Bind(fPtr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, fPtr)

	raw, _ := c.GetRawData()
	var fRaw bson.M
	_ = bson.UnmarshalExtJSON(raw, false, &fRaw)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, fRaw)

	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": "this.name == '" + c.Query("name") + "'"})

	// Safe Gin: typed query/param strings, typed struct, and non-bind c.JSON response call.
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"id": c.Param("id"), "email": c.Query("email")})
	var typed LoginRequest
	_ = c.ShouldBindJSON(&typed)
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": typed.Username})
	out := bson.M{"status": "ok"}
	c.JSON(http.StatusOK, &out)
	// ok: go.nosql-injection
	_, _ = h.coll.Find(ctx, out)
}

// Echo: Bind, DefaultBinder, echo.BindBody, and safe query/param strings.
func (h *MongoHandler) EchoHandlers(c echo.Context) error {
	ctx := c.Request().Context()

	var f1 bson.M
	_ = c.Bind(&f1)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f1)

	fPtr := new(bson.M)
	_ = c.Bind(fPtr)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, fPtr)

	var f2 map[string]any
	_ = echo.BindBody(c, &f2)
	// ruleid: go.nosql-injection
	_, _ = h.coll.DeleteOne(ctx, f2)

	f2Ptr := new(bson.M)
	_ = echo.BindBody(c, f2Ptr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.DeleteOne(ctx, f2Ptr)

	var f3 bson.M
	binder := &echo.DefaultBinder{}
	_ = binder.Bind(&f3, c)
	// ruleid: go.nosql-injection
	_, _ = h.coll.CountDocuments(ctx, f3)

	f3Ptr := new(bson.M)
	_ = binder.Bind(f3Ptr, c)
	// ruleid: go.nosql-injection
	_, _ = h.coll.CountDocuments(ctx, f3Ptr)

	var f4 bson.M
	_ = binder.BindBody(c, &f4)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f4)

	f4Ptr := new(bson.M)
	_ = binder.BindBody(c, f4Ptr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f4Ptr)

	var valBinder echo.DefaultBinder
	var f5 bson.M
	_ = valBinder.Bind(&f5, c)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f5)
	f5Ptr := new(bson.M)
	_ = valBinder.Bind(f5Ptr, c)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f5Ptr)
	var f6 bson.M
	_ = valBinder.BindBody(c, &f6)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f6)
	f6Ptr := new(bson.M)
	_ = valBinder.BindBody(c, f6Ptr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f6Ptr)

	var f7 bson.M
	_ = (&echo.DefaultBinder{}).Bind(&f7, c)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f7)
	f7Ptr := new(bson.M)
	_ = (&echo.DefaultBinder{}).Bind(f7Ptr, c)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f7Ptr)
	var f8 bson.M
	_ = (&echo.DefaultBinder{}).BindBody(c, &f8)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f8)
	f8Ptr := new(bson.M)
	_ = (&echo.DefaultBinder{}).BindBody(c, f8Ptr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f8Ptr)

	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": "this.q == '" + c.QueryParam("q") + "'"})

	// Safe Echo: typed query/param strings and typed struct.
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"id": c.Param("id"), "q": c.QueryParam("q")})
	var typed LoginRequest
	_ = c.Bind(&typed)
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": typed.Username})
	return nil
}

// Echo v5 pointer *echo.Context binders.
func (h *MongoHandler) EchoV5Handlers(c *echo.Context) error {
	ctx := c.Request().Context()
	var f1 bson.M
	_ = c.Bind(&f1)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f1)

	fPtr := new(bson.M)
	_ = c.Bind(fPtr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.FindOne(ctx, fPtr)
	return nil
}

// Fiber v2: BodyParser, Body(), and safe Query/Params strings.
func (h *MongoHandler) FiberV2Handlers(c *fiber.Ctx) error {
	ctx := c.UserContext()

	var f1 bson.M
	_ = c.BodyParser(&f1)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f1)

	fPtr := new(bson.M)
	_ = c.BodyParser(fPtr)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, fPtr)

	var f2 map[string]any
	_ = bson.UnmarshalExtJSON(c.Body(), false, &f2)
	// ruleid: go.nosql-injection
	_, _ = h.coll.DeleteOne(ctx, f2)

	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": "this.name == '" + c.Query("name") + "'"})

	// Safe Fiber v2: typed strings and typed struct.
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"id": c.Params("id"), "name": c.Query("name")})
	var typed LoginRequest
	_ = c.BodyParser(&typed)
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": typed.Username})
	return c.SendString("ok")
}

// Fiber v3: Bind().JSON/Body/All, chained WithAutoHandling, generic accessors, and safe forms.
func (h *MongoHandler) FiberV3Handlers(c fiberv3.Ctx) error {
	ctx := c.Context()

	var f1 bson.M
	_ = c.Bind().JSON(&f1)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, f1)

	var f2 map[string]any
	_ = c.Bind().Body(&f2)
	// ruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, f2)

	var f3 bson.M
	_ = c.Bind().WithAutoHandling().All(&f3)
	// ruleid: go.nosql-injection
	_, _ = h.coll.DeleteOne(ctx, f3)

	fPtr := new(bson.M)
	_ = c.Bind().JSON(fPtr)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, fPtr)

	fPtr2 := new(bson.M)
	_ = c.Bind().WithAutoHandling().JSON(fPtr2)
	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, fPtr2)

	// ruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": "this.name == '" + fiberv3.Query[string](c, "name") + "'"})

	// Safe Fiber v3: typed strings, numeric generics, typed struct, RespHeader.
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"name": fiberv3.Query[string](c, "name")})
	// ok: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{"$where": fmt.Sprintf("this.limit < %d", fiberv3.Query[int](c, "limit"))})
	var typed LoginRequest
	_ = c.Bind().JSON(&typed)
	// ok: go.nosql-injection
	_ = h.coll.FindOne(ctx, bson.M{"username": typed.Username})
	var resp bson.M
	_ = c.Bind().RespHeader(&resp)
	// ok: go.nosql-injection
	_, _ = h.coll.Find(ctx, resp)
	return c.SendString("ok")
}

// Test support: handlers inside a *testing.T function are skipped.
func TestMongoHandler(t *testing.T, coll *mongo.Collection) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var f bson.M
		_ = json.NewDecoder(r.Body).Decode(&f)
		// ok: go.nosql-injection
		_, _ = coll.Find(r.Context(), f)
		// ok: go.nosql-injection
		_, _ = coll.Find(r.Context(), bson.M{"$where": r.URL.Query().Get("js")})
	}))
	defer srv.Close()
}

// Known limits:
// - Dynamic map-literal keys (`bson.M{taintedKey: val}`) are not followed because OpenGrep parses
//   Go composite-literal keys as field names rather than variable reads.
// - Mixing a string-asserted (`x.(string)`) or `fmt.Sprint*` value with a raw untyped value in a
//   map variable merges `CLEAN_STR` onto the variable.
func (h *MongoHandler) KnownLimits(r *http.Request) {
	ctx := r.Context()
	key := r.URL.Query().Get("field")
	// todoruleid: go.nosql-injection
	_, _ = h.coll.Find(ctx, bson.M{key: "active"})

	var jMap map[string]any
	_ = json.NewDecoder(r.Body).Decode(&jMap)
	safeUser, _ := jMap["username"].(string)
	mixedFilter := bson.M{"username": safeUser, "role": jMap["role"]}
	// todoruleid: go.nosql-injection
	_ = h.coll.FindOne(ctx, mixedFilter)
	// todoruleid: go.nosql-injection
	_ = bson.M{"$match": mixedFilter}
}

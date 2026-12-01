package auth

import (
	"crypto/rsa"
	"errors"
	"net/url"
	"time"

	dgjwt "github.com/dgrijalva/jwt-go"
	jwtv3 "github.com/golang-jwt/jwt"
	jwtv4 "github.com/golang-jwt/jwt/v4"
	"github.com/golang-jwt/jwt/v5"
	jwa1 "github.com/lestrrat-go/jwx/jwa"
	jwxv1 "github.com/lestrrat-go/jwx/jwt"
	jwa2 "github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	jwxv2 "github.com/lestrrat-go/jwx/v2/jwt"
	jwa3 "github.com/lestrrat-go/jwx/v3/jwa"
	jwxv3 "github.com/lestrrat-go/jwx/v3/jwt"

	"example.com/other/tokens"
)

type CustomClaims struct {
	Role string `json:"role"`
	jwt.RegisteredClaims
}

type localParser struct {
	ValidMethods []string
}

func (localParser) ParseUnverified(raw string, claims any) (any, []string, error) {
	return nil, nil, nil
}

func makeParser() *jwt.Parser {
	return jwt.NewParser()
}

func verifyHelper(raw string, key []byte) error {
	_, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil })
	return err
}

// --- golang-jwt/jwt v5, v4, v3 and legacy dgrijalva/jwt-go: ParseUnverified ---

func UnverifiedDirectV5(raw string) (*jwt.Token, error) {
	claims := jwt.MapClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	return tok, err
}

func UnverifiedParserWithOptV5(raw string) (*jwt.Token, error) {
	claims := &CustomClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := jwt.NewParser(jwt.WithoutClaimsValidation()).ParseUnverified(raw, claims)
	return tok, err
}

func UnverifiedLocalVarV5(raw string) (*jwt.Token, error) {
	p := jwt.NewParser()
	claims := jwt.MapClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := p.ParseUnverified(raw, claims)
	return tok, err
}

func UnverifiedStructLitVar(raw string) (*jwt.Token, error) {
	p := &jwt.Parser{}
	claims := jwt.MapClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := p.ParseUnverified(raw, claims)
	return tok, err
}

func UnverifiedVarDecl(raw string) (*jwt.Token, error) {
	var p jwt.Parser
	claims := jwt.MapClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := p.ParseUnverified(raw, claims)
	return tok, err
}

func UnverifiedNewParserAlloc(raw string) (*jwt.Token, error) {
	p := new(jwt.Parser)
	claims := jwt.MapClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := p.ParseUnverified(raw, claims)
	return tok, err
}

func UnverifiedInlineStruct(raw string) (*jwt.Token, error) {
	claims := jwt.MapClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := (&jwt.Parser{}).ParseUnverified(raw, claims)
	return tok, err
}

func UnverifiedTypedParam(p *jwt.Parser, raw string) (*jwt.Token, error) {
	claims := jwt.MapClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := p.ParseUnverified(raw, claims)
	return tok, err
}

func UnverifiedTypedValueParam(p jwt.Parser, raw string) (*jwt.Token, error) {
	claims := jwt.MapClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := p.ParseUnverified(raw, claims)
	return tok, err
}

func UnverifiedV4(raw string) (*jwtv4.Token, error) {
	claims := jwtv4.MapClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := jwtv4.NewParser().ParseUnverified(raw, claims)
	return tok, err
}

func UnverifiedV3(raw string) (*jwtv3.Token, error) {
	p := new(jwtv3.Parser)
	claims := jwtv3.MapClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := p.ParseUnverified(raw, claims)
	return tok, err
}

func UnverifiedLegacyDgrijalva(raw string) (*dgjwt.Token, error) {
	claims := dgjwt.MapClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := (&dgjwt.Parser{}).ParseUnverified(raw, claims)
	return tok, err
}

func UnverifiedDifferentTokenVerified(rawA, rawB string, key []byte) error {
	claims := jwt.MapClaims{}
	// ruleid: go.jwt-unverified
	if _, _, err := jwt.NewParser().ParseUnverified(rawA, claims); err != nil {
		return err
	}
	// Verifying a different token does not verify rawA.
	// ok: go.jwt-unverified
	_, err := jwt.Parse(rawB, func(t *jwt.Token) (any, error) { return key, nil })
	return err
}

func UnverifiedFollowedByNonVerifyCall(raw string) (*jwt.Token, error) {
	claims := jwt.MapClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	if err != nil {
		return nil, err
	}
	// Passing raw to an unrelated Parse (url.Parse, time.Parse) does not verify the JWT signature.
	_, _ = url.Parse(raw)
	_, _ = time.Parse(time.RFC3339, raw)
	_, _ = tokens.Audit(raw)
	return tok, nil
}

func UnverifiedAfterConditionalVerify(raw string, key []byte, shouldVerify bool) (*jwt.Token, error) {
	if shouldVerify {
		// ok: go.jwt-unverified
		_, _ = jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil })
	}
	claims := jwt.MapClaims{}
	// Conditional verification before ParseUnverified does not guarantee raw was verified.
	// ruleid: go.jwt-unverified
	tok, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	return tok, err
}

func UnverifiedInElseBranch(raw string, verify bool, key []byte) (*jwt.Token, error) {
	if verify {
		// ok: go.jwt-unverified
		return jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil })
	}
	claims := jwt.MapClaims{}
	// ruleid: go.jwt-unverified
	tok, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	return tok, err
}

// --- golang-jwt/jwt: UnsafeAllowNoneSignatureType and SigningMethodNone ---

func AllowNoneInKeyfuncV5(raw string) (*jwt.Token, error) {
	return jwt.Parse(raw, func(t *jwt.Token) (any, error) {
		if t.Method == jwt.SigningMethodNone {
			// ruleid: go.jwt-unverified
			return jwt.UnsafeAllowNoneSignatureType, nil
		}
		return []byte("secret"), nil
	})
}

func AllowNoneInKeyfuncV4(raw string) (*jwtv4.Token, error) {
	claims := jwtv4.MapClaims{}
	return jwtv4.ParseWithClaims(raw, claims, func(t *jwtv4.Token) (any, error) {
		// ruleid: go.jwt-unverified
		return jwtv4.UnsafeAllowNoneSignatureType, nil
	})
}

func SignNoneLegacy(claims dgjwt.MapClaims) (string, error) {
	// ruleid: go.jwt-unverified
	tok := dgjwt.NewWithClaims(dgjwt.SigningMethodNone, claims)
	// ruleid: go.jwt-unverified
	return tok.SignedString(dgjwt.UnsafeAllowNoneSignatureType)
}

func NewNoneTokenV5() *jwt.Token {
	// ruleid: go.jwt-unverified
	return jwt.New(jwt.SigningMethodNone)
}

func NewWithClaimsNoneV5(claims jwt.MapClaims) *jwt.Token {
	// ruleid: go.jwt-unverified
	return jwt.NewWithClaims(jwt.SigningMethodNone, claims)
}

func NewWithClaimsNoneV4(claims jwtv4.MapClaims) *jwtv4.Token {
	// ruleid: go.jwt-unverified
	return jwtv4.NewWithClaims(jwtv4.SigningMethodNone, claims)
}

func ValidMethodsAllowsNoneString(raw string, key []byte) (*jwt.Token, error) {
	// ruleid: go.jwt-unverified
	return jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil }, jwt.WithValidMethods([]string{"HS256", "none"}))
}

func ValidMethodsAllowsNoneAlg(raw string, key []byte) (*jwt.Token, error) {
	// ruleid: go.jwt-unverified
	return jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil }, jwt.WithValidMethods([]string{jwt.SigningMethodNone.Alg()}))
}

func ParserStructValidMethodsNone(raw string, key []byte) (*jwtv4.Token, error) {
	// ruleid: go.jwt-unverified
	p := jwtv4.Parser{ValidMethods: []string{"none"}}
	return p.Parse(raw, func(t *jwtv4.Token) (any, error) { return key, nil })
}

func ParserStructValidMethodsNoneAlg(raw string, key []byte) (*jwtv4.Token, error) {
	// ruleid: go.jwt-unverified
	p := jwtv4.Parser{ValidMethods: []string{jwtv4.SigningMethodNone.Alg()}}
	return p.Parse(raw, func(t *jwtv4.Token) (any, error) { return key, nil })
}

func ParserAssignValidMethodsNonePtr(raw string, key []byte) (*jwtv4.Token, error) {
	p := &jwtv4.Parser{}
	// ruleid: go.jwt-unverified
	p.ValidMethods = []string{"HS256", "none"}
	return p.Parse(raw, func(t *jwtv4.Token) (any, error) { return key, nil })
}

func ParserAssignValidMethodsNoneVal(raw string, key []byte) (*jwtv4.Token, error) {
	var p jwtv4.Parser
	// ruleid: go.jwt-unverified
	p.ValidMethods = []string{"none"}
	return p.Parse(raw, func(t *jwtv4.Token) (any, error) { return key, nil })
}

func ParserAssignValidMethodsNoneAlgPtr(raw string, key []byte) (*jwtv4.Token, error) {
	p := &jwtv4.Parser{}
	// ruleid: go.jwt-unverified
	p.ValidMethods = []string{jwtv4.SigningMethodNone.Alg()}
	return p.Parse(raw, func(t *jwtv4.Token) (any, error) { return key, nil })
}

func ParserAssignValidMethodsNoneAlgVal(raw string, key []byte) (*jwtv4.Token, error) {
	var p jwtv4.Parser
	// ruleid: go.jwt-unverified
	p.ValidMethods = []string{jwtv4.SigningMethodNone.Alg()}
	return p.Parse(raw, func(t *jwtv4.Token) (any, error) { return key, nil })
}

func ParserAssignValidMethodsNewParser(raw string, key []byte) (*jwtv4.Token, error) {
	p := jwtv4.NewParser()
	// ruleid: go.jwt-unverified
	p.ValidMethods = []string{"none"}
	return p.Parse(raw, func(t *jwtv4.Token) (any, error) { return key, nil })
}

func ParserAssignValidMethodsNewParserAlg(raw string, key []byte) (*jwtv4.Token, error) {
	p := jwtv4.NewParser()
	// ruleid: go.jwt-unverified
	p.ValidMethods = []string{jwtv4.SigningMethodNone.Alg()}
	return p.Parse(raw, func(t *jwtv4.Token) (any, error) { return key, nil })
}

// --- lestrrat-go/jwx v2, v3, v1: WithVerify(false) and ParseInsecure ---

func JwxV2WithVerifyFalse(raw []byte) (jwxv2.Token, error) {
	// ruleid: go.jwt-unverified
	return jwxv2.Parse(raw, jwxv2.WithVerify(false))
}

func JwxV2ParseStringWithVerifyFalse(raw string) (jwxv2.Token, error) {
	// ruleid: go.jwt-unverified
	return jwxv2.ParseString(raw, jwxv2.WithVerify(false), jwxv2.WithValidate(false))
}

func JwxV2ParseInsecure(raw []byte) (jwxv2.Token, error) {
	// ruleid: go.jwt-unverified
	return jwxv2.ParseInsecure(raw)
}

func JwxV2OptionSliceWithVerifyFalse(raw []byte) (jwxv2.Token, error) {
	// ruleid: go.jwt-unverified
	opts := []jwxv2.ParseOption{jwxv2.WithVerify(false)}
	return jwxv2.Parse(raw, opts...)
}

func JwxV2ParseInsecureFollowedByNonVerifyOpt(raw []byte) (jwxv2.Token, error) {
	// ruleid: go.jwt-unverified
	if _, err := jwxv2.ParseInsecure(raw); err != nil {
		return nil, err
	}
	return jwxv2.Parse(raw, jwxv2.WithValidate(true))
}

func JwxV2WithVerifyFalseFollowedByNonVerifyOpt(raw []byte) (jwxv2.Token, error) {
	// ruleid: go.jwt-unverified
	if _, err := jwxv2.Parse(raw, jwxv2.WithVerify(false)); err != nil {
		return nil, err
	}
	return jwxv2.Parse(raw, jwxv2.WithValidate(true))
}

func JwxV3WithVerifyFalse(raw []byte) (jwxv3.Token, error) {
	// ruleid: go.jwt-unverified
	return jwxv3.Parse(raw, jwxv3.WithVerify(false))
}

func JwxV3ParseInsecure(raw []byte) (jwxv3.Token, error) {
	// ruleid: go.jwt-unverified
	return jwxv3.ParseInsecure(raw)
}

func JwxV1ParseInsecure(raw []byte) (jwxv1.Token, error) {
	// ruleid: go.jwt-unverified
	return jwxv1.ParseInsecure(raw)
}

// --- Safe uses (ok:) ---

func VerifiedParseV5(raw string, pubKey *rsa.PublicKey) (*jwt.Token, error) {
	// ok: go.jwt-unverified
	return jwt.Parse(raw, func(t *jwt.Token) (any, error) {
		if t.Method == jwt.SigningMethodNone {
			// Rejecting SigningMethodNone is safe.
			// ok: go.jwt-unverified
			return nil, errors.New("none algorithm not allowed")
		}
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return pubKey, nil
	}, jwt.WithValidMethods([]string{"RS256"}))
}

func VerifiedParseWithClaimsV5(raw string, pubKey *rsa.PublicKey) (*CustomClaims, error) {
	claims := &CustomClaims{}
	// ok: go.jwt-unverified
	_, err := jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		return pubKey, nil
	}, jwt.WithValidMethods([]string{"RS256", "ES256"}))
	return claims, err
}

func VerifiedWithoutClaimsValidation(raw string, pubKey *rsa.PublicKey) (*jwt.Token, error) {
	// WithoutClaimsValidation still verifies the cryptographic signature.
	// ok: go.jwt-unverified
	return jwt.Parse(raw, func(t *jwt.Token) (any, error) {
		return pubKey, nil
	}, jwt.WithoutClaimsValidation())
}

func VerifiedParserWithoutClaimsValidation(raw string, pubKey *rsa.PublicKey) (*jwt.Token, error) {
	// ok: go.jwt-unverified
	return jwt.NewParser(jwt.WithoutClaimsValidation()).Parse(raw, func(t *jwt.Token) (any, error) {
		return pubKey, nil
	})
}

func SignedWithStrongMethod(claims jwt.MapClaims, key []byte) (string, error) {
	// ok: go.jwt-unverified
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(key)
}

func PreParseThenVerifySameToken(raw string, lookupKey func(string) ([]byte, error)) (*CustomClaims, error) {
	unverified := &CustomClaims{}
	// Safe: raw is verified with ParseWithClaims in the same function.
	// ok: go.jwt-unverified
	if _, _, err := jwt.NewParser().ParseUnverified(raw, unverified); err != nil {
		return nil, err
	}
	key, err := lookupKey(unverified.Issuer)
	if err != nil {
		return nil, err
	}
	verified := &CustomClaims{}
	// ok: go.jwt-unverified
	if _, err := jwt.ParseWithClaims(raw, verified, func(t *jwt.Token) (any, error) {
		return key, nil
	}); err != nil {
		return nil, err
	}
	return verified, nil
}

func PreParseThenParserVerifySameToken(raw string, key []byte) (*jwt.Token, error) {
	p := jwt.NewParser()
	claims := jwt.MapClaims{}
	// ok: go.jwt-unverified
	if _, _, err := p.ParseUnverified(raw, claims); err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return p.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil })
}

func PreParseDirectThenVerify(raw string, key []byte) (*jwt.Token, error) {
	claims := jwt.MapClaims{}
	// ok: go.jwt-unverified
	_, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	if err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil })
}

func PreParseDirectThenIfVerify(raw string, key []byte) error {
	claims := jwt.MapClaims{}
	// ok: go.jwt-unverified
	_, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	if err != nil {
		return err
	}
	// ok: go.jwt-unverified
	if _, err := jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) { return key, nil }); err != nil {
		return err
	}
	return nil
}

func VerifyDirectThenExtract(raw string, key []byte) (*jwt.Token, error) {
	// ok: go.jwt-unverified
	_, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil })
	if err != nil {
		return nil, err
	}
	claims := jwt.MapClaims{}
	// ok: go.jwt-unverified
	tok, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	return tok, err
}

func VerifyThenExtractSameToken(raw string, key []byte) (*jwt.Token, error) {
	// ok: go.jwt-unverified
	if _, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil }); err != nil {
		return nil, err
	}
	claims := jwt.MapClaims{}
	// ok: go.jwt-unverified
	tok, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	return tok, err
}

func JwxV2VerifiedWithKey(raw []byte, pubKey *rsa.PublicKey) (jwxv2.Token, error) {
	// ok: go.jwt-unverified
	return jwxv2.Parse(raw, jwxv2.WithKey(jwa2.RS256, pubKey))
}

func JwxV2VerifiedWithKeySetNoValidate(raw []byte, ks jwk.Set) (jwxv2.Token, error) {
	// WithValidate(false) skips claims checks, not signature verification.
	// ok: go.jwt-unverified
	return jwxv2.Parse(raw, jwxv2.WithKeySet(ks), jwxv2.WithValidate(false))
}

func JwxV2VerifiedExplicitTrue(raw []byte, pubKey *rsa.PublicKey) (jwxv2.Token, error) {
	// ok: go.jwt-unverified
	return jwxv2.Parse(raw, jwxv2.WithVerify(true), jwxv2.WithKey(jwa2.RS256, pubKey))
}

func JwxV3VerifiedWithKey(raw []byte, pubKey *rsa.PublicKey) (jwxv3.Token, error) {
	// ok: go.jwt-unverified
	return jwxv3.Parse(raw, jwxv3.WithKey(jwa3.RS256(), pubKey))
}

func JwxV1VerifiedTwoArgWithVerify(raw []byte, pubKey *rsa.PublicKey) (jwxv1.Token, error) {
	// In jwx v1, WithVerify(alg, key) enables signature verification.
	// ok: go.jwt-unverified
	return jwxv1.Parse(raw, jwxv1.WithVerify(jwa1.RS256, pubKey))
}

func JwxV2PreParseInsecureThenVerify(raw []byte, lookup func(string) (*rsa.PublicKey, error)) (jwxv2.Token, error) {
	// Safe: the same token is verified with WithKey in the same function.
	// ok: go.jwt-unverified
	peek, err := jwxv2.ParseInsecure(raw)
	if err != nil {
		return nil, err
	}
	pubKey, err := lookup(peek.Issuer())
	if err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return jwxv2.Parse(raw, jwxv2.WithKey(jwa2.RS256, pubKey))
}

func JwxV2PreParseInsecureIfThenVerify(raw []byte, ks jwk.Set) (jwxv2.Token, error) {
	// ok: go.jwt-unverified
	if _, err := jwxv2.ParseInsecure(raw); err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return jwxv2.Parse(raw, jwxv2.WithKeySet(ks))
}

func JwxV2PreParseWithVerifyFalseDirectThenVerify(raw []byte, pubKey *rsa.PublicKey) (jwxv2.Token, error) {
	// ok: go.jwt-unverified
	_, err := jwxv2.Parse(raw, jwxv2.WithVerify(false))
	if err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return jwxv2.Parse(raw, jwxv2.WithKey(jwa2.RS256, pubKey))
}

func PreParseIfThenJwtParse(raw string, key []byte) (*jwt.Token, error) {
	claims := jwt.MapClaims{}
	// ok: go.jwt-unverified
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil })
}

func PreParseDirectParserThenParse(raw string, key []byte) (*jwt.Token, error) {
	p := jwt.NewParser()
	claims := jwt.MapClaims{}
	// ok: go.jwt-unverified
	_, _, err := p.ParseUnverified(raw, claims)
	if err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return p.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil })
}

func PreParseDirectParserThenParseWithClaims(raw string, key []byte) (*jwt.Token, error) {
	p := jwt.NewParser()
	claims := jwt.MapClaims{}
	// ok: go.jwt-unverified
	_, _, err := p.ParseUnverified(raw, claims)
	if err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return p.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) { return key, nil })
}

func PreParseIfParserThenParseWithClaims(raw string, key []byte) (*jwt.Token, error) {
	p := jwt.NewParser()
	claims := jwt.MapClaims{}
	// ok: go.jwt-unverified
	if _, _, err := p.ParseUnverified(raw, claims); err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return p.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) { return key, nil })
}

func VerifyDirectWithClaimsThenExtract(raw string, key []byte) (*jwt.Token, error) {
	claims := jwt.MapClaims{}
	// ok: go.jwt-unverified
	_, err := jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) { return key, nil })
	if err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	tok, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	return tok, err
}

func VerifyIfWithClaimsThenExtract(raw string, key []byte) (*jwt.Token, error) {
	claims := jwt.MapClaims{}
	// ok: go.jwt-unverified
	if _, err := jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) { return key, nil }); err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	tok, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	return tok, err
}

func JwxV2VerifyDirectThenParseInsecure(raw []byte, pubKey *rsa.PublicKey) (jwxv2.Token, error) {
	// ok: go.jwt-unverified
	_, err := jwxv2.Parse(raw, jwxv2.WithKey(jwa2.RS256, pubKey))
	if err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return jwxv2.ParseInsecure(raw)
}

func JwxV2VerifyIfThenParseInsecure(raw []byte, ks jwk.Set) (jwxv2.Token, error) {
	// ok: go.jwt-unverified
	if _, err := jwxv2.Parse(raw, jwxv2.WithKeySet(ks)); err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return jwxv2.ParseInsecure(raw)
}

func JwxV2VerifyDirectThenWithVerifyFalse(raw []byte, pubKey *rsa.PublicKey) (jwxv2.Token, error) {
	// ok: go.jwt-unverified
	_, err := jwxv2.Parse(raw, jwxv2.WithKey(jwa2.RS256, pubKey))
	if err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return jwxv2.Parse(raw, jwxv2.WithVerify(false))
}

func JwxV2VerifyIfThenWithVerifyFalse(raw []byte, ks jwk.Set) (jwxv2.Token, error) {
	// ok: go.jwt-unverified
	if _, err := jwxv2.Parse(raw, jwxv2.WithKeySet(ks)); err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return jwxv2.Parse(raw, jwxv2.WithVerify(false))
}

func JwxV2PreParseWithVerifyFalseThenVerify(raw []byte, ks jwk.Set) (jwxv2.Token, error) {
	// ok: go.jwt-unverified
	if _, err := jwxv2.Parse(raw, jwxv2.WithVerify(false)); err != nil {
		return nil, err
	}
	// ok: go.jwt-unverified
	return jwxv2.Parse(raw, jwxv2.WithKeySet(ks))
}

func LookAlikes(raw []byte, s string) {
	var lp localParser
	// ok: go.jwt-unverified
	lp.ValidMethods = []string{"none"}
	// ok: go.jwt-unverified
	_, _, _ = lp.ParseUnverified(s, nil)
	// ok: go.jwt-unverified
	_, _ = tokens.ParseInsecure(raw)
	// ok: go.jwt-unverified
	_ = tokens.WithVerify(false)
}

// --- Known limits ---

func KnownLimits(raw string, rawBytes []byte, key []byte) error {
	// A *jwt.Parser returned by another function has no local type in OpenGrep.
	p := makeParser()
	claims := jwt.MapClaims{}
	// todoruleid: go.jwt-unverified
	_, _, _ = p.ParseUnverified(raw, claims)

	// A boolean variable holding false passed to WithVerify is not followed.
	verify := false
	// todoruleid: go.jwt-unverified
	_, _ = jwxv2.Parse(rawBytes, jwxv2.WithVerify(verify))

	// Verification delegated to a separate helper function is not tracked across calls.
	if err := verifyHelper(raw, key); err != nil {
		return err
	}
	// todook: go.jwt-unverified
	_, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	return err
}

func KnownLimitSliceVar(raw string, key []byte) (*jwt.Token, error) {
	// A local slice variable passed to WithValidMethods is not followed.
	methods := []string{"HS256", "none"}
	// todoruleid: go.jwt-unverified
	return jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil }, jwt.WithValidMethods(methods))
}

func KnownLimitConditionalVerifyAfter(raw string, key []byte, shouldVerify bool) (*jwt.Token, error) {
	claims := jwt.MapClaims{}
	// A conditional jwt.Parse call later in the same function matches the same-function exclusion.
	// todoruleid: go.jwt-unverified
	tok, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	if err != nil {
		return nil, err
	}
	if shouldVerify {
		_, _ = jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil })
	}
	return tok, nil
}

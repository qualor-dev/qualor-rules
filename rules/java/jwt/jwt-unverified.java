package com.acme.auth;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwe;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwt;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.JwtParserBuilder;
import io.jsonwebtoken.Jwts;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import javax.crypto.SecretKey;

public class JwtHandling {

    // JJWT: unsecured(), parseUnsecuredClaims, parseUnsecuredContent, deprecated parseClaimsJwt/parseContentJwt,
    // and generic parse(token) without accept(Jws.*)/accept(Jwe.*).
    void jjwtUnsafe(String token, JwtParser parser, JwtParserBuilder builder, SecretKey key) {
        // ruleid: java.jwt-unverified
        builder.unsecured().build();
        // ruleid: java.jwt-unverified
        Jwts.parser().unsecured().build();
        var localBuilder = Jwts.parser();
        // ruleid: java.jwt-unverified
        localBuilder.unsecured();
        var configuredBuilder = Jwts.parser().verifyWith(key);
        // ruleid: java.jwt-unverified
        configuredBuilder.unsecured();

        // Chained unsecured() + parseUnsecured* reports once (not duplicated).
        // ruleid: java.jwt-unverified
        Jwts.parser().unsecured().build().parseUnsecuredClaims(token);
        // ruleid: java.jwt-unverified
        Jwts.parser().unsecured().build().parseUnsecuredContent(token);

        // ruleid: java.jwt-unverified
        parser.parseUnsecuredClaims(token);
        // ruleid: java.jwt-unverified
        parser.parseUnsecuredContent(token);
        // ruleid: java.jwt-unverified
        Jwts.parser().build().parseUnsecuredClaims(token);
        // ruleid: java.jwt-unverified
        Jwts.parser().build().parseUnsecuredContent(token);

        // ruleid: java.jwt-unverified
        parser.parseClaimsJwt(token);
        // ruleid: java.jwt-unverified
        parser.parseContentJwt(token);
        // ruleid: java.jwt-unverified
        Jwts.parser().setSigningKey(key).parseClaimsJwt(token);
        // ruleid: java.jwt-unverified
        Jwts.parser().setSigningKey(key).parseContentJwt(token);
        // ruleid: java.jwt-unverified
        Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJwt(token);
        // ruleid: java.jwt-unverified
        Jwts.parserBuilder().setSigningKey(key).build().parseContentJwt(token);

        // Generic parse(token) accepts alg:none in 0.11.x and does not assert Jws/Jwe without accept().
        // ruleid: java.jwt-unverified
        parser.parse(token);
        // ruleid: java.jwt-unverified
        Jwts.parser().setSigningKey(key).parse(token);
        // ruleid: java.jwt-unverified
        Jwts.parserBuilder().setSigningKey(key).build().parse(token);
        // ruleid: java.jwt-unverified
        Jwt<?, ?> raw = Jwts.parser().verifyWith(key).build().parse(token);
        System.out.println(raw.getPayload());

        var builtParser = Jwts.parser().verifyWith(key).build();
        // ruleid: java.jwt-unverified
        builtParser.parseUnsecuredClaims(token);
        // ruleid: java.jwt-unverified
        builtParser.parseUnsecuredContent(token);
        // ruleid: java.jwt-unverified
        builtParser.parse(token);

        var legacyParser = Jwts.parserBuilder().setSigningKey(key).build();
        // ruleid: java.jwt-unverified
        legacyParser.parseClaimsJwt(token);
        // ruleid: java.jwt-unverified
        legacyParser.parseContentJwt(token);
        // ruleid: java.jwt-unverified
        legacyParser.parse(token);
    }

    // Auth0 java-jwt: Algorithm.none() and decode/decodeJwt without verify in the same method.
    String auth0UnsafeAlgorithm(String subject) {
        // ruleid: java.jwt-unverified
        Algorithm none = Algorithm.none();
        return JWT.create().withSubject(subject).sign(none);
    }

    DecodedJWT auth0UnsafeRequireNone(String token) {
        // ruleid: java.jwt-unverified
        JWTVerifier verifier = JWT.require(Algorithm.none()).build();
        return verifier.verify(token);
    }

    String auth0DecodeWithoutVerify(String token) {
        // ruleid: java.jwt-unverified
        DecodedJWT jwt = JWT.decode(token);
        return jwt.getSubject();
    }

    String auth0DecodeJwtWithoutVerify(String token, JWT decoder) {
        // ruleid: java.jwt-unverified
        DecodedJWT jwt = decoder.decodeJwt(token);
        return jwt.getSubject();
    }

    String auth0NewJwtDecodeWithoutVerify(String token) {
        // ruleid: java.jwt-unverified
        DecodedJWT jwt = new JWT().decodeJwt(token);
        return jwt.getSubject();
    }

    // Nimbus JOSE+JWT: PlainJWT.parse and SignedJWT.parse whose claims/payload are read without verify().
    JWTClaimsSet nimbusPlainJwt(String token) throws ParseException {
        // ruleid: java.jwt-unverified
        PlainJWT plain = PlainJWT.parse(token);
        return plain.getJWTClaimsSet();
    }

    JWTClaimsSet nimbusSignedJwtUnverifiedClaims(String token) throws ParseException {
        SignedJWT signed = SignedJWT.parse(token);
        // ruleid: java.jwt-unverified
        return signed.getJWTClaimsSet();
    }

    Payload nimbusSignedJwtUnverifiedPayload(String token) throws ParseException {
        var signed = SignedJWT.parse(token);
        // ruleid: java.jwt-unverified
        return signed.getPayload();
    }

    JWTClaimsSet nimbusSignedJwtChainedClaims(String token) throws ParseException {
        // ruleid: java.jwt-unverified
        return SignedJWT.parse(token).getJWTClaimsSet();
    }

    Payload nimbusSignedJwtChainedPayload(String token) throws ParseException {
        // ruleid: java.jwt-unverified
        return SignedJWT.parse(token).getPayload();
    }

    JWTClaimsSet nimbusIgnoredOtherVerifyDoesNotSuppressChained(String token, JWSVerifier verifier)
            throws ParseException, JOSEException {
        SignedJWT other = SignedJWT.parse(token);
        other.verify(verifier);
        // ruleid: java.jwt-unverified
        return SignedJWT.parse(token).getJWTClaimsSet();
    }

    // Safe JJWT usages.
    void jjwtSafe(String token, JwtParser parser, SecretKey key, PublicKey pubKey) {
        // ok: java.jwt-unverified
        Jws<Claims> signedClaims = parser.parseSignedClaims(token);
        // ok: java.jwt-unverified
        parser.parseSignedContent(token);
        // ok: java.jwt-unverified
        parser.parseEncryptedClaims(token);
        // ok: java.jwt-unverified
        parser.parseEncryptedContent(token);
        // ok: java.jwt-unverified
        Jwts.parser().verifyWith(key).build().parseSignedClaims(token);
        // ok: java.jwt-unverified
        Jwts.parser().verifyWith(pubKey).build().parseSignedContent(token);
        // ok: java.jwt-unverified
        Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token);
        // ok: java.jwt-unverified
        Jwts.parserBuilder().setSigningKey(key).build().parsePlaintextJws(token);

        // parse(token) accepted as Jws or Jwe.
        // ok: java.jwt-unverified
        Jws<Claims> acceptedChained = Jwts.parser().verifyWith(key).build().parse(token).accept(Jws.CLAIMS);
        // ok: java.jwt-unverified
        Jwe<Claims> acceptedJwe = parser.parse(token).accept(Jwe.CLAIMS);
        // ok: java.jwt-unverified
        Jwt<?, ?> parsed = Jwts.parser().verifyWith(key).build().parse(token);
        Jws<Claims> checked = parsed.accept(Jws.CLAIMS);
        // ok: java.jwt-unverified
        Jwt<?, ?> parsedJwe = parser.parse(token);
        Jwe<byte[]> checkedJwe = parsedJwe.accept(Jwe.CONTENT);
        System.out.println(signedClaims + " " + acceptedChained + " " + acceptedJwe + " " + checked + " " + checkedJwe);
    }

    Jws<Claims> jjwtSafeReturnAccept(String token, JwtParser parser) {
        // ok: java.jwt-unverified
        Jwt<?, ?> parsed = parser.parse(token);
        return parsed.accept(Jws.CLAIMS);
    }

    // Safe Auth0 java-jwt usages.
    DecodedJWT auth0SafeDirectVerify(String token, RSAPublicKey publicKey) {
        Algorithm alg = Algorithm.RSA256(publicKey, null);
        // ok: java.jwt-unverified
        return JWT.require(alg).withIssuer("auth0").build().verify(token);
    }

    DecodedJWT auth0SafeDecodeThenVerifyString(String token, KeyStore keys) {
        // Decode to read kid, then verify in the same method.
        // ok: java.jwt-unverified
        DecodedJWT unverified = JWT.decode(token);
        Algorithm alg = Algorithm.RSA256(keys.find(unverified.getKeyId()), null);
        return JWT.require(alg).build().verify(token);
    }

    DecodedJWT auth0SafeDecodeThenVerifyDecoded(String token, JWT decoder, KeyStore keys) {
        // ok: java.jwt-unverified
        DecodedJWT unverified = decoder.decodeJwt(token);
        Algorithm alg = Algorithm.RSA256(keys.find(unverified.getKeyId()), null);
        return JWT.require(alg).build().verify(unverified);
    }

    void auth0SafeDecodeThenAlgVerify(String token, KeyStore keys) {
        // ok: java.jwt-unverified
        DecodedJWT unverified = JWT.decode(token);
        Algorithm alg = Algorithm.RSA256(keys.find(unverified.getKeyId()), null);
        alg.verify(unverified);
    }

    // Safe Nimbus JOSE+JWT usages.
    JWTClaimsSet nimbusSafeVerify(String token, JWSVerifier verifier) throws ParseException, JOSEException {
        SignedJWT signed = SignedJWT.parse(token);
        if (!signed.verify(verifier)) {
            throw new SecurityException("invalid signature");
        }
        // ok: java.jwt-unverified
        return signed.getJWTClaimsSet();
    }

    Payload nimbusSafeVerifyPayload(String token, JWSVerifier verifier) throws ParseException, JOSEException {
        SignedJWT signed = SignedJWT.parse(token);
        if (signed.verify(verifier)) {
            // ok: java.jwt-unverified
            return signed.getPayload();
        }
        throw new SecurityException("invalid signature");
    }

    JWTClaimsSet nimbusSafeVerifyLocalFlag(String token, JWSVerifier verifier) throws ParseException, JOSEException {
        SignedJWT signed = SignedJWT.parse(token);
        boolean ok = signed.verify(verifier);
        if (!ok) {
            throw new SecurityException("invalid signature");
        }
        // ok: java.jwt-unverified
        return signed.getJWTClaimsSet();
    }

    JWTClaimsSet nimbusSafeCompoundAndTernary(String token, JWSVerifier verifier, boolean active, boolean notExpired)
            throws ParseException, JOSEException {
        SignedJWT first = SignedJWT.parse(token);
        if (active && first.verify(verifier)) {
            // ok: java.jwt-unverified
            return first.getJWTClaimsSet();
        }
        SignedJWT second = SignedJWT.parse(token);
        if (second.verify(verifier) && notExpired) {
            // ok: java.jwt-unverified
            return second.getJWTClaimsSet();
        }
        SignedJWT third = SignedJWT.parse(token);
        if (!active || !third.verify(verifier)) {
            throw new SecurityException("invalid");
        }
        // ok: java.jwt-unverified
        third.getJWTClaimsSet();
        SignedJWT fourth = SignedJWT.parse(token);
        if (!fourth.verify(verifier))
            throw new SecurityException("invalid");
        // ok: java.jwt-unverified
        fourth.getPayload();
        SignedJWT fifth = SignedJWT.parse(token);
        boolean valid = active && fifth.verify(verifier);
        if (!valid) {
            throw new SecurityException("invalid");
        }
        // ok: java.jwt-unverified
        return fifth.getJWTClaimsSet();
    }

    JWTClaimsSet nimbusSafeReturnTernaryClaims(String token, JWSVerifier verifier)
            throws ParseException, JOSEException {
        SignedJWT signed = SignedJWT.parse(token);
        // ok: java.jwt-unverified
        return signed.verify(verifier) ? signed.getJWTClaimsSet() : null;
    }

    Payload nimbusSafeReturnTernaryPayload(String token, JWSVerifier verifier, boolean active)
            throws ParseException, JOSEException {
        SignedJWT signed = SignedJWT.parse(token);
        // ok: java.jwt-unverified
        return active && signed.verify(verifier) ? signed.getPayload() : null;
    }

    JWTClaimsSet nimbusSafeChainedBeforeVerify(String token, KeyStore keys, JWSVerifier verifier)
            throws ParseException, JOSEException {
        // ok: java.jwt-unverified
        String issuer = SignedJWT.parse(token).getJWTClaimsSet().getIssuer();
        SignedJWT signed = SignedJWT.parse(token);
        if (!signed.verify(verifier)) {
            throw new SecurityException("bad sig for " + issuer);
        }
        // ok: java.jwt-unverified
        return signed.getJWTClaimsSet();
    }

    JWTClaimsSet nimbusSafeChainedBeforePositiveVerify(String token, JWSVerifier verifier)
            throws ParseException, JOSEException {
        // ok: java.jwt-unverified
        String issuer = SignedJWT.parse(token).getJWTClaimsSet().getIssuer();
        SignedJWT signed = SignedJWT.parse(token);
        if (signed.verify(verifier)) {
            // ok: java.jwt-unverified
            return signed.getJWTClaimsSet();
        }
        throw new SecurityException("bad sig for " + issuer);
    }

    JWTClaimsSet nimbusSafeChainedBeforeLocalVerify(String token, JWSVerifier verifier)
            throws ParseException, JOSEException {
        // ok: java.jwt-unverified
        String issuer = SignedJWT.parse(token).getJWTClaimsSet().getIssuer();
        SignedJWT signed = SignedJWT.parse(token);
        boolean verified = signed.verify(verifier);
        if (!verified) {
            throw new SecurityException("bad sig for " + issuer);
        }
        // ok: java.jwt-unverified
        return signed.getJWTClaimsSet();
    }

    DecodedJWT nimbusSafeChainedBeforeAuth0Verify(String token, JWTVerifier auth0Verifier) throws ParseException {
        // ok: java.jwt-unverified
        String issuer = SignedJWT.parse(token).getJWTClaimsSet().getIssuer();
        System.out.println(issuer);
        return auth0Verifier.verify(token);
    }

    void nimbusSafeChainedBeforeAuth0AlgVerify(String token, Algorithm alg) throws ParseException {
        // ok: java.jwt-unverified
        String issuer = SignedJWT.parse(token).getJWTClaimsSet().getIssuer();
        System.out.println(issuer);
        alg.verify(JWT.decode(token));
    }

    DecodedJWT nimbusSafeChainedBeforeAuth0RequireVerify(String token, Algorithm alg) throws ParseException {
        // ok: java.jwt-unverified
        String issuer = SignedJWT.parse(token).getJWTClaimsSet().getIssuer();
        System.out.println(issuer);
        return JWT.require(alg).build().verify(token);
    }

    JWTClaimsSet nimbusSafeProcessor(String token, ConfigurableJWTProcessor<SecurityContext> processor)
            throws Exception {
        // ok: java.jwt-unverified
        return processor.process(token, null);
    }

    JWTClaimsSet nimbusSafeParseThenProcessor(String token, ConfigurableJWTProcessor<SecurityContext> processor)
            throws Exception {
        SignedJWT signed = SignedJWT.parse(token);
        // ok: java.jwt-unverified
        return processor.process(signed, null);
    }

    String nimbusSafeHeaderOnly(String token) throws ParseException {
        SignedJWT signed = SignedJWT.parse(token);
        // Header inspection only (no claims or payload read).
        // ok: java.jwt-unverified
        return signed.getHeader().getKeyID();
    }

    JWTClaimsSet nimbusAlreadyVerifiedParam(SignedJWT alreadyVerified) throws ParseException {
        // Caller parsed and verified the SignedJWT before passing it in.
        // ok: java.jwt-unverified
        return alreadyVerified.getJWTClaimsSet();
    }

    // Look-alikes of other classes.
    void lookAlikes(OtherParser other, String token) {
        // ok: java.jwt-unverified
        other.parse(token);
        // ok: java.jwt-unverified
        other.parseUnsecuredClaims(token);
        // ok: java.jwt-unverified
        other.parseUnsecuredContent(token);
        // ok: java.jwt-unverified
        other.parseClaimsJwt(token);
        // ok: java.jwt-unverified
        other.parseContentJwt(token);
        // ok: java.jwt-unverified
        other.unsecured();
        // ok: java.jwt-unverified
        other.decode(token);
    }

    // Known limits.
    // Auth0 decode in a helper method whose caller verifies is still reported (`todook:`).
    DecodedJWT auth0DecodeHelperForCallerVerify(String token) {
        // todook: java.jwt-unverified
        return JWT.decode(token);
    }

    // Nimbus SignedJWT.verify(verifier) whose return value is completely ignored is reported.
    JWTClaimsSet nimbusIgnoredVerifyResult(String token, JWSVerifier verifier) throws ParseException, JOSEException {
        SignedJWT signed = SignedJWT.parse(token);
        signed.verify(verifier);
        // ruleid: java.jwt-unverified
        return signed.getJWTClaimsSet();
    }

    // Nimbus SignedJWT.verify(verifier) assigned to an unchecked local variable is not distinguished (`todoruleid:`).
    JWTClaimsSet nimbusUncheckedLocalVerifyResult(String token, JWSVerifier verifier)
            throws ParseException, JOSEException {
        SignedJWT signed = SignedJWT.parse(token);
        boolean unused = signed.verify(verifier);
        // todoruleid: java.jwt-unverified
        return signed.getJWTClaimsSet();
    }

    // Verifying a different token in the same method is not distinguished from verifying the decoded token (`todoruleid:`).
    String auth0VerifyOtherTokenInSameMethod(String token, String otherToken, JWTVerifier verifier) {
        verifier.verify(otherToken);
        // todoruleid: java.jwt-unverified
        return JWT.decode(token).getSubject();
    }

    // Nimbus JWTParser.parse is not reported (can return SignedJWT/EncryptedJWT or inspect client tokens) (`todoruleid:`).
    JWTClaimsSet nimbusJwtParserUnverified(String token) throws ParseException {
        com.nimbusds.jwt.JWT parsed = JWTParser.parse(token);
        // todoruleid: java.jwt-unverified
        return parsed.getJWTClaimsSet();
    }

    JWTClaimsSet nimbusJwtParserChainedUnverified(String token) throws ParseException {
        // todoruleid: java.jwt-unverified
        return JWTParser.parse(token).getJWTClaimsSet();
    }

    interface KeyStore {
        RSAPublicKey find(String kid);
    }
}

class ConstructorJwtHandling {
    private final String subject;
    private final JWTClaimsSet claims;

    // Safe Auth0 decode + verify inside a constructor.
    ConstructorJwtHandling(String token, JWTVerifier verifier) {
        // ok: java.jwt-unverified
        DecodedJWT unverified = JWT.decode(token);
        verifier.verify(token);
        this.subject = unverified.getSubject();
        this.claims = null;
    }

    // Safe Nimbus SignedJWT.parse + verify inside a constructor.
    public ConstructorJwtHandling(String token, JWSVerifier verifier) throws ParseException, JOSEException {
        SignedJWT signed = SignedJWT.parse(token);
        if (!signed.verify(verifier)) {
            throw new SecurityException("invalid signature");
        }
        // ok: java.jwt-unverified
        this.claims = signed.getJWTClaimsSet();
        this.subject = this.claims.getSubject();
    }

    // Unverified constructor in the same class MUST still be reported (no cross-constructor suppression).
    ConstructorJwtHandling(String token) throws ParseException {
        // ruleid: java.jwt-unverified
        DecodedJWT decoded = JWT.decode(token);
        SignedJWT signed = SignedJWT.parse(token);
        // ruleid: java.jwt-unverified
        this.claims = signed.getJWTClaimsSet();
        this.subject = decoded.getSubject();
    }

    // Unverified sibling method in the same class MUST still be reported (no class-body suppression).
    String siblingUnverified(String token) throws ParseException {
        // ruleid: java.jwt-unverified
        DecodedJWT decoded = JWT.decode(token);
        SignedJWT signed = SignedJWT.parse(token);
        // ruleid: java.jwt-unverified
        System.out.println(signed.getJWTClaimsSet());
        return decoded.getSubject() + subject + claims;
    }
}

class OtherParser {
    void parse(String s) {}
    void parseUnsecuredClaims(String s) {}
    void parseUnsecuredContent(String s) {}
    void parseClaimsJwt(String s) {}
    void parseContentJwt(String s) {}
    void unsecured() {}
    void decode(String s) {}
}

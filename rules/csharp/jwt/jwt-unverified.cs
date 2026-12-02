using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Threading.Tasks;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

// Top-level statements: reading a JWT header and validating in top-level scope or a top-level
// Minimal API lambda is safe.
var topJwtHandler = new JwtSecurityTokenHandler();
var topJsonHandler = new JsonWebTokenHandler();
var topParams = new TokenValidationParameters();
Func<string> topSyncLambda = () =>
{
    topJwtHandler.ValidateToken("eyJ.eyJ.sig", topParams, out _);
    // ok: csharp.jwt-unverified
    return topJwtHandler.ReadJwtToken("eyJ.eyJ.sig").Subject;
};
Func<Task<string>> topAsyncLambda = async () =>
{
    await topJsonHandler.ValidateTokenAsync("eyJ.eyJ.sig", topParams);
    // ok: csharp.jwt-unverified
    return topJsonHandler.ReadJsonWebToken("eyJ.eyJ.sig").Subject;
};

// ok: csharp.jwt-unverified
var topHeader = topJwtHandler.ReadJwtToken("eyJ.eyJ.sig").Header;
topJwtHandler.ValidateToken("eyJ.eyJ.sig", topParams, out _);
// ok: csharp.jwt-unverified
var topPreview = topJsonHandler.ReadJsonWebToken("eyJ.eyJ.sig");
_ = topJsonHandler.ValidateTokenAsync("eyJ.eyJ.sig", topParams);
_ = (topHeader, topPreview, topSyncLambda, topAsyncLambda);

public class UnsafeJwtValidation
{
    public TokenValidationParameters DisableSignedTokensInline()
    {
        // ruleid: csharp.jwt-unverified
        return new TokenValidationParameters { RequireSignedTokens = false };
    }

    public TokenValidationParameters DisableSignedTokensMultiLine()
    {
        return new TokenValidationParameters
        {
            ValidateIssuer = true,
            // ruleid: csharp.jwt-unverified
            RequireSignedTokens = false,
        };
    }

    public void DisableSignedTokensAssignment(TokenValidationParameters parameters)
    {
        // ruleid: csharp.jwt-unverified
        parameters.RequireSignedTokens = false;
    }

    public void DisableSignedTokensFromLocal(TokenValidationParameters parameters)
    {
        var requireSigned = false;
        // ruleid: csharp.jwt-unverified
        parameters.RequireSignedTokens = requireSigned;
    }

    public TokenValidationParameters DisableSignedTokensQualified()
    {
        // ruleid: csharp.jwt-unverified
        return new Microsoft.IdentityModel.Tokens.TokenValidationParameters { RequireSignedTokens = false };
    }

    public void ParseOnlyJwtSecurityTokenLambda(TokenValidationParameters parameters)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) => new JwtSecurityToken(token);
    }

    public void ParseOnlyJsonWebTokenLambda(TokenValidationParameters parameters)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) => new JsonWebToken(token);
    }

    public TokenValidationParameters ParseOnlyInInitializer()
    {
        return new TokenValidationParameters
        {
            // ruleid: csharp.jwt-unverified
            SignatureValidator = (token, _) => new JwtSecurityToken(token),
        };
    }

    public TokenValidationParameters ParseOnlyJsonWebTokenInInitializer()
    {
        return new TokenValidationParameters
        {
            // ruleid: csharp.jwt-unverified
            SignatureValidator = (token, _) => new JsonWebToken(token),
        };
    }

    public void ParseOnlyViaHandlerReadJwt(TokenValidationParameters parameters, JwtSecurityTokenHandler handler)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) => handler.ReadJwtToken(token);
    }

    public void ParseOnlyViaInlineHandlerReadJwt(TokenValidationParameters parameters)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) => new JwtSecurityTokenHandler().ReadJwtToken(token);
    }

    public void ParseOnlyViaHandlerReadJsonWebToken(TokenValidationParameters parameters, JsonWebTokenHandler handler)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) => handler.ReadJsonWebToken(token);
    }

    public void ParseOnlyViaInlineHandlerReadJsonWebToken(TokenValidationParameters parameters)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) => new JsonWebTokenHandler().ReadJsonWebToken(token);
    }

    public void ParseOnlyViaReadToken(TokenValidationParameters parameters, JwtSecurityTokenHandler handler)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) => handler.ReadToken(token);
    }

    public void ParseOnlyBlockLambda(TokenValidationParameters parameters)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) =>
        {
            return new JwtSecurityToken(token);
        };
    }

    public void ParseOnlyBlockLambdaJsonWebToken(TokenValidationParameters parameters)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) =>
        {
            return new JsonWebToken(token);
        };
    }

    public void ParseOnlyBlockLambdaReadJwt(TokenValidationParameters parameters, JwtSecurityTokenHandler handler)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) =>
        {
            return handler.ReadJwtToken(token);
        };
    }

    public void ParseOnlyBlockLambdaReadJsonWebToken(TokenValidationParameters parameters, JsonWebTokenHandler handler)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) =>
        {
            return handler.ReadJsonWebToken(token);
        };
    }

    public void ParseOnlyBlockLambdaReadToken(TokenValidationParameters parameters, JwtSecurityTokenHandler handler)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) =>
        {
            return handler.ReadToken(token);
        };
    }

    public void ParseOnlyBlockLambdaWithLocal(TokenValidationParameters parameters)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) =>
        {
            var parsed = new JwtSecurityToken(token);
            return parsed;
        };
    }

    public void ParseOnlyBlockLambdaWithLocalJsonWebToken(TokenValidationParameters parameters)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) =>
        {
            var parsed = new JsonWebToken(token);
            return parsed;
        };
    }

    public void ParseOnlyBlockLambdaWithLocalReadJwt(TokenValidationParameters parameters, JwtSecurityTokenHandler handler)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) =>
        {
            var parsed = handler.ReadJwtToken(token);
            return parsed;
        };
    }

    public void ParseOnlyBlockLambdaWithLocalReadJsonWebToken(TokenValidationParameters parameters, JsonWebTokenHandler handler)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) =>
        {
            var parsed = handler.ReadJsonWebToken(token);
            return parsed;
        };
    }

    public void ParseOnlyBlockLambdaNewJwtHandler(TokenValidationParameters parameters)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) =>
        {
            var h = new JwtSecurityTokenHandler();
            return h.ReadJwtToken(token);
        };
    }

    public void ParseOnlyBlockLambdaNewJsonHandler(TokenValidationParameters parameters)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = (token, _) =>
        {
            var h = new JsonWebTokenHandler();
            return h.ReadJsonWebToken(token);
        };
    }

    public void ParseOnlyAnonymousMethod(TokenValidationParameters parameters)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = delegate (string token, TokenValidationParameters p)
        {
            return new JwtSecurityToken(token);
        };
    }

    public TokenValidationParameters ParseOnlyInitializersAllForms(JwtSecurityTokenHandler jwtHandler, JsonWebTokenHandler jsonHandler)
    {
        var a = new TokenValidationParameters
        {
            // ruleid: csharp.jwt-unverified
            SignatureValidator = (token, _) => jwtHandler.ReadJwtToken(token),
        };
        var b = new TokenValidationParameters
        {
            // ruleid: csharp.jwt-unverified
            SignatureValidator = (token, _) => jsonHandler.ReadJsonWebToken(token),
        };
        var c = new TokenValidationParameters
        {
            // ruleid: csharp.jwt-unverified
            SignatureValidator = (token, _) => jwtHandler.ReadToken(token),
        };
        var d = new TokenValidationParameters
        {
            // ruleid: csharp.jwt-unverified
            SignatureValidator = (token, _) =>
            {
                return new JwtSecurityToken(token);
            },
        };
        var e = new TokenValidationParameters
        {
            // ruleid: csharp.jwt-unverified
            SignatureValidator = (token, _) =>
            {
                return new JsonWebToken(token);
            },
        };
        var f = new TokenValidationParameters
        {
            // ruleid: csharp.jwt-unverified
            SignatureValidator = (token, _) =>
            {
                return jwtHandler.ReadJwtToken(token);
            },
        };
        var g = new TokenValidationParameters
        {
            // ruleid: csharp.jwt-unverified
            SignatureValidator = (token, _) =>
            {
                return jsonHandler.ReadJsonWebToken(token);
            },
        };
        var h = new TokenValidationParameters
        {
            // ruleid: csharp.jwt-unverified
            SignatureValidator = (token, _) =>
            {
                return jwtHandler.ReadToken(token);
            },
        };
        var i = new TokenValidationParameters
        {
            // ruleid: csharp.jwt-unverified
            SignatureValidator = (token, _) =>
            {
                var local = new JwtSecurityTokenHandler();
                return local.ReadJwtToken(token);
            },
        };
        var j = new TokenValidationParameters
        {
            // ruleid: csharp.jwt-unverified
            SignatureValidator = (token, _) =>
            {
                var local = new JsonWebTokenHandler();
                return local.ReadJsonWebToken(token);
            },
        };
        _ = (a, b, c, d, e, f, g, h, i);
        return j;
    }

    public void ExplicitDelegateAssignedOnce(TokenValidationParameters parameters, JwtSecurityTokenHandler jwtHandler, JsonWebTokenHandler jsonHandler)
    {
        // Must emit a single finding (not duplicated across assignment and new SignatureValidator).
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = new SignatureValidator((token, _) => new JwtSecurityToken(token));

        // ruleid: csharp.jwt-unverified
        var sv1 = new SignatureValidator((token, _) => new JsonWebToken(token));
        // ruleid: csharp.jwt-unverified
        var sv2 = new SignatureValidator((token, _) => jwtHandler.ReadJwtToken(token));
        // ruleid: csharp.jwt-unverified
        var sv3 = new SignatureValidator((token, _) => jsonHandler.ReadJsonWebToken(token));
        // ruleid: csharp.jwt-unverified
        var sv4 = new SignatureValidator((token, _) => jwtHandler.ReadToken(token));
        // ruleid: csharp.jwt-unverified
        var sv5 = new SignatureValidator((token, _) =>
        {
            return new JwtSecurityToken(token);
        });
        // ruleid: csharp.jwt-unverified
        var sv6 = new SignatureValidator((token, _) =>
        {
            return new JsonWebToken(token);
        });
        // ruleid: csharp.jwt-unverified
        var sv7 = new SignatureValidator((token, _) =>
        {
            return jwtHandler.ReadJwtToken(token);
        });
        // ruleid: csharp.jwt-unverified
        var sv8 = new SignatureValidator((token, _) =>
        {
            return jsonHandler.ReadJsonWebToken(token);
        });
        _ = (sv1, sv2, sv3, sv4, sv5, sv6, sv7, sv8);
    }

    public UnsafeJwtValidation() { }

    public UnsafeJwtValidation(JwtSecurityTokenHandler handler, string rawToken)
    {
        // Constructor reading without validating must still report.
        // ruleid: csharp.jwt-unverified
        _ = handler.ReadJwtToken(rawToken).Subject;
    }

    public string ReadJwtWithoutValidation(JwtSecurityTokenHandler handler, string rawToken)
    {
        // ruleid: csharp.jwt-unverified
        var token = handler.ReadJwtToken(rawToken);
        return token.Subject;
    }

    public string ReadJwtInlineHandlerWithoutValidation(string rawToken)
    {
        // ruleid: csharp.jwt-unverified
        var token = new JwtSecurityTokenHandler().ReadJwtToken(rawToken);
        return token.Subject;
    }

    public string ReadJsonWebTokenWithoutValidation(JsonWebTokenHandler handler, string rawToken)
    {
        // ruleid: csharp.jwt-unverified
        var token = handler.ReadJsonWebToken(rawToken);
        return token.Subject;
    }

    public string ReadJsonWebTokenInlineHandlerWithoutValidation(string rawToken)
    {
        // ruleid: csharp.jwt-unverified
        var token = new JsonWebTokenHandler().ReadJsonWebToken(rawToken);
        return token.Subject;
    }
}

public class SafeJwtValidation
{
    public TokenValidationParameters DefaultParameters(SecurityKey signingKey)
    {
        // ok: csharp.jwt-unverified
        return new TokenValidationParameters
        {
            ValidIssuer = "https://issuer.example",
            ValidAudience = "https://api.example",
            IssuerSigningKey = signingKey,
        };
    }

    // ValidateIssuerSigningKey defaults to false and controls extra SecurityKey checks
    // (such as X509 certificate lifetime), not cryptographic signature verification.
    public TokenValidationParameters ValidateIssuerSigningKeyFalseIsNotSignatureBypass(SecurityKey signingKey)
    {
        // ok: csharp.jwt-unverified
        var parameters = new TokenValidationParameters
        {
            // ok: csharp.jwt-unverified
            ValidateIssuerSigningKey = false,
            IssuerSigningKey = signingKey,
        };
        // ok: csharp.jwt-unverified
        parameters.ValidateIssuerSigningKey = false;
        return parameters;
    }

    public TokenValidationParameters ExplicitRequireSignedTrue(TokenValidationParameters parameters, bool requireSigned)
    {
        // ok: csharp.jwt-unverified
        parameters.RequireSignedTokens = true;
        // ok: csharp.jwt-unverified
        parameters.RequireSignedTokens = requireSigned;
        // ok: csharp.jwt-unverified
        if (parameters.RequireSignedTokens == false)
        {
            throw new InvalidOperationException("Unsigned tokens are not permitted.");
        }
        // ok: csharp.jwt-unverified
        return new TokenValidationParameters { RequireSignedTokens = true };
    }

    public ClaimsPrincipal ValidateWithKey(JwtSecurityTokenHandler handler, string rawToken, SecurityKey key)
    {
        var parameters = new TokenValidationParameters
        {
            ValidIssuer = "https://issuer.example",
            ValidAudience = "https://api.example",
            IssuerSigningKey = key,
        };
        // ok: csharp.jwt-unverified
        return handler.ValidateToken(rawToken, parameters, out _);
    }

    public async Task<TokenValidationResult> ValidateAsyncWithKey(JsonWebTokenHandler handler, string rawToken, SecurityKey key)
    {
        var parameters = new TokenValidationParameters
        {
            ValidIssuer = "https://issuer.example",
            ValidAudience = "https://api.example",
            IssuerSigningKey = key,
        };
        // ok: csharp.jwt-unverified
        return await handler.ValidateTokenAsync(rawToken, parameters);
    }

    public void CustomSignatureValidatorWithVerification(TokenValidationParameters parameters)
    {
        // ok: csharp.jwt-unverified
        parameters.SignatureValidator = (token, p) =>
        {
            if (!VerifySignature(token, p))
            {
                throw new SecurityTokenInvalidSignatureException("Invalid signature.");
            }
            return new JwtSecurityToken(token);
        };
    }

    public void CustomSignatureValidatorCallingVerifier(TokenValidationParameters parameters, JwtSecurityTokenHandler jwtHandler, JsonWebTokenHandler jsonHandler)
    {
        // ok: csharp.jwt-unverified
        parameters.SignatureValidator = (token, p) =>
        {
            VerifyOrThrow(token, p);
            return new JwtSecurityToken(token);
        };

        // Verified custom SignatureValidator calling ReadJwtToken / ReadJsonWebToken must stay quiet.
        // ok: csharp.jwt-unverified
        parameters.SignatureValidator = (token, p) =>
        {
            VerifyOrThrow(token, p);
            // ok: csharp.jwt-unverified
            return jwtHandler.ReadJwtToken(token);
        };

        // ok: csharp.jwt-unverified
        parameters.SignatureValidator = (token, p) =>
        {
            VerifyOrThrow(token, p);
            // ok: csharp.jwt-unverified
            return jsonHandler.ReadJsonWebToken(token);
        };

        // Verified custom SignatureValidator with nested helper lambdas must stay quiet.
        // ok: csharp.jwt-unverified
        parameters.SignatureValidator = (token, p) =>
        {
            Func<SecurityToken> helper = () => new JwtSecurityToken(token);
            VerifyOrThrow(token, p);
            return helper();
        };

        // ok: csharp.jwt-unverified
        parameters.SignatureValidator = (token, p) =>
        {
            Func<SecurityToken> helper = () =>
            {
                return new JwtSecurityToken(token);
            };
            VerifyOrThrow(token, p);
            return helper();
        };

        // Verified SignatureValidator in object initializer and explicit delegate creation must stay quiet.
        var safeInit = new TokenValidationParameters
        {
            // ok: csharp.jwt-unverified
            SignatureValidator = (token, p) =>
            {
                VerifyOrThrow(token, p);
                return new JwtSecurityToken(token);
            },
        };
        // ok: csharp.jwt-unverified
        var safeDelegate = new SignatureValidator((token, p) =>
        {
            VerifyOrThrow(token, p);
            return new JwtSecurityToken(token);
        });
        _ = (safeInit, safeDelegate);
    }

    public SafeJwtValidation() { }

    public SafeJwtValidation(JwtSecurityTokenHandler handler, string rawToken, TokenValidationParameters parameters)
    {
        // ok: csharp.jwt-unverified
        _ = handler.ReadJwtToken(rawToken).Header;
        handler.ValidateToken(rawToken, parameters, out _);
    }

    public SafeJwtValidation(JsonWebTokenHandler handler, string rawToken, TokenValidationParameters parameters)
    {
        // ok: csharp.jwt-unverified
        _ = handler.ReadJsonWebToken(rawToken).Kid;
        _ = handler.ValidateTokenAsync(rawToken, parameters);
    }

    public void PreParseThenValidateInLambdas(JwtSecurityTokenHandler jwtHandler, JsonWebTokenHandler jsonHandler, string rawToken, TokenValidationParameters parameters)
    {
        Action syncCheck = () =>
        {
            // ok: csharp.jwt-unverified
            var header = jwtHandler.ReadJwtToken(rawToken).Header;
            jwtHandler.ValidateToken(rawToken, parameters, out _);
            _ = header;
        };

        Func<Task> asyncCheck = async () =>
        {
            // ok: csharp.jwt-unverified
            var preview = jsonHandler.ReadJsonWebToken(rawToken);
            await jsonHandler.ValidateTokenAsync(rawToken, parameters);
            _ = preview;
        };

        _ = (syncCheck, asyncCheck);
    }

    public void CustomSignatureValidatorDelegating(TokenValidationParameters parameters)
    {
        // ok: csharp.jwt-unverified
        parameters.SignatureValidator = (token, p) => VerifyAndParse(token, p);
    }

    public ClaimsPrincipal PreParseThenValidate(JwtSecurityTokenHandler handler, string rawToken, SecurityKey key)
    {
        // ok: csharp.jwt-unverified
        var header = handler.ReadJwtToken(rawToken).Header;
        var parameters = new TokenValidationParameters { IssuerSigningKey = key, ValidIssuer = header.Kid };
        return handler.ValidateToken(rawToken, parameters, out _);
    }

    public async Task<TokenValidationResult> PreParseThenValidateAsync(JsonWebTokenHandler handler, string rawToken, SecurityKey key)
    {
        // ok: csharp.jwt-unverified
        var preview = handler.ReadJsonWebToken(rawToken);
        var parameters = new TokenValidationParameters { IssuerSigningKey = key, ValidIssuer = preview.Kid };
        return await handler.ValidateTokenAsync(rawToken, parameters);
    }

    public string ValidateThenRead(JwtSecurityTokenHandler handler, string rawToken, TokenValidationParameters parameters)
    {
        handler.ValidateToken(rawToken, parameters, out _);
        // ok: csharp.jwt-unverified
        return handler.ReadJwtToken(rawToken).Subject;
    }

    public async Task<string> ValidateAsyncThenRead(JsonWebTokenHandler handler, string rawToken, TokenValidationParameters parameters)
    {
        await handler.ValidateTokenAsync(rawToken, parameters);
        // ok: csharp.jwt-unverified
        return handler.ReadJsonWebToken(rawToken).Subject;
    }

    public JwtSecurityToken IssueSignedToken(IEnumerable<Claim> claims, SigningCredentials creds)
    {
        // ok: csharp.jwt-unverified
        return new JwtSecurityToken("https://issuer.example", "https://api.example", claims, signingCredentials: creds);
    }

    public string LookAlikeReader(AcmeTokenReader reader, string rawToken)
    {
        // ok: csharp.jwt-unverified
        return reader.ParseToken(rawToken);
    }

    // Sibling method in a class that also has ValidateToken methods must still report ReadJwtToken.
    public string SiblingMethodWithoutValidation(JwtSecurityTokenHandler handler, string rawToken)
    {
        // ruleid: csharp.jwt-unverified
        return handler.ReadJwtToken(rawToken).Subject;
    }

    private static bool VerifySignature(string token, TokenValidationParameters parameters) => !string.IsNullOrEmpty(token);
    private static void VerifyOrThrow(string token, TokenValidationParameters parameters) { }
    private static SecurityToken VerifyAndParse(string token, TokenValidationParameters parameters) => new JwtSecurityToken(token);
    private static SecurityToken ParseOnlyMethod(string token, TokenValidationParameters _) => new JwtSecurityToken(token);

    // Known limits.
    public void Limits(TokenValidationParameters parameters, JwtSecurityTokenHandler handler, string rawToken, bool shouldVerify, AcmeValidationOptions other)
    {
        // Conditional false assigned to RequireSignedTokens is missed by OpenGrep (the Roslyn engine finds it).
        // todoruleid: csharp.jwt-unverified
        parameters.RequireSignedTokens = shouldVerify ? true : false;

        // Parse-only delegate kept in a local variable before assignment is missed by OpenGrep (the Roslyn engine finds it).
        SignatureValidator parseOnly = (token, _) => new JwtSecurityToken(token);
        // todoruleid: csharp.jwt-unverified
        parameters.SignatureValidator = parseOnly;

        // Parse-only method group assigned to SignatureValidator is missed by OpenGrep (the Roslyn engine finds it).
        // todoruleid: csharp.jwt-unverified
        parameters.SignatureValidator = ParseOnlyMethod;

        // Conditional ValidateToken in the same method suppresses ReadJwtToken.
        // todoruleid: csharp.jwt-unverified
        var maybeUnverified = handler.ReadJwtToken(rawToken);
        if (shouldVerify)
        {
            handler.ValidateToken(rawToken, parameters, out _);
        }

        // Unrelated type with a property named RequireSignedTokens is reported by OpenGrep (the Roslyn engine keeps it quiet).
        // todook: csharp.jwt-unverified
        other.RequireSignedTokens = false;

        _ = maybeUnverified;
    }

    // Token read in a helper whose caller verifies it is still reported.
    public string ReadInHelperVerifiedByCaller(JwtSecurityTokenHandler handler, string rawToken)
    {
        // todook: csharp.jwt-unverified
        return handler.ReadJwtToken(rawToken).Subject;
    }
}

public class AcmeTokenReader
{
    public string ParseToken(string raw) => raw;
}

public class AcmeValidationOptions
{
    public bool RequireSignedTokens { get; set; }
}

// Block-scoped namespace regression: ValidateToken / ValidateTokenAsync in one method or
// constructor must not suppress unverified ReadJwtToken / ReadJsonWebToken calls in sibling
// methods, sibling constructors, or peer classes inside the same namespace block.
namespace JwtNamespaceRegression
{
    public class ValidatingService
    {
        public ValidatingService(JwtSecurityTokenHandler handler, string rawToken, TokenValidationParameters parameters)
        {
            handler.ValidateToken(rawToken, parameters, out _);
            // ok: csharp.jwt-unverified
            _ = handler.ReadJwtToken(rawToken).Subject;
        }

        public ValidatingService(JsonWebTokenHandler handler, string rawToken, TokenValidationParameters parameters)
        {
            _ = handler.ValidateTokenAsync(rawToken, parameters);
            // ok: csharp.jwt-unverified
            _ = handler.ReadJsonWebToken(rawToken).Subject;
        }

        public ValidatingService(JwtSecurityTokenHandler handler, string rawToken)
        {
            // ruleid: csharp.jwt-unverified
            _ = handler.ReadJwtToken(rawToken).Subject;
        }

        public ValidatingService(JsonWebTokenHandler handler, string rawToken)
        {
            // ruleid: csharp.jwt-unverified
            _ = handler.ReadJsonWebToken(rawToken).Subject;
        }

        public ClaimsPrincipal ValidateSync(JwtSecurityTokenHandler handler, string rawToken, TokenValidationParameters parameters)
        {
            // ok: csharp.jwt-unverified
            var header = handler.ReadJwtToken(rawToken).Header;
            _ = header;
            return handler.ValidateToken(rawToken, parameters, out _);
        }

        public async Task<TokenValidationResult> ValidateAsync(JsonWebTokenHandler handler, string rawToken, TokenValidationParameters parameters)
        {
            // ok: csharp.jwt-unverified
            var preview = handler.ReadJsonWebToken(rawToken);
            _ = preview;
            return await handler.ValidateTokenAsync(rawToken, parameters);
        }

        public string UnvalidatedSiblingReadJwt(JwtSecurityTokenHandler handler, string rawToken)
        {
            // ruleid: csharp.jwt-unverified
            return handler.ReadJwtToken(rawToken).Subject;
        }

        public string UnvalidatedSiblingReadJson(JsonWebTokenHandler handler, string rawToken)
        {
            // ruleid: csharp.jwt-unverified
            return handler.ReadJsonWebToken(rawToken).Subject;
        }
    }

    public class UnvalidatedPeerService
    {
        public string ReadJwtOnly(JwtSecurityTokenHandler handler, string rawToken)
        {
            // ruleid: csharp.jwt-unverified
            return handler.ReadJwtToken(rawToken).Subject;
        }

        public string ReadJsonOnly(JsonWebTokenHandler handler, string rawToken)
        {
            // ruleid: csharp.jwt-unverified
            return handler.ReadJsonWebToken(rawToken).Subject;
        }
    }
}

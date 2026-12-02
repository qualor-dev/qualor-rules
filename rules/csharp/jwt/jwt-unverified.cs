using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Threading.Tasks;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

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

    public void ParseOnlyAnonymousMethod(TokenValidationParameters parameters)
    {
        // ruleid: csharp.jwt-unverified
        parameters.SignatureValidator = delegate (string token, TokenValidationParameters p)
        {
            return new JwtSecurityToken(token);
        };
    }

    public TokenValidationParameters ParseOnlyMultiLineInitializerReadJwt(JwtSecurityTokenHandler handler)
    {
        return new TokenValidationParameters
        {
            // ruleid: csharp.jwt-unverified
            SignatureValidator = (token, _) =>
            {
                return handler.ReadJwtToken(token);
            },
        };
    }

    public SignatureValidator ExplicitDelegateCreation()
    {
        // ruleid: csharp.jwt-unverified
        return new SignatureValidator((token, _) => new JwtSecurityToken(token));
    }

    public SignatureValidator ExplicitDelegateCreationMultiLineReadJwt(JwtSecurityTokenHandler handler)
    {
        // ruleid: csharp.jwt-unverified
        return new SignatureValidator((token, _) =>
        {
            return handler.ReadJwtToken(token);
        });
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

    public void CustomSignatureValidatorCallingVerifier(TokenValidationParameters parameters)
    {
        // ok: csharp.jwt-unverified
        parameters.SignatureValidator = (token, p) =>
        {
            VerifyOrThrow(token, p);
            return new JwtSecurityToken(token);
        };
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

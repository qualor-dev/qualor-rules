using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;

public class WeakHashes
{
    public byte[] Md5Apis(byte[] data, Stream stream, Span<byte> dest)
    {
        // ruleid: csharp.weak-hash
        using var a = MD5.Create();
        // ruleid: csharp.weak-hash
        using var b = System.Security.Cryptography.MD5.Create();
        // ruleid: csharp.weak-hash
        var h1 = MD5.HashData(data);
        // ruleid: csharp.weak-hash
        var h2 = MD5.HashData(stream);
        // ruleid: csharp.weak-hash
        MD5.TryHashData(data, dest, out _);
        // ruleid: csharp.weak-hash
        using var c = new MD5CryptoServiceProvider();
        // ruleid: csharp.weak-hash
        using var d = new System.Security.Cryptography.MD5CryptoServiceProvider();
        // ruleid: csharp.weak-hash
        using var e = new MD5Cng();
        return h1.Length > 0 ? h1 : h2;
    }

    public async Task<byte[]> Md5Async(Stream stream)
    {
        // ruleid: csharp.weak-hash
        return await MD5.HashDataAsync(stream);
    }

    public byte[] Sha1Apis(byte[] data, Stream stream, Span<byte> dest)
    {
        // ruleid: csharp.weak-hash
        using var a = SHA1.Create();
        // ruleid: csharp.weak-hash
        using var b = System.Security.Cryptography.SHA1.Create();
        // ruleid: csharp.weak-hash
        var h1 = SHA1.HashData(data);
        // ruleid: csharp.weak-hash
        var h2 = SHA1.HashData(stream);
        // ruleid: csharp.weak-hash
        SHA1.TryHashData(data, dest, out _);
        // ruleid: csharp.weak-hash
        using var c = new SHA1CryptoServiceProvider();
        // ruleid: csharp.weak-hash
        using var d = new SHA1Managed();
        // ruleid: csharp.weak-hash
        using var e = new SHA1Cng();
        return h1.Length > 0 ? h1 : h2;
    }

    public async Task<byte[]> Sha1Async(Stream stream)
    {
        // ruleid: csharp.weak-hash
        return await SHA1.HashDataAsync(stream);
    }

    public HashAlgorithm? FactoryByName()
    {
        // Parameterless HashAlgorithm.Create() defaults to SHA-1.
        // ruleid: csharp.weak-hash
        var def = HashAlgorithm.Create();
        // ruleid: csharp.weak-hash
        var defQualified = System.Security.Cryptography.HashAlgorithm.Create();
        // ruleid: csharp.weak-hash
        var a = HashAlgorithm.Create("MD5");
        // ruleid: csharp.weak-hash
        var b = HashAlgorithm.Create("md5");
        // ruleid: csharp.weak-hash
        var c = HashAlgorithm.Create("SHA1");
        // ruleid: csharp.weak-hash
        var d = HashAlgorithm.Create("SHA-1");
        // ruleid: csharp.weak-hash
        var e = HashAlgorithm.Create("sha1");
        // ruleid: csharp.weak-hash
        var f = System.Security.Cryptography.HashAlgorithm.Create("System.Security.Cryptography.SHA1");
        // ruleid: csharp.weak-hash
        var g = HashAlgorithm.Create("MD5CryptoServiceProvider");
        // ruleid: csharp.weak-hash
        var h = HashAlgorithm.Create("MD5Cng");
        // ruleid: csharp.weak-hash
        var i = HashAlgorithm.Create("SHA1CryptoServiceProvider");
        // ruleid: csharp.weak-hash
        var j = HashAlgorithm.Create("SHA1Managed");
        // ruleid: csharp.weak-hash
        var k = HashAlgorithm.Create("SHA1Cng");
        // ruleid: csharp.weak-hash
        var l = HashAlgorithm.Create("Sha1");
        // ruleid: csharp.weak-hash
        var m = HashAlgorithm.Create("Md5");
        return def ?? defQualified ?? a ?? b ?? c ?? d ?? e ?? f ?? g ?? h ?? i ?? j ?? k ?? l ?? m;
    }

    public byte[] Incremental(byte[] chunk)
    {
        // ruleid: csharp.weak-hash
        using var incMd5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        incMd5.AppendData(chunk);
        // ruleid: csharp.weak-hash
        using var incSha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        incSha1.AppendData(chunk);
        return incMd5.GetHashAndReset().Length > 0 ? incSha1.GetHashAndReset() : Array.Empty<byte>();
    }
}

public class SafeHashes
{
    public byte[] StrongAlgorithms(byte[] data, byte[] key, byte[] password, byte[] salt)
    {
        // ok: csharp.weak-hash
        var s256 = SHA256.HashData(data);
        // ok: csharp.weak-hash
        using var s256Alg = SHA256.Create();
        // ok: csharp.weak-hash
        var s384 = SHA384.HashData(data);
        // ok: csharp.weak-hash
        var s512 = SHA512.HashData(data);
        // ok: csharp.weak-hash
        var sha3 = SHA3_256.HashData(data);
        // ok: csharp.weak-hash
        using var inc256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        // ok: csharp.weak-hash
        using var factory256 = HashAlgorithm.Create("SHA256");
        // HMAC-SHA1 and HMAC-MD5 are excluded (used for TOTP and webhook verification).
        // ok: csharp.weak-hash
        using var hmac1 = new HMACSHA1(key);
        // ok: csharp.weak-hash
        var hmac1Data = HMACSHA1.HashData(key, data);
        // ok: csharp.weak-hash
        using var hmacMd5 = new HMACMD5(key);
        // ok: csharp.weak-hash
        using var incHmac1 = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA1, key);
        // ok: csharp.weak-hash
        using var incHmacMd5 = IncrementalHash.CreateHMAC(HashAlgorithmName.MD5, key);
        // ok: csharp.weak-hash
        var derived = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA256, 32);
        // ok: csharp.weak-hash
        var derivedSha1 = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA1, 32);
        // Look-alike helper class.
        // ok: csharp.weak-hash
        var custom = AcmeDigest.Create();
        _ = (s256Alg, s384, s512, sha3, inc256, factory256, hmac1, hmac1Data, hmacMd5, incHmac1, incHmacMd5, derived, derivedSha1, custom);
        return s256;
    }

    public void DefensiveHashAlgorithmNameCheck(HashAlgorithmName alg)
    {
        // Defensive checks rejecting MD5 or SHA-1 must stay quiet in both engines.
        // ok: csharp.weak-hash
        if (alg == HashAlgorithmName.MD5 || alg == HashAlgorithmName.SHA1)
        {
            throw new NotSupportedException("Weak hash algorithms are not allowed.");
        }
    }

    // Known limits.
    public void Limits(string algorithmName, HashAlgorithmName hashName)
    {
        // Target-typed new() is missed by OpenGrep (the Roslyn engine finds it).
        // todoruleid: csharp.weak-hash
        MD5CryptoServiceProvider targetTyped = new();

        // Non-constant algorithm names passed at runtime cannot be resolved statically.
        // todoruleid: csharp.weak-hash
        var dynamicAlg = HashAlgorithm.Create(algorithmName);
        // todoruleid: csharp.weak-hash
        using var dynamicInc = IncrementalHash.CreateHash(hashName);
        _ = (targetTyped, dynamicAlg, dynamicInc);
    }
}

public class AcmeDigest
{
    public static AcmeDigest Create() => new AcmeDigest();
}

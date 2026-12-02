using System;
using System.Security.Cryptography;

public class BrokenAlgorithms
{
    public SymmetricAlgorithm DesCreate()
    {
        // ruleid: csharp.weak-cipher
        return DES.Create();
    }

    public SymmetricAlgorithm DesCreateNamed()
    {
        // ruleid: csharp.weak-cipher
        return DES.Create("DES");
    }

    public SymmetricAlgorithm DesQualified()
    {
        // ruleid: csharp.weak-cipher
        return System.Security.Cryptography.DES.Create();
    }

    public SymmetricAlgorithm DesCsp()
    {
        // ruleid: csharp.weak-cipher
        return new DESCryptoServiceProvider();
    }

    public SymmetricAlgorithm DesCspQualified()
    {
        // ruleid: csharp.weak-cipher
        return new System.Security.Cryptography.DESCryptoServiceProvider();
    }

    public SymmetricAlgorithm TripleDesCreate()
    {
        // ruleid: csharp.weak-cipher
        return TripleDES.Create();
    }

    public SymmetricAlgorithm TripleDesQualified()
    {
        // ruleid: csharp.weak-cipher
        return System.Security.Cryptography.TripleDES.Create();
    }

    public SymmetricAlgorithm TripleDesCsp()
    {
        // ruleid: csharp.weak-cipher
        return new TripleDESCryptoServiceProvider();
    }

    public SymmetricAlgorithm TripleDesCngDefault()
    {
        // ruleid: csharp.weak-cipher
        return new TripleDESCng();
    }

    public SymmetricAlgorithm TripleDesCngNamed(string keyName)
    {
        // ruleid: csharp.weak-cipher
        return new TripleDESCng(keyName);
    }

    public SymmetricAlgorithm Rc2Create()
    {
        // ruleid: csharp.weak-cipher
        return RC2.Create();
    }

    public SymmetricAlgorithm Rc2Qualified()
    {
        // ruleid: csharp.weak-cipher
        return System.Security.Cryptography.RC2.Create();
    }

    public SymmetricAlgorithm Rc2Csp()
    {
        // ruleid: csharp.weak-cipher
        return new RC2CryptoServiceProvider();
    }

    public SymmetricAlgorithm? FactoryByName()
    {
        // ruleid: csharp.weak-cipher
        var a = SymmetricAlgorithm.Create("DES");
        // ruleid: csharp.weak-cipher
        var b = SymmetricAlgorithm.Create("des");
        // ruleid: csharp.weak-cipher
        var c = SymmetricAlgorithm.Create("3DES");
        // ruleid: csharp.weak-cipher
        var d = SymmetricAlgorithm.Create("TripleDES");
        // ruleid: csharp.weak-cipher
        var e = SymmetricAlgorithm.Create("Triple DES");
        // ruleid: csharp.weak-cipher
        var f = SymmetricAlgorithm.Create("RC2");
        // ruleid: csharp.weak-cipher
        var g = System.Security.Cryptography.SymmetricAlgorithm.Create("System.Security.Cryptography.DES");
        // ruleid: csharp.weak-cipher
        var h = SymmetricAlgorithm.Create("DESCryptoServiceProvider");
        // ruleid: csharp.weak-cipher
        var i = SymmetricAlgorithm.Create("TripleDESCryptoServiceProvider");
        // ruleid: csharp.weak-cipher
        var j = SymmetricAlgorithm.Create("TripleDESCng");
        // ruleid: csharp.weak-cipher
        var k = SymmetricAlgorithm.Create("RC2CryptoServiceProvider");
        // ruleid: csharp.weak-cipher
        var l = SymmetricAlgorithm.Create("TripleDes");
        // ruleid: csharp.weak-cipher
        var m = SymmetricAlgorithm.Create("Des");
        // ruleid: csharp.weak-cipher
        var n = SymmetricAlgorithm.Create("Rc2");
        return a ?? b ?? c ?? d ?? e ?? f ?? g ?? h ?? i ?? j ?? k ?? l ?? m ?? n;
    }
}

public class EcbMode
{
    public byte[] Statement(byte[] data)
    {
        using var aes = Aes.Create();
        // ruleid: csharp.weak-cipher
        aes.Mode = CipherMode.ECB;
        return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
    }

    public void Qualified(SymmetricAlgorithm alg)
    {
        // ruleid: csharp.weak-cipher
        alg.Mode = System.Security.Cryptography.CipherMode.ECB;
    }

    public SymmetricAlgorithm InitializerSingleLine()
    {
        // ruleid: csharp.weak-cipher
        return new AesCryptoServiceProvider { Mode = CipherMode.ECB };
    }

    public SymmetricAlgorithm InitializerMultiLine()
    {
        return new AesCryptoServiceProvider
        {
            Padding = PaddingMode.PKCS7,
            // ruleid: csharp.weak-cipher
            Mode = CipherMode.ECB,
        };
    }

    public byte[] DirectEcbMethods(byte[] data, byte[] output)
    {
        using var aes = Aes.Create();
        // ruleid: csharp.weak-cipher
        var encrypted = aes.EncryptEcb(data, PaddingMode.PKCS7);
        // ruleid: csharp.weak-cipher
        aes.EncryptEcb(data, output, PaddingMode.PKCS7);
        // ruleid: csharp.weak-cipher
        var decrypted = aes.DecryptEcb(encrypted, PaddingMode.PKCS7);
        // ruleid: csharp.weak-cipher
        aes.DecryptEcb(encrypted, output, PaddingMode.PKCS7);
        // ruleid: csharp.weak-cipher
        aes.TryEncryptEcb(data, output, PaddingMode.PKCS7, out _);
        // ruleid: csharp.weak-cipher
        aes.TryDecryptEcb(encrypted, output, PaddingMode.PKCS7, out _);
        return decrypted;
    }
}

public class SafeCiphers
{
    // A constant declaration itself does not configure a cipher mode.
    // ok: csharp.weak-cipher
    private const CipherMode DisallowedMode = CipherMode.ECB;

    public void AuthenticatedGcm(byte[] key, byte[] nonce, byte[] plaintext, byte[] ciphertext, byte[] tag)
    {
        // ok: csharp.weak-cipher
        using var gcm = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
        gcm.Encrypt(nonce, plaintext, ciphertext, tag);
    }

    public void AuthenticatedChaCha(byte[] key, byte[] nonce, byte[] plaintext, byte[] ciphertext, byte[] tag)
    {
        // ok: csharp.weak-cipher
        using var chacha = new ChaCha20Poly1305(key);
        chacha.Encrypt(nonce, plaintext, ciphertext, tag);
    }

    public byte[] AesDefaultsAndModes(byte[] data, byte[] iv)
    {
        // ok: csharp.weak-cipher
        using var aes = Aes.Create();
        // ok: csharp.weak-cipher
        aes.Mode = CipherMode.CBC;
        // ok: csharp.weak-cipher
        aes.Mode = CipherMode.CFB;
        // ok: csharp.weak-cipher
        aes.Mode = CipherMode.CTS;
        // ok: csharp.weak-cipher
        aes.Mode = CipherMode.OFB;
        // ok: csharp.weak-cipher
        var enc = aes.EncryptCbc(data, iv);
        // ok: csharp.weak-cipher
        return aes.DecryptCbc(enc, iv);
    }

    public SymmetricAlgorithm? SafeFactory()
    {
        // ok: csharp.weak-cipher
        var a = SymmetricAlgorithm.Create();
        // ok: csharp.weak-cipher
        var b = SymmetricAlgorithm.Create("AES");
        return a ?? b;
    }

    public void RejectingEcb(SymmetricAlgorithm alg)
    {
        // ok: csharp.weak-cipher
        if (alg.Mode == CipherMode.ECB)
        {
            throw new InvalidOperationException("ECB mode is not allowed.");
        }
        // ok: csharp.weak-cipher
        var ok = alg.Mode != CipherMode.ECB;
        if (!ok) throw new InvalidOperationException();
    }

    public void LookAlikes(byte[] data, byte[] key)
    {
        // ok: csharp.weak-cipher
        var custom = AcmeCipher.Create();
        // ok: csharp.weak-cipher
        custom.Mode = CustomCipherMode.ECB;
        // ok: csharp.weak-cipher
        custom.EncryptEcb(data);
        // ok: csharp.weak-cipher
        custom.EncryptEcb(data, key);
        // ok: csharp.weak-cipher
        custom.DecryptEcb(data);
    }

    // Known limits.
    public void Limits(SymmetricAlgorithm alg, string algorithmName, CipherMode mode, CipherOptions options)
    {
        // A mode cast from an integer constant is missed by OpenGrep (the Roslyn engine finds it).
        // todoruleid: csharp.weak-cipher
        alg.Mode = (CipherMode)2;

        // Target-typed new() is missed by OpenGrep (the Roslyn engine finds it).
        // todoruleid: csharp.weak-cipher
        DESCryptoServiceProvider targetTyped = new();

        // CipherMode.ECB assigned to a non-Mode property/field is missed by OpenGrep (the Roslyn engine finds it).
        // todoruleid: csharp.weak-cipher
        options.SelectedMode = CipherMode.ECB;

        // A mode assigned from a constant whose name does not mention CipherMode, or a non-constant
        // algorithm name or mode passed at runtime, is missed.
        // todoruleid: csharp.weak-cipher
        alg.Mode = DisallowedMode;
        // todoruleid: csharp.weak-cipher
        var dynamicAlg = SymmetricAlgorithm.Create(algorithmName);
        // todoruleid: csharp.weak-cipher
        alg.Mode = mode;

        // Single-block ECB wrapping a single key block is still reported.
        using var aes = Aes.Create();
        // todook: csharp.weak-cipher
        aes.Mode = CipherMode.ECB;
        _ = (targetTyped, dynamicAlg);
    }
}

public enum CustomCipherMode { CBC, ECB }

public class CipherOptions
{
    public CipherMode SelectedMode { get; set; }
}

public class AcmeCipher
{
    public CustomCipherMode Mode { get; set; }
    public static AcmeCipher Create() => new AcmeCipher();
    public byte[] EncryptEcb(byte[] data) => data;
    public byte[] EncryptEcb(byte[] data, byte[] key) => data;
    public byte[] DecryptEcb(byte[] data) => data;
}

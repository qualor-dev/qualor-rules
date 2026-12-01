// No `using System;`: the short and qualified names (`Random`, `System.Random`) are tested apart
// (with `using System;`, either pattern matches both).
using System.Security.Cryptography;

public class InsecureRandomUsage
{
    public int DefaultCtor()
    {
        // ruleid: csharp.insecure-random
        var rng = new Random();
        return rng.Next();
    }

    public int SeededCtor(int seed)
    {
        // ruleid: csharp.insecure-random
        var rng = new Random(seed);
        return rng.Next(1000);
    }

    public int QualifiedDefaultCtor()
    {
        // ruleid: csharp.insecure-random
        var rng = new System.Random();
        return rng.Next();
    }

    public int QualifiedSeededCtor()
    {
        // ruleid: csharp.insecure-random
        var rng = new System.Random(42);
        return rng.Next(1, 100);
    }

    public byte[] FieldCtor()
    {
        var buffer = new byte[16];
        _field.NextBytes(buffer);
        return buffer;
    }

    // ruleid: csharp.insecure-random
    private readonly Random _field = new Random();

    public int SharedNext()
    {
        // ruleid: csharp.insecure-random
        return Random.Shared.Next();
    }

    public byte[] SharedBytes()
    {
        var buffer = new byte[32];
        // ruleid: csharp.insecure-random
        Random.Shared.NextBytes(buffer);
        return buffer;
    }

    public int SharedLocal()
    {
        // ruleid: csharp.insecure-random
        var rng = Random.Shared;
        return rng.Next(0, 100);
    }

    public int QualifiedShared()
    {
        // ruleid: csharp.insecure-random
        return System.Random.Shared.Next();
    }

    public long QualifiedSharedInt64()
    {
        // ruleid: csharp.insecure-random
        return System.Random.Shared.NextInt64();
    }
}

public class SafeRandomUsage
{
    public byte[] CryptoBytes()
    {
        // ok: csharp.insecure-random
        return RandomNumberGenerator.GetBytes(32);
    }

    public int CryptoInt()
    {
        // ok: csharp.insecure-random
        return RandomNumberGenerator.GetInt32(1000);
    }

    public int CryptoRange()
    {
        // ok: csharp.insecure-random
        return RandomNumberGenerator.GetInt32(10, 100);
    }

    public void CryptoFill(byte[] buffer)
    {
        // ok: csharp.insecure-random
        RandomNumberGenerator.Fill(buffer);
    }

    public byte[] CryptoCreate()
    {
        var buffer = new byte[16];
        // ok: csharp.insecure-random
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(buffer);
        return buffer;
    }

    public string CryptoHexAndString()
    {
        // ok: csharp.insecure-random
        var hex = RandomNumberGenerator.GetHexString(32);
        // ok: csharp.insecure-random
        var code = RandomNumberGenerator.GetString("ABCDEF0123456789", 16);
        return hex + code;
    }

    public Guid UniqueId()
    {
        // ok: csharp.insecure-random
        return Guid.NewGuid();
    }

    public int LookAlikes()
    {
        // ok: csharp.insecure-random
        var custom = new Acme.Random();
        // ok: csharp.insecure-random
        var shared = Acme.Random.Shared;
        // ok: csharp.insecure-random
        var other = new CustomGenerator();
        return custom.Next() + shared.Next() + other.Next();
    }

    // Known limits.
    public void Limits()
    {
        // Target-typed new() is missed by OpenGrep (the Roslyn engine finds it).
        // todoruleid: csharp.insecure-random
        Random targetTyped = new();
        // todoruleid: csharp.insecure-random
        Random targetSeeded = new(7);

        // Reflection-based creation is missed by both OpenGrep and the Roslyn engine.
        // todoruleid: csharp.insecure-random
        var reflected = Activator.CreateInstance<Random>();
        _ = (targetTyped, targetSeeded, reflected);
    }
}

namespace Acme
{
    public class Random
    {
        public static Acme.Random Shared { get; } = new();
        public int Next() => 4;
    }
}

public class CustomGenerator
{
    public int Next() => 4;
}

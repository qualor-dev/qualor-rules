package com.acme.random;

import static java.util.concurrent.ThreadLocalRandom.current;
import static org.apache.commons.lang3.RandomStringUtils.randomNumeric;

import java.security.DrbgParameters;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Random;
import java.util.SplittableRandom;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.DoubleSupplier;
import java.util.function.Supplier;
import java.util.random.RandomGenerator;
import java.util.random.RandomGeneratorFactory;
import org.apache.commons.lang3.RandomStringUtils;
import org.apache.commons.lang3.RandomUtils;

public class InsecureRandomExamples {

    private static final String NON_CRYPTO_ALG = "L32X64MixRandom";
    private static final String SECURE_ALG = "SecureRandom";
    private static final SecureRandom SECURE_FIELD = new SecureRandom();
    private static final Random SECURE_AS_RANDOM_FIELD = new SecureRandom();

    // -------------------------------------------------------------------------
    // 1. java.util.Random
    // -------------------------------------------------------------------------

    void utilRandomUnsafe(long seed) {
        // ruleid: java.insecure-random
        Random r1 = new Random();
        r1.nextInt();

        // ruleid: java.insecure-random
        Random r2 = new Random(seed);
        r2.nextLong();

        // ruleid: java.insecure-random
        Random r3 = new java.util.Random();
        r3.nextBytes(new byte[16]);

        // ruleid: java.insecure-random
        Random r4 = new java.util.Random(42L);
        r4.nextDouble();

        // Anonymous subclass of java.util.Random.
        // ruleid: java.insecure-random
        Random r5 = new Random() {
            @Override
            protected int next(int bits) {
                return super.next(bits);
            }
        };
        r5.nextInt();
    }

    void secureRandomAndUuidSafe(byte[] seed) throws NoSuchAlgorithmException {
        // SecureRandom extends java.util.Random and must never be flagged.
        // ok: java.insecure-random
        SecureRandom s1 = new SecureRandom();
        s1.nextBytes(new byte[32]);

        // ok: java.insecure-random
        SecureRandom s2 = new SecureRandom(seed);
        s2.nextInt();

        // ok: java.insecure-random
        java.security.SecureRandom s3 = new java.security.SecureRandom();
        s3.nextLong();

        // ok: java.insecure-random
        SecureRandom s4 = SecureRandom.getInstance("SHA1PRNG");
        s4.nextBytes(new byte[16]);

        // ok: java.insecure-random
        SecureRandom s5 = SecureRandom.getInstance(
                "DRBG",
                DrbgParameters.instantiation(256, DrbgParameters.Capability.RESEED_ONLY, null));
        s5.nextBytes(new byte[32]);

        // ok: java.insecure-random
        SecureRandom s6 = SecureRandom.getInstanceStrong();
        s6.nextBytes(new byte[32]);

        // Random.from wrapping a SecureRandom delegates to SecureRandom.
        // ok: java.insecure-random
        Random wrapped = Random.from(s1);
        wrapped.nextInt();

        // UUID.randomUUID uses a cryptographically strong generator.
        // ok: java.insecure-random
        UUID u1 = UUID.randomUUID();
        // ok: java.insecure-random
        UUID u2 = java.util.UUID.randomUUID();
        u1.toString();
        u2.toString();
    }

    // -------------------------------------------------------------------------
    // 2. java.lang.Math.random() and java.lang.StrictMath.random()
    // -------------------------------------------------------------------------

    double mathRandomUnsafe() {
        // ruleid: java.insecure-random
        double a = Math.random();
        // ruleid: java.insecure-random
        double b = java.lang.Math.random();
        // ruleid: java.insecure-random
        double c = StrictMath.random();
        // ruleid: java.insecure-random
        double d = java.lang.StrictMath.random();
        return a + b + c + d;
    }

    double mathSafe() {
        // ok: java.insecure-random
        double a = Math.abs(-3.5);
        // ok: java.insecure-random
        double b = StrictMath.sin(1.0);
        // Local method named random() without static import from Math.
        // ok: java.insecure-random
        double c = random();
        // ok: java.insecure-random
        double d = this.random();
        return a + b + c + d;
    }

    private double random() {
        return 0.5;
    }

    // -------------------------------------------------------------------------
    // 3. java.util.concurrent.ThreadLocalRandom
    // -------------------------------------------------------------------------

    void threadLocalRandomUnsafe() {
        // ruleid: java.insecure-random
        int a = ThreadLocalRandom.current().nextInt(100);
        // ruleid: java.insecure-random
        ThreadLocalRandom rng = ThreadLocalRandom.current();
        rng.nextLong();
        // ruleid: java.insecure-random
        long b = java.util.concurrent.ThreadLocalRandom.current().nextLong();
        // Static import of ThreadLocalRandom.current.
        // ruleid: java.insecure-random
        double c = current().nextDouble();
        String.valueOf(a + b + c);
    }

    // -------------------------------------------------------------------------
    // 4. java.util.SplittableRandom
    // -------------------------------------------------------------------------

    void splittableRandomUnsafe(long seed) {
        // ruleid: java.insecure-random
        SplittableRandom s1 = new SplittableRandom();
        s1.nextInt();
        // ruleid: java.insecure-random
        SplittableRandom s2 = new SplittableRandom(seed);
        s2.nextLong();
        // ruleid: java.insecure-random
        SplittableRandom s3 = new java.util.SplittableRandom();
        s3.nextDouble();
    }

    // -------------------------------------------------------------------------
    // 5. JDK 17+ java.util.random.RandomGenerator & RandomGeneratorFactory
    // -------------------------------------------------------------------------

    void randomGeneratorUnsafe(long seed) {
        // ruleid: java.insecure-random
        RandomGenerator.getDefault().nextLong();
        // ruleid: java.insecure-random
        RandomGeneratorFactory.getDefault().create().nextInt();

        // ruleid: java.insecure-random
        RandomGenerator.of("Random");
        // ruleid: java.insecure-random
        RandomGenerator.of("SplittableRandom");
        // ruleid: java.insecure-random
        RandomGenerator.of("L32X64MixRandom");
        // ruleid: java.insecure-random
        RandomGenerator.of("L64X128MixRandom");
        // ruleid: java.insecure-random
        RandomGenerator.of("L64X128StarStarRandom");
        // ruleid: java.insecure-random
        RandomGenerator.of("L64X256MixRandom");
        // ruleid: java.insecure-random
        RandomGenerator.of("L64X1024MixRandom");
        // ruleid: java.insecure-random
        RandomGenerator.of("L128X128MixRandom");
        // ruleid: java.insecure-random
        RandomGenerator.of("L128X256MixRandom");
        // ruleid: java.insecure-random
        RandomGenerator.of("L128X1024MixRandom");
        // ruleid: java.insecure-random
        RandomGenerator.of("Xoroshiro128PlusPlus");
        // ruleid: java.insecure-random
        RandomGenerator.of("Xoshiro256PlusPlus");
        // Constant algorithm name.
        // ruleid: java.insecure-random
        RandomGenerator.of(NON_CRYPTO_ALG);

        // ruleid: java.insecure-random
        RandomGeneratorFactory.of("L64X128MixRandom").create();
        // ruleid: java.insecure-random
        RandomGeneratorFactory.of("Xoroshiro128PlusPlus").create(seed);

        // RandomGenerator subinterfaces (none is implemented by SecureRandom).
        // ruleid: java.insecure-random
        RandomGenerator.SplittableGenerator.of("L64X128MixRandom");
        // ruleid: java.insecure-random
        RandomGenerator.JumpableGenerator.of("Xoroshiro128PlusPlus");
        // ruleid: java.insecure-random
        RandomGenerator.LeapableGenerator.of("Xoshiro256PlusPlus");
        // ruleid: java.insecure-random
        RandomGenerator.StreamableGenerator.of("L32X64MixRandom");
        // ruleid: java.insecure-random
        RandomGenerator.ArbitrarilyJumpableGenerator.of("L64X128MixRandom");
    }

    void randomGeneratorSafe() {
        // ok: java.insecure-random
        RandomGenerator.of("SecureRandom");
        // ok: java.insecure-random
        RandomGeneratorFactory.of("SecureRandom").create();
        // ok: java.insecure-random
        RandomGenerator.of(SECURE_ALG);
    }

    // -------------------------------------------------------------------------
    // 6. Apache Commons Lang 3 (RandomStringUtils & RandomUtils)
    // -------------------------------------------------------------------------

    void commonsLang3Unsafe(char[] chars, Random rng) {
        // Explicit insecure() factory (3.16+).
        // ruleid: java.insecure-random
        RandomStringUtils.insecure().nextAlphanumeric(16);
        // ruleid: java.insecure-random
        RandomStringUtils rsu = RandomStringUtils.insecure();
        rsu.nextAlphabetic(8);

        // Deprecated static RandomStringUtils methods.
        // ruleid: java.insecure-random
        RandomStringUtils.random(16);
        // ruleid: java.insecure-random
        RandomStringUtils.random(16, true, true);
        // ruleid: java.insecure-random
        RandomStringUtils.random(16, "abcdef0123456789");
        // ruleid: java.insecure-random
        RandomStringUtils.random(16, chars);
        // ruleid: java.insecure-random
        RandomStringUtils.random(16, 0, 0, true, true);
        // 7-arg varargs char... overload (7th arg is char, not SecureRandom).
        // ruleid: java.insecure-random
        RandomStringUtils.random(16, 0, 0, true, true, 'a', 'b');
        // 7-arg Random overload with a non-SecureRandom java.util.Random parameter or helper.
        // ruleid: java.insecure-random
        RandomStringUtils.random(16, 0, 0, true, true, null, rng);
        // ruleid: java.insecure-random
        RandomStringUtils.random(16, 0, 0, true, true, null, makeInsecureRandom(rng));
        // ruleid: java.insecure-random
        RandomStringUtils.randomAlphabetic(16);
        // ruleid: java.insecure-random
        RandomStringUtils.randomAlphanumeric(16);
        // ruleid: java.insecure-random
        RandomStringUtils.randomAscii(16);
        // ruleid: java.insecure-random
        RandomStringUtils.randomGraph(16);
        // ruleid: java.insecure-random
        RandomStringUtils.randomNumeric(6);
        // Static import of RandomStringUtils.randomNumeric.
        // ruleid: java.insecure-random
        randomNumeric(6);
        // ruleid: java.insecure-random
        RandomStringUtils.randomPrint(16);

        // RandomUtils (3.x).
        // ruleid: java.insecure-random
        RandomUtils.insecure().randomBytes(16);
        // ruleid: java.insecure-random
        RandomUtils.nextBoolean();
        // ruleid: java.insecure-random
        RandomUtils.nextBytes(16);
        // ruleid: java.insecure-random
        RandomUtils.nextDouble(0.0, 1.0);
        // ruleid: java.insecure-random
        RandomUtils.nextFloat(0.0f, 1.0f);
        // ruleid: java.insecure-random
        RandomUtils.nextInt(0, 100);
        // ruleid: java.insecure-random
        RandomUtils.nextLong(0L, 1000L);
    }

    void commonsLang3Safe(char[] chars, SecureRandom sr) throws NoSuchAlgorithmException {
        // ok: java.insecure-random
        RandomStringUtils.secure().nextAlphanumeric(32);
        // ok: java.insecure-random
        RandomStringUtils.secureStrong().nextAlphanumeric(32);

        // 7-arg overload explicitly passing SecureRandom (parameter, field, inline, factory, or Random-typed local).
        // ok: java.insecure-random
        RandomStringUtils.random(32, 0, 0, true, true, null, sr);
        // ok: java.insecure-random
        RandomStringUtils.random(32, 0, 0, true, true, chars, SECURE_FIELD);
        // ok: java.insecure-random
        RandomStringUtils.random(32, 0, 0, true, true, chars, new SecureRandom());
        // ok: java.insecure-random
        RandomStringUtils.random(32, 0, 0, true, true, null, SecureRandom.getInstanceStrong());
        // ok: java.insecure-random
        RandomStringUtils.random(32, 0, 0, true, true, null, SecureRandom.getInstance("DRBG"));

        Random secureAsBase = new SecureRandom();
        // ok: java.insecure-random
        RandomStringUtils.random(32, 0, 0, true, true, null, secureAsBase);

        Random secureAsBaseInst = SecureRandom.getInstance("DRBG");
        // ok: java.insecure-random
        RandomStringUtils.random(32, 0, 0, true, true, null, secureAsBaseInst);

        Random secureAsBaseStrong = SecureRandom.getInstanceStrong();
        // ok: java.insecure-random
        RandomStringUtils.random(32, 0, 0, true, true, null, secureAsBaseStrong);

        // Random-typed field initialized directly to new SecureRandom() is recognized as safe.
        // ok: java.insecure-random
        RandomStringUtils.random(32, 0, 0, true, true, null, SECURE_AS_RANDOM_FIELD);

        // Same-class helper method declared returning SecureRandom (unqualified and this-qualified).
        // ok: java.insecure-random
        RandomStringUtils.random(32, 0, 0, true, true, null, makeSecureRandom());
        // ok: java.insecure-random
        RandomStringUtils.random(32, 0, 0, true, true, null, this.makeSecureRandom());

        // ok: java.insecure-random
        RandomUtils.secure().randomBytes(32);
        // ok: java.insecure-random
        RandomUtils.secureStrong().randomBytes(32);
    }

    private SecureRandom makeSecureRandom() {
        return SECURE_FIELD;
    }

    private Random makeInsecureRandom(Random r) {
        return r;
    }

    // -------------------------------------------------------------------------
    // 7. Legacy Apache Commons Lang 2 (org.apache.commons.lang.*)
    // -------------------------------------------------------------------------

    void commonsLang2Unsafe(Random rng) {
        // ruleid: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.random(16);
        // ruleid: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.random(16, 0, 0, true, true, null, makeInsecureRandom(rng));
        // ruleid: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.randomAlphabetic(16);
        // ruleid: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.randomAlphanumeric(16);
        // ruleid: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.randomAscii(16);
        // ruleid: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.randomNumeric(6);

        // ruleid: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.JVM_RANDOM.nextInt(100);
        // ruleid: java.insecure-random
        new org.apache.commons.lang.math.JVMRandom().nextLong();

        // ruleid: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextBoolean();
        // ruleid: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextBoolean(rng);
        // ruleid: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextDouble();
        // ruleid: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextFloat();
        // ruleid: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextInt();
        // ruleid: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextInt(100);
        // ruleid: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextInt(rng, 100);
        // ruleid: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextInt(makeInsecureRandom(rng), 100);
        // ruleid: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextLong();
    }

    void commonsLang2Safe(SecureRandom sr) throws NoSuchAlgorithmException {
        // ok: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.random(32, 0, 0, true, true, null, sr);
        // ok: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.random(32, 0, 0, true, true, null, new SecureRandom());
        // ok: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.random(32, 0, 0, true, true, null, SecureRandom.getInstance("DRBG"));
        // ok: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.random(32, 0, 0, true, true, null, SecureRandom.getInstanceStrong());

        Random r1 = new SecureRandom();
        // ok: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.random(32, 0, 0, true, true, null, r1);
        Random r2 = SecureRandom.getInstance("DRBG");
        // ok: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.random(32, 0, 0, true, true, null, r2);
        Random r3 = SecureRandom.getInstanceStrong();
        // ok: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.random(32, 0, 0, true, true, null, r3);
        // ok: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.random(32, 0, 0, true, true, null, makeSecureRandom());
        // ok: java.insecure-random
        org.apache.commons.lang.RandomStringUtils.random(32, 0, 0, true, true, null, this.makeSecureRandom());

        // Commons Lang 2 RandomUtils overloads accepting a SecureRandom instance.
        // ok: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextBoolean(sr);
        // ok: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextDouble(sr);
        // ok: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextFloat(sr);
        // ok: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextInt(sr);
        // ok: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextInt(sr, 100);
        // ok: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextInt(SecureRandom.getInstance("DRBG"), 100);
        // ok: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextInt(SecureRandom.getInstanceStrong(), 100);
        // ok: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextLong(new SecureRandom());
        // ok: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextInt(r1, 100);
        // ok: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextInt(r2, 100);
        // ok: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextInt(r3, 100);
        // ok: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextInt(makeSecureRandom(), 100);
        // ok: java.insecure-random
        org.apache.commons.lang.math.RandomUtils.nextInt(this.makeSecureRandom(), 100);
    }

    // -------------------------------------------------------------------------
    // 8. Look-alikes (ok:)
    // -------------------------------------------------------------------------

    static class CustomMath {
        static double random() { return 0.5; }
    }

    static class CustomThreadLocalRandom {
        static CustomThreadLocalRandom current() { return new CustomThreadLocalRandom(); }
    }

    static class CustomRandomGenerator {
        static CustomRandomGenerator getDefault() { return new CustomRandomGenerator(); }
        static CustomRandomGenerator of(String name) { return new CustomRandomGenerator(); }
    }

    static class CustomRandomStringUtils {
        static CustomRandomStringUtils insecure() { return new CustomRandomStringUtils(); }
        static String randomAlphanumeric(int n) { return ""; }
    }

    static class CustomRandomUtils {
        static CustomRandomUtils insecure() { return new CustomRandomUtils(); }
        static byte[] nextBytes(int n) { return new byte[n]; }
    }

    void lookAlikes() {
        // ok: java.insecure-random
        new com.acme.other.Random();
        // ok: java.insecure-random
        com.acme.other.Math.random();
        // ok: java.insecure-random
        com.acme.other.StrictMath.random();
        // ok: java.insecure-random
        CustomMath.random();
        // ok: java.insecure-random
        CustomThreadLocalRandom.current();
        // ok: java.insecure-random
        CustomRandomGenerator.getDefault();
        // ok: java.insecure-random
        CustomRandomGenerator.of("L32X64MixRandom");
        // ok: java.insecure-random
        CustomRandomStringUtils.insecure();
        // ok: java.insecure-random
        CustomRandomStringUtils.randomAlphanumeric(16);
        // ok: java.insecure-random
        CustomRandomUtils.insecure();
        // ok: java.insecure-random
        CustomRandomUtils.nextBytes(16);
    }

    // -------------------------------------------------------------------------
    // Known limits
    // -------------------------------------------------------------------------

    // Algorithm name read from a parameter or configuration is not checked for RandomGenerator.of.
    RandomGenerator dynamicAlgorithmLimit(String alg) {
        // todoruleid: java.insecure-random
        return RandomGenerator.of(alg);
    }

    // Java method and constructor references are not matched.
    void methodReferenceLimits() {
        // todoruleid: java.insecure-random
        DoubleSupplier mathRef = Math::random;
        // todoruleid: java.insecure-random
        Supplier<Random> ctorRef = Random::new;
        mathRef.getAsDouble();
        ctorRef.get();
    }

    // A helper returning a SecureRandom typed as Random is not followed into RandomStringUtils.random.
    private Random helperSecureRandom() {
        return new SecureRandom();
    }

    String randomHelperReturnLimit() {
        // todook: java.insecure-random
        return RandomStringUtils.random(32, 0, 0, true, true, null, helperSecureRandom());
    }

    // Cross-file getter returning SecureRandom is not resolved by return type across files.
    String crossFileGetterLimit(ExternalSecureRandomProvider provider) {
        // todook: java.insecure-random
        return RandomStringUtils.random(32, 0, 0, true, true, null, provider.getSecureRandom());
    }

    // Random-typed variable assigned a SecureRandom inside a separate try block is not tracked.
    String tryBlockAssignedLimit() {
        Random r;
        try {
            r = SecureRandom.getInstanceStrong();
        } catch (NoSuchAlgorithmException e) {
            r = new SecureRandom();
        }
        // todook: java.insecure-random
        return RandomStringUtils.random(32, 0, 0, true, true, null, r);
    }
}

// Nested/local class shadowing java.lang.Math or java.lang.StrictMath in the same file is matched by name.
class ShadowedMathLimit {
    static class Math {
        static double random() { return 0.5; }
    }

    static class StrictMath {
        static double random() { return 0.5; }
    }

    double callShadowed() {
        // todook: java.insecure-random
        double a = Math.random();
        // todook: java.insecure-random
        double b = StrictMath.random();
        return a + b;
    }
}

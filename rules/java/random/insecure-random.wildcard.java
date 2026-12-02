package com.acme.random;

// java.insecure-random with wildcard and static imports.
// OpenGrep runs this file as a second test of the rule (insecure-random.yml).

import static java.lang.Math.random;
import static org.apache.commons.lang3.RandomStringUtils.randomAlphanumeric;

import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.random.*;
import org.apache.commons.lang3.*;

public class InsecureRandomWildcard {

    void wildcardUnsafe() {
        // ruleid: java.insecure-random
        Random r = new Random();
        r.nextInt();

        // ruleid: java.insecure-random
        SplittableRandom sr = new SplittableRandom();
        sr.nextLong();

        // ruleid: java.insecure-random
        ThreadLocalRandom.current().nextInt(10);

        // Static import of java.lang.Math.random.
        // ruleid: java.insecure-random
        double d = random();
        String.valueOf(d);

        // ruleid: java.insecure-random
        RandomGenerator.getDefault().nextInt();

        // ruleid: java.insecure-random
        RandomGenerator.of("L64X128MixRandom");

        // ruleid: java.insecure-random
        RandomStringUtils.insecure().nextAlphanumeric(16);

        // Static import of org.apache.commons.lang3.RandomStringUtils.randomAlphanumeric.
        // ruleid: java.insecure-random
        randomAlphanumeric(16);

        // ruleid: java.insecure-random
        RandomUtils.nextInt(0, 100);
    }

    void wildcardSafe(SecureRandom secure) {
        // ok: java.insecure-random
        SecureRandom s = new SecureRandom();
        s.nextBytes(new byte[32]);

        // ok: java.insecure-random
        UUID.randomUUID();

        // ok: java.insecure-random
        RandomGenerator.of("SecureRandom");

        // ok: java.insecure-random
        RandomStringUtils.secure().nextAlphanumeric(32);

        // ok: java.insecure-random
        RandomStringUtils.random(32, 0, 0, true, true, null, secure);

        // ok: java.insecure-random
        RandomStringUtils.random(32, 0, 0, true, true, null, new SecureRandom());

        // ok: java.insecure-random
        RandomUtils.secure().randomBytes(32);
    }
}

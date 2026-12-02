package com.acme.random;

// java.insecure-random with explicit non-java.lang Math and StrictMath imports.
// OpenGrep runs this file as an additional test of the rule (insecure-random.yml).

import com.acme.other.Math;
import com.acme.other.StrictMath;

public class InsecureRandomShadowedImports {

    double shadowedCustomCalls() {
        // Bare Math.random() / StrictMath.random() resolve to com.acme.other.* and must stay quiet.
        // ok: java.insecure-random
        double a = Math.random();
        // ok: java.insecure-random
        double b = StrictMath.random();
        return a + b;
    }

    double qualifiedJdkCalls() {
        // Explicit java.lang.Math.random() / java.lang.StrictMath.random() must still be reported.
        // ruleid: java.insecure-random
        double a = java.lang.Math.random();
        // ruleid: java.insecure-random
        double b = java.lang.StrictMath.random();
        return a + b;
    }
}

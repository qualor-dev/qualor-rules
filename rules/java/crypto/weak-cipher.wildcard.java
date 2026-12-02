package com.acme.vault;

// java.weak-cipher with Bouncy Castle wildcard imports (`import org.bouncycastle.crypto.modes.*;`).
// OpenGrep runs this file as a second test of the rule (weak-cipher.yml).

import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.engines.*;
import org.bouncycastle.crypto.modes.*;
import org.bouncycastle.crypto.paddings.*;

class WildcardBouncyCastleCiphers {

    void wildcardWeak() {
        // ruleid: java.weak-cipher
        new DESEngine();
        // ruleid: java.weak-cipher
        new BufferedBlockCipher(new AESEngine());
        BlockCipher raw = new AESEngine();
        // ruleid: java.weak-cipher
        new PaddedBufferedBlockCipher(raw);
        // Reassigning a raw engine to another raw engine stays reported.
        BlockCipher stillRaw = new AESEngine();
        stillRaw = new AESLightEngine();
        // ruleid: java.weak-cipher
        new DefaultBufferedBlockCipher(stillRaw);
    }

    void wildcardSafe() {
        // ok: java.weak-cipher
        new PaddedBufferedBlockCipher(new CBCBlockCipher(new AESEngine()));
        // ok: java.weak-cipher
        new DefaultBufferedBlockCipher(CBCBlockCipher.newInstance(AESEngine.newInstance()));

        // Reassigning a raw engine local to a mode wrapper under wildcard imports must stay quiet.
        BlockCipher eng = new AESEngine();
        eng = new CBCBlockCipher(eng);
        // ok: java.weak-cipher
        new PaddedBufferedBlockCipher(eng);

        BlockCipher engFactory = AESEngine.newInstance();
        engFactory = CBCBlockCipher.newInstance(engFactory);
        // ok: java.weak-cipher
        new DefaultBufferedBlockCipher(engFactory);

        BlockCipher engSic = new AESEngine();
        engSic = SICBlockCipher.newInstance(engSic);
        // ok: java.weak-cipher
        new BufferedBlockCipher(engSic);

        BlockCipher engQualified = new AESEngine();
        engQualified = new org.bouncycastle.crypto.modes.CBCBlockCipher(engQualified);
        // ok: java.weak-cipher
        new PaddedBufferedBlockCipher(engQualified);
    }
}

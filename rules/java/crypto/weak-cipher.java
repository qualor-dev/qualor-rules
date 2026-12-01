package com.acme.vault;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Properties;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.NullCipher;
import javax.crypto.SecretKey;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.BufferedBlockCipher;
import org.bouncycastle.crypto.DefaultBufferedBlockCipher;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.AESFastEngine;
import org.bouncycastle.crypto.engines.AESLightEngine;
import org.bouncycastle.crypto.engines.ARIAEngine;
import org.bouncycastle.crypto.engines.BlowfishEngine;
import org.bouncycastle.crypto.engines.CamelliaEngine;
import org.bouncycastle.crypto.engines.CamelliaLightEngine;
import org.bouncycastle.crypto.engines.DESEngine;
import org.bouncycastle.crypto.engines.DESedeEngine;
import org.bouncycastle.crypto.engines.DESedeWrapEngine;
import org.bouncycastle.crypto.engines.NullEngine;
import org.bouncycastle.crypto.engines.RC2Engine;
import org.bouncycastle.crypto.engines.RC2WrapEngine;
import org.bouncycastle.crypto.engines.RC4Engine;
import org.bouncycastle.crypto.engines.RC532Engine;
import org.bouncycastle.crypto.engines.SM4Engine;
import org.bouncycastle.crypto.engines.SerpentEngine;
import org.bouncycastle.crypto.engines.TwofishEngine;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.modes.CCMBlockCipher;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.SICBlockCipher;
import org.bouncycastle.crypto.paddings.PKCS7Padding;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;

public class Ciphers {
    private static final String LEGACY = "DESede/CBC/PKCS5Padding";
    private static final String MODERN = "AES/GCM/NoPadding";
    private final Properties settings = new Properties();

    // Broken or legacy algorithms: DES, Triple DES, RC2, RC4 (ARCFOUR) and Blowfish, in any mode.
    void brokenAlgorithms() throws GeneralSecurityException {
        // ruleid: java.weak-cipher
        Cipher.getInstance("DES/CBC/PKCS5Padding");
        // ruleid: java.weak-cipher
        Cipher.getInstance("DES");
        // ruleid: java.weak-cipher
        Cipher.getInstance("DESede/CBC/NoPadding");
        // ruleid: java.weak-cipher
        Cipher.getInstance("TripleDES/CBC/PKCS5Padding");
        // ruleid: java.weak-cipher
        Cipher.getInstance("DESedeWrap");
        // ruleid: java.weak-cipher
        Cipher.getInstance("RC2/CBC/PKCS5Padding");
        // ruleid: java.weak-cipher
        Cipher.getInstance("RC4");
        // ruleid: java.weak-cipher
        Cipher.getInstance("ARCFOUR");
        // ruleid: java.weak-cipher
        Cipher.getInstance("Blowfish/CBC/PKCS5Padding");
        // RC5 (a 64-bit block in its RC5-32 form) from the Bouncy Castle provider.
        // ruleid: java.weak-cipher
        Cipher.getInstance("RC5/CBC/PKCS5Padding", "BC");
        // Algorithm names are not case-sensitive.
        // ruleid: java.weak-cipher
        Cipher.getInstance("des/cbc/pkcs5padding");
        // With a provider name.
        // ruleid: java.weak-cipher
        Cipher.getInstance("DES/CBC/PKCS5Padding", "SunJCE");
        // ruleid: java.weak-cipher
        javax.crypto.Cipher.getInstance("RC4");
        // A constant, a local variable, and a name built from literals.
        // ruleid: java.weak-cipher
        Cipher.getInstance(LEGACY);
        String algorithm = "Blowfish";
        // ruleid: java.weak-cipher
        Cipher cipher = Cipher.getInstance(algorithm);
        // ruleid: java.weak-cipher
        Cipher.getInstance("DES" + "/ECB/PKCS5Padding");
    }

    // A weak cipher as the default of a configuration lookup is used whenever the key is unset,
    // but the configured value decides, and it is not in the code.
    void weakDefaults() throws GeneralSecurityException {
        // todoruleid: java.weak-cipher
        Cipher.getInstance(settings.getProperty("vault.cipher", "DESede/ECB/PKCS5Padding"));
        String fallback = System.getProperty("vault.cipher", "Blowfish");
        // todoruleid: java.weak-cipher
        Cipher.getInstance(fallback);
    }

    // Password-based encryption built on DES, Triple DES, RC2 or RC4.
    void weakPasswordBased() throws GeneralSecurityException {
        // ruleid: java.weak-cipher
        Cipher.getInstance("PBEWithMD5AndDES");
        // ruleid: java.weak-cipher
        Cipher.getInstance("PBEWithMD5AndTripleDES");
        // ruleid: java.weak-cipher
        Cipher.getInstance("PBEWithSHA1AndDESede");
        // ruleid: java.weak-cipher
        Cipher.getInstance("PBEWithSHA1AndRC2_40");
        // ruleid: java.weak-cipher
        Cipher.getInstance("PBEWithSHA1AndRC4_128");
        // The full transformation, with the mode and padding the providers use.
        // ruleid: java.weak-cipher
        Cipher.getInstance("PBEWithMD5AndDES/CBC/PKCS5Padding");
        // ruleid: java.weak-cipher
        Cipher.getInstance("PBEWithSHA1AndRC2_40/CBC/PKCS5Padding");
        // ok: java.weak-cipher
        Cipher.getInstance("PBEWithHmacSHA256AndAES_256");
        // ok: java.weak-cipher
        Cipher.getInstance("PBEWithHmacSHA256AndAES_256/CBC/PKCS5Padding");
    }

    // ECB mode: equal plaintext blocks give equal ciphertext blocks. "AES" alone is ECB too: the
    // SunJCE provider's default mode.
    void ecb() throws GeneralSecurityException {
        // ruleid: java.weak-cipher
        Cipher.getInstance("AES/ECB/PKCS5Padding");
        // ruleid: java.weak-cipher
        Cipher.getInstance("AES");
        // ruleid: java.weak-cipher
        Cipher.getInstance("AES_256");
        // ruleid: java.weak-cipher
        Cipher.getInstance("AES_128/ECB/NoPadding");
        // ruleid: java.weak-cipher
        Cipher.getInstance("Camellia/ECB/PKCS5Padding", "BC");
    }

    // RSA without padding is textbook RSA: deterministic and malleable.
    void rsa() throws GeneralSecurityException {
        // ruleid: java.weak-cipher
        Cipher.getInstance("RSA/ECB/NoPadding");
        // ruleid: java.weak-cipher
        Cipher.getInstance("RSA/NONE/NoPadding", "BC");
        // The ECB in RSA names is nominal: RSA encrypts one block.
        // ok: java.weak-cipher
        Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        // ok: java.weak-cipher
        Cipher.getInstance("RSA/ECB/OAEPPadding");
        // PKCS #1 v1.5 padding (also the default of "RSA") is not reported.
        // ok: java.weak-cipher
        Cipher.getInstance("RSA/ECB/PKCS1Padding");
        // ok: java.weak-cipher
        Cipher.getInstance("RSA");
    }

    // NullCipher does not encrypt at all.
    Cipher nothing() {
        // ruleid: java.weak-cipher
        return new NullCipher();
    }

    // Bouncy Castle lightweight API: broken engines and unwrapped block engines (ECB mode).
    void bouncyCastleWeak(AESEngine aesParam) {
        // ruleid: java.weak-cipher
        new DESEngine();
        // ruleid: java.weak-cipher
        new org.bouncycastle.crypto.engines.DESEngine();
        // ruleid: java.weak-cipher
        new DESedeEngine();
        // ruleid: java.weak-cipher
        new DESedeWrapEngine();
        // ruleid: java.weak-cipher
        new RC2Engine();
        // ruleid: java.weak-cipher
        new RC2WrapEngine();
        // ruleid: java.weak-cipher
        new RC4Engine();
        // ruleid: java.weak-cipher
        new BlowfishEngine();
        // ruleid: java.weak-cipher
        new RC532Engine();
        // ruleid: java.weak-cipher
        new NullEngine();
        // ruleid: java.weak-cipher
        new NullEngine(16);

        // Unwrapped block engines passed directly to *BufferedBlockCipher run in ECB mode.
        // ruleid: java.weak-cipher
        new BufferedBlockCipher(new AESEngine());
        // ruleid: java.weak-cipher
        new BufferedBlockCipher(AESEngine.newInstance());
        // ruleid: java.weak-cipher
        new DefaultBufferedBlockCipher(AESEngine.newInstance());
        // ruleid: java.weak-cipher
        new PaddedBufferedBlockCipher(new AESEngine());
        // ruleid: java.weak-cipher
        new PaddedBufferedBlockCipher(AESEngine.newInstance(), new PKCS7Padding());
        // ruleid: java.weak-cipher
        new BufferedBlockCipher(new AESLightEngine());
        // ruleid: java.weak-cipher
        new DefaultBufferedBlockCipher(new AESFastEngine());
        // ruleid: java.weak-cipher
        new PaddedBufferedBlockCipher(new CamelliaEngine());
        // ruleid: java.weak-cipher
        new PaddedBufferedBlockCipher(new CamelliaLightEngine());
        // ruleid: java.weak-cipher
        new DefaultBufferedBlockCipher(new TwofishEngine());
        // ruleid: java.weak-cipher
        new BufferedBlockCipher(new SerpentEngine());
        // ruleid: java.weak-cipher
        new PaddedBufferedBlockCipher(new SM4Engine());
        // ruleid: java.weak-cipher
        new DefaultBufferedBlockCipher(new ARIAEngine());

        // Raw engine held in a variable before being passed unwrapped.
        BlockCipher rawAes = new AESEngine();
        // ruleid: java.weak-cipher
        new PaddedBufferedBlockCipher(rawAes);
        var rawFactory = AESEngine.newInstance();
        // ruleid: java.weak-cipher
        new DefaultBufferedBlockCipher(rawFactory);
        BlockCipher rawLight = new AESLightEngine();
        // ruleid: java.weak-cipher
        new BufferedBlockCipher(rawLight);
        BlockCipher rawFast = new AESFastEngine();
        // ruleid: java.weak-cipher
        new PaddedBufferedBlockCipher(rawFast, new PKCS7Padding());
        BlockCipher rawCamellia = new CamelliaEngine();
        // ruleid: java.weak-cipher
        new DefaultBufferedBlockCipher(rawCamellia);
        BlockCipher rawCamelliaLight = new CamelliaLightEngine();
        // ruleid: java.weak-cipher
        new BufferedBlockCipher(rawCamelliaLight);
        BlockCipher rawTwofish = new TwofishEngine();
        // ruleid: java.weak-cipher
        new PaddedBufferedBlockCipher(rawTwofish);
        BlockCipher rawSerpent = new SerpentEngine();
        // ruleid: java.weak-cipher
        new DefaultBufferedBlockCipher(rawSerpent);
        BlockCipher rawSm4 = new SM4Engine();
        // ruleid: java.weak-cipher
        new BufferedBlockCipher(rawSm4);
        BlockCipher rawAria = new ARIAEngine();
        // ruleid: java.weak-cipher
        new PaddedBufferedBlockCipher(rawAria);

        // Typed raw engine parameter passed directly unwrapped.
        // ruleid: java.weak-cipher
        new PaddedBufferedBlockCipher(aesParam);
    }

    // Safe Bouncy Castle lightweight API usages: wrapped in an authenticated or chaining mode.
    void bouncyCastleSafe(BlockCipher modeFromCaller) {
        // ok: java.weak-cipher
        GCMBlockCipher.newInstance(AESEngine.newInstance());
        // ok: java.weak-cipher
        new GCMBlockCipher(new AESEngine());
        // ok: java.weak-cipher
        new CBCBlockCipher(new AESEngine());
        // ok: java.weak-cipher
        new SICBlockCipher(new AESEngine());
        // ok: java.weak-cipher
        new CCMBlockCipher(new AESEngine());
        // ok: java.weak-cipher
        new ChaCha20Poly1305();
        // ok: java.weak-cipher
        new PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(AESEngine.newInstance()));
        // ok: java.weak-cipher
        new DefaultBufferedBlockCipher(new SICBlockCipher(new AESEngine()));
        // ok: java.weak-cipher
        new BufferedBlockCipher(new CBCBlockCipher(new CamelliaEngine()));

        BlockCipher wrapped = CBCBlockCipher.newInstance(AESEngine.newInstance());
        // ok: java.weak-cipher
        new PaddedBufferedBlockCipher(wrapped);
        // Caller-supplied BlockCipher may already be wrapped in a mode.
        // ok: java.weak-cipher
        new PaddedBufferedBlockCipher(modeFromCaller);
        // Engine reassigned to a mode wrapper before being buffered.
        BlockCipher upgraded = new AESEngine();
        upgraded = new CBCBlockCipher(upgraded);
        // ok: java.weak-cipher
        new PaddedBufferedBlockCipher(upgraded);
        BlockCipher upgradedFactory = AESEngine.newInstance();
        upgradedFactory = CBCBlockCipher.newInstance(upgradedFactory);
        // ok: java.weak-cipher
        new DefaultBufferedBlockCipher(upgradedFactory);
    }

    // Safe ciphers and modes.
    void safe() throws GeneralSecurityException {
        // ok: java.weak-cipher
        Cipher.getInstance("AES/GCM/NoPadding");
        // ok: java.weak-cipher
        Cipher.getInstance(MODERN);
        // ok: java.weak-cipher
        Cipher.getInstance("ChaCha20-Poly1305");
        // ok: java.weak-cipher
        Cipher.getInstance("AES_256/GCM/NoPadding");
        // Unauthenticated modes are not what this rule is about.
        // ok: java.weak-cipher
        Cipher.getInstance("AES/CBC/PKCS5Padding");
        // ok: java.weak-cipher
        Cipher.getInstance("AES/CTR/NoPadding");
        // Key wrapping.
        // ok: java.weak-cipher
        Cipher.getInstance("AESWrap");
        // ok: java.weak-cipher
        Cipher.getInstance("AES/KW/NoPadding");
        // The name comes from configuration: the deployment decides.
        // ok: java.weak-cipher
        Cipher.getInstance(settings.getProperty("vault.cipher"));
        // ok: java.weak-cipher
        Cipher.getInstance(settings.getProperty("vault.cipher", "AES/GCM/NoPadding"));
        String configured = System.getProperty("vault.cipher", MODERN);
        // ok: java.weak-cipher
        Cipher.getInstance(configured);
        // A key generator for DES: the cipher that uses the key is what is reported.
        // ok: java.weak-cipher
        KeyGenerator.getInstance("DES");
        // Another API with a getInstance method.
        // ok: java.weak-cipher
        MessageDigest.getInstance("SHA-256");
        // ok: java.weak-cipher
        LegacyCodec.getInstance("DES");
    }

    // Limits.
    void limits(boolean compatible, SecretKey key) throws GeneralSecurityException {
        // A name chosen by a condition is not a constant.
        String chosen = compatible ? "DES/CBC/PKCS5Padding" : "AES/GCM/NoPadding";
        // todoruleid: java.weak-cipher
        Cipher.getInstance(chosen);
        // A name passed to a helper that creates the cipher.
        // todoruleid: java.weak-cipher
        create("RC4");
        // A raw Bouncy Castle engine returned by a helper method is not followed across calls.
        // todoruleid: java.weak-cipher
        new PaddedBufferedBlockCipher(rawEngine());
        // ECB on a single block (wrapping one 128-bit key) is what the JCA names page allows,
        // but it cannot be told apart from ECB on many blocks.
        Cipher single = Cipher.getInstance("AES/GCM/NoPadding");
        // todook: java.weak-cipher
        Cipher wrap = Cipher.getInstance("AES/ECB/NoPadding");
        wrap.init(Cipher.ENCRYPT_MODE, key);
        wrap.doFinal(new byte[16]);
    }

    private static Cipher create(String transformation) throws GeneralSecurityException {
        return Cipher.getInstance(transformation);
    }

    private static BlockCipher rawEngine() {
        return AESEngine.newInstance();
    }
}

class LegacyCodec {
    static LegacyCodec getInstance(String name) {
        return new LegacyCodec();
    }
}

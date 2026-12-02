package com.acme.crypto;

import static com.google.common.hash.Hashing.sha1;
import static org.apache.commons.codec.digest.DigestUtils.md5Hex;

import com.google.common.hash.HashFunction;
import com.google.common.hash.Hashing;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Provider;
import javax.crypto.Mac;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.codec.digest.HmacAlgorithms;
import org.apache.commons.codec.digest.HmacUtils;
import org.apache.commons.codec.digest.MessageDigestAlgorithms;

public class WeakHashExamples {

    private static final String LEGACY_ALG = "MD5";

    // -------------------------------------------------------------------------
    // 1. java.security.MessageDigest
    // -------------------------------------------------------------------------

    void messageDigestUnsafe(Provider provider) throws NoSuchAlgorithmException, NoSuchProviderException {
        // ruleid: java.weak-hash
        MessageDigest.getInstance("MD2");
        // ruleid: java.weak-hash
        MessageDigest.getInstance("MD5");
        // ruleid: java.weak-hash
        MessageDigest.getInstance("md5");
        // ruleid: java.weak-hash
        MessageDigest.getInstance("SHA");
        // ruleid: java.weak-hash
        MessageDigest.getInstance("SHA-1");
        // ruleid: java.weak-hash
        MessageDigest.getInstance("sha-1");
        // ruleid: java.weak-hash
        MessageDigest.getInstance("SHA1");
        // 2-arg overloads (String provider and Provider object)
        // ruleid: java.weak-hash
        MessageDigest.getInstance("MD5", "SUN");
        // ruleid: java.weak-hash
        MessageDigest.getInstance("SHA-1", provider);
        // Constant and Commons Codec MessageDigestAlgorithms constants
        // ruleid: java.weak-hash
        MessageDigest.getInstance(LEGACY_ALG);
        // ruleid: java.weak-hash
        MessageDigest.getInstance(MessageDigestAlgorithms.MD2);
        // ruleid: java.weak-hash
        MessageDigest.getInstance(MessageDigestAlgorithms.MD5);
        // ruleid: java.weak-hash
        MessageDigest.getInstance(MessageDigestAlgorithms.SHA_1);
        // ruleid: java.weak-hash
        MessageDigest.getInstance(MessageDigestAlgorithms.MD5, provider);
    }

    void messageDigestSafe(Provider provider) throws NoSuchAlgorithmException, NoSuchProviderException {
        // ok: java.weak-hash
        MessageDigest.getInstance("SHA-256");
        // ok: java.weak-hash
        MessageDigest.getInstance("SHA-384");
        // ok: java.weak-hash
        MessageDigest.getInstance("SHA-512");
        // ok: java.weak-hash
        MessageDigest.getInstance("SHA3-256");
        // ok: java.weak-hash
        MessageDigest.getInstance("SHA-256", "SUN");
        // ok: java.weak-hash
        MessageDigest.getInstance(MessageDigestAlgorithms.SHA_256, provider);
        // Leave HMAC out of weak-hash.
        // ok: java.weak-hash
        Mac.getInstance("HmacSHA1");
        // ok: java.weak-hash
        Mac.getInstance("HmacMD5");
    }

    // -------------------------------------------------------------------------
    // 2. Guava Hashing
    // -------------------------------------------------------------------------

    void guavaUnsafe(byte[] data) {
        // ruleid: java.weak-hash
        Hashing.md5().hashBytes(data);
        // ruleid: java.weak-hash
        Hashing.sha1().hashBytes(data);
        // Static import
        // ruleid: java.weak-hash
        HashFunction hf = sha1();
        hf.hashBytes(data);
    }

    void guavaSafe(byte[] data, Key key) {
        // ok: java.weak-hash
        Hashing.sha256().hashBytes(data);
        // ok: java.weak-hash
        Hashing.sha384().hashBytes(data);
        // ok: java.weak-hash
        Hashing.sha512().hashBytes(data);
        // ok: java.weak-hash
        Hashing.goodFastHash(128).hashBytes(data);
        // ok: java.weak-hash
        Hashing.murmur3_128().hashBytes(data);
        // Leave HMAC out of weak-hash.
        // ok: java.weak-hash
        Hashing.hmacSha1(key).hashBytes(data);
    }

    // -------------------------------------------------------------------------
    // 3. Apache Commons Codec DigestUtils
    // -------------------------------------------------------------------------

    void commonsCodecUnsafe(String input, byte[] bytes) {
        // ruleid: java.weak-hash
        DigestUtils.md2(bytes);
        // ruleid: java.weak-hash
        DigestUtils.md2Hex(input);
        // ruleid: java.weak-hash
        DigestUtils.md5(bytes);
        // ruleid: java.weak-hash
        DigestUtils.md5Hex(input);
        // Static import
        // ruleid: java.weak-hash
        md5Hex(input);
        // ruleid: java.weak-hash
        DigestUtils.sha(bytes);
        // ruleid: java.weak-hash
        DigestUtils.shaHex(input);
        // ruleid: java.weak-hash
        DigestUtils.sha1(bytes);
        // ruleid: java.weak-hash
        DigestUtils.sha1Hex(input);
        // ruleid: java.weak-hash
        DigestUtils.getMd2Digest();
        // ruleid: java.weak-hash
        DigestUtils.getMd5Digest();
        // ruleid: java.weak-hash
        DigestUtils.getShaDigest();
        // ruleid: java.weak-hash
        DigestUtils.getSha1Digest();
        // ruleid: java.weak-hash
        DigestUtils.getDigest("MD5");
        // ruleid: java.weak-hash
        DigestUtils.getDigest("SHA-1");
        // ruleid: java.weak-hash
        DigestUtils.getDigest(MessageDigestAlgorithms.MD2);
        // ruleid: java.weak-hash
        DigestUtils.getDigest(MessageDigestAlgorithms.MD5);
        // ruleid: java.weak-hash
        DigestUtils.getDigest(MessageDigestAlgorithms.SHA_1);
        // ruleid: java.weak-hash
        new DigestUtils("MD5").digestAsHex(input);
        // ruleid: java.weak-hash
        new DigestUtils("sha-1").digestAsHex(input);
        // ruleid: java.weak-hash
        new DigestUtils(MessageDigestAlgorithms.MD2).digestAsHex(input);
        // ruleid: java.weak-hash
        new DigestUtils(MessageDigestAlgorithms.MD5).digestAsHex(input);
        // ruleid: java.weak-hash
        new DigestUtils(MessageDigestAlgorithms.SHA_1).digestAsHex(input);
    }

    void commonsCodecSafe(String input, byte[] bytes, byte[] key) {
        // ok: java.weak-hash
        DigestUtils.sha256(bytes);
        // ok: java.weak-hash
        DigestUtils.sha256Hex(input);
        // ok: java.weak-hash
        DigestUtils.sha384Hex(input);
        // ok: java.weak-hash
        DigestUtils.sha512Hex(input);
        // ok: java.weak-hash
        DigestUtils.getSha256Digest();
        // ok: java.weak-hash
        DigestUtils.getDigest("SHA-256");
        // ok: java.weak-hash
        new DigestUtils("SHA-256").digestAsHex(input);
        // ok: java.weak-hash
        new DigestUtils(MessageDigestAlgorithms.SHA_256).digestAsHex(input);
        // Leave HMAC out of weak-hash.
        // ok: java.weak-hash
        new HmacUtils(HmacAlgorithms.HMAC_SHA_1, key).hmacHex(input);
    }

    // -------------------------------------------------------------------------
    // 4. Spring org.springframework.util.DigestUtils
    // -------------------------------------------------------------------------

    void springDigestUtilsUnsafe(byte[] bytes, InputStream in, StringBuilder sb) throws IOException {
        // ruleid: java.weak-hash
        org.springframework.util.DigestUtils.md5Digest(bytes);
        // ruleid: java.weak-hash
        org.springframework.util.DigestUtils.md5Digest(in);
        // ruleid: java.weak-hash
        org.springframework.util.DigestUtils.md5DigestAsHex(bytes);
        // ruleid: java.weak-hash
        org.springframework.util.DigestUtils.appendMd5DigestAsHex(bytes, sb);
    }

    // -------------------------------------------------------------------------
    // Look-alikes (ok:)
    // -------------------------------------------------------------------------

    static class CustomDigestUtils {
        static String md5(String s) { return s; }
        static String md5DigestAsHex(byte[] b) { return new String(b, StandardCharsets.UTF_8); }
    }

    static class CustomHashing {
        static CustomHashing sha1() { return new CustomHashing(); }
    }

    static class CustomDigest {
        static CustomDigest getInstance(String alg) { return new CustomDigest(); }
    }

    void lookAlikes(String s, byte[] b) {
        // ok: java.weak-hash
        CustomDigestUtils.md5(s);
        // ok: java.weak-hash
        CustomDigestUtils.md5DigestAsHex(b);
        // ok: java.weak-hash
        CustomHashing.sha1();
        // ok: java.weak-hash
        CustomDigest.getInstance("MD5");
    }

    // Known limits: algorithm name chosen dynamically or passed from another method is not followed.
    MessageDigest dynamicAlgorithmLimit(String alg) throws NoSuchAlgorithmException {
        // todoruleid: java.weak-hash
        return MessageDigest.getInstance(alg);
    }
}

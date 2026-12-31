// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.DNSSEC.Algorithm;
import org.xbill.DNS.DNSSEC.Digest;
import org.xbill.DNS.utils.base16;

class DNSSECWithBCProviderTest {

  private static final String KEY_ALGORITHM = "RSA";
  private final byte[] toSign = "The quick brown fox jumped over the lazy dog.".getBytes();

  @BeforeAll
  static void beforeAll() {
    Security.addProvider(new BouncyCastleProvider());
  }

  @AfterAll
  static void afterAll() {
    Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
  }

  @Test
  void testSignWithDNSSECAndBCProvider() throws Exception {
    // generate a signature
    KeyPairGenerator keyPairGenerator =
        KeyPairGenerator.getInstance(KEY_ALGORITHM, BouncyCastleProvider.PROVIDER_NAME);
    keyPairGenerator.initialize(512);
    KeyPair keyPair = keyPairGenerator.generateKeyPair();
    int algorithm = Algorithm.RSASHA1;
    byte[] signature =
        DNSSEC.sign(
            keyPair.getPrivate(),
            keyPair.getPublic(),
            algorithm,
            ByteBuffer.wrap(toSign),
            BouncyCastleProvider.PROVIDER_NAME);
    assertThat(signature).isNotNull();

    // verify the signature
    Signature verifier =
        Signature.getInstance(DNSSEC.algString(algorithm), BouncyCastleProvider.PROVIDER_NAME);
    verifier.initVerify(keyPair.getPublic());
    verifier.update(toSign);
    boolean verify = verifier.verify(signature);
    assertThat(verify).isTrue();
  }

  @Test
  void testGenerateDSDigestGost2012() throws IOException {
    DNSKEYRecord dnskey =
        (DNSKEYRecord)
            Record.fromString(
                Name.fromConstantString("example."),
                Type.DNSKEY,
                DClass.IN,
                3600,
                "257 3 23 p8Req8DLJOfPymO5vExuK4gCcihF5N1YL7veCJ47av+wh/qs9yJpD064k02rYUHfWnr7IjvJlbn3Z0sTZe9GRQ==",
                Name.root);
    byte[] expectedDigest =
        base16.fromString("6033725b0ccfc05d1e9d844d49c6cf890b13d5eac9439189947d5db6c8d1c1ec");
    assertThat(DNSSEC.generateDSDigest(dnskey, Digest.GOST3411_12)).containsExactly(expectedDigest);
  }

  @Test
  void testGenerateDSDigestSm3() throws IOException {
    // ZSK from RFC 9563 Section 6's worked example.
    DNSKEYRecord dnskey =
        (DNSKEYRecord)
            Record.fromString(
                Name.fromConstantString("example."),
                Type.DNSKEY,
                DClass.IN,
                3600,
                "256 3 17 7EQ32PTAp+1ac6R9Ze2nfB8pPc2OJqkHSjugALr4SuD9awuQxhfw7wMpiXv7JK4/VwwTrCxJwu+qUuDsgoBK4w==",
                Name.root);
    // Digest verified with Example_Program from RFC 9563 Section 9.2
    byte[] expectedDigest =
        base16.fromString("a774c0921b6fe91f2184a43ea5ca27d39d64677b757a0a369d9c78d4a65fa220");
    assertThat(DNSSEC.generateDSDigest(dnskey, Digest.SM3)).containsExactly(expectedDigest);
  }
}

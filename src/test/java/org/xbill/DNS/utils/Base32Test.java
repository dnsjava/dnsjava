// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS.utils;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class Base32Test {
  private final base32 padded = new base32(base32.Alphabet.BASE32, true, false);
  private final base32 unpaddedHex = new base32(base32.Alphabet.BASE32HEX, false, false);

  @ParameterizedTest
  @CsvSource({
    "ME======, a",
    "MFRA====, ab",
    "MFRGG===, abc",
    "MFRGGZA=, abcd",
    "MFRGGZDF, abcde",
    "MFRGGZDFME======, abcdea"
  })
  void decodesValidPadding(String encoded, String expected) {
    assertThat(padded.fromString(encoded)).isEqualTo(expected.getBytes(StandardCharsets.US_ASCII));
  }

  @ParameterizedTest
  @ValueSource(strings = {"ME=A====", "MFRGG=A=", "ME======MFRGGZDF", "MFRGGZA=MFRGGZDF"})
  void rejectsMisplacedPadding(String encoded) {
    assertThat(padded.fromString(encoded)).as(encoded).isNull();
  }

  @Test
  void decodesUnpaddedHex() {
    assertThat(unpaddedHex.fromString("C4")).isEqualTo("a".getBytes(StandardCharsets.US_ASCII));
  }

  @Test
  void rejectsEmbeddedPaddingInUnpaddedHex() {
    assertThat(unpaddedHex.fromString("C4=C")).isNull();
  }

  @Test
  void roundTripsPartialFinalBlock() {
    byte[] input = "abcdea".getBytes(StandardCharsets.US_ASCII);
    assertThat(padded.fromString(padded.toString(input))).isEqualTo(input);
    assertThat(unpaddedHex.fromString(unpaddedHex.toString(input))).isEqualTo(input);
  }
}

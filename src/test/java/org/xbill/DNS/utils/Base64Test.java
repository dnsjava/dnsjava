// SPDX-License-Identifier: BSD-3-Clause
// -*- Java -*-
//
// Copyright (c) 2005, Matthew J. Rutherford <rutherfo@cs.colorado.edu>
// Copyright (c) 2005, University of Colorado at Boulder
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
// * Redistributions of source code must retain the above copyright
//   notice, this list of conditions and the following disclaimer.
//
// * Redistributions in binary form must reproduce the above copyright
//   notice, this list of conditions and the following disclaimer in the
//   documentation and/or other materials provided with the distribution.
//
// * Neither the name of the University of Colorado at Boulder nor the
//   names of its contributors may be used to endorse or promote
//   products derived from this software without specific prior written
//   permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
// A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
// LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
package org.xbill.DNS.utils;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class Base64Test {
  @Test
  void toString_empty() {
    byte[] data = BaseUtils.EMPTY_BYTES;
    String out = base64.toString(data);
    assertThat(out).isEmpty();
  }

  @Test
  void toString_basic1() {
    byte[] data = {0};
    String out = base64.toString(data);
    assertThat(out).isEqualTo("AA==");
  }

  @Test
  void toString_basic2() {
    byte[] data = {0, 0};
    String out = base64.toString(data);
    assertThat(out).isEqualTo("AAA=");
  }

  @Test
  void toString_basic3() {
    byte[] data = {0, 0, 1};
    String out = base64.toString(data);
    assertThat(out).isEqualTo("AAAB");
  }

  @Test
  void toString_basic4() {
    byte[] data = {(byte) 0xFC, 0, 0};
    String out = base64.toString(data);
    assertThat(out).isEqualTo("/AAA");
  }

  @Test
  void toString_basic5() {
    byte[] data = {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF};
    String out = base64.toString(data);
    assertThat(out).isEqualTo("////");
  }

  @Test
  void toString_basic6() {
    byte[] data = {1, 2, 3, 4, 5, 6, 7, 8, 9};
    String out = base64.toString(data);
    assertThat(out).isEqualTo("AQIDBAUGBwgJ");
  }

  @Test
  void toString_urlAlphabetAndPadding() {
    assertThat(base64.toString(new byte[0], true)).isEmpty();
    assertThat(base64.toString(new byte[] {(byte) 0xfb}, true)).isEqualTo("-w");
    assertThat(base64.toString(new byte[] {(byte) 0xfb, (byte) 0xff}, true)).isEqualTo("-_8");
    assertThat(base64.toString(new byte[] {(byte) 0xfb, (byte) 0xff, (byte) 0xff}, true))
        .isEqualTo("-___");
  }

  @Test
  void toString_usesDefaultCharset() {
    byte[] data = {(byte) 0xfb, (byte) 0xff};
    assertThat(base64.toString(data)).isEqualTo(new String(new byte[] {'+', '/', '8', '='}));
    assertThat(base64.toString(data, true)).isEqualTo(new String(new byte[] {'-', '_', '8'}));
  }

  @Test
  void formatString_empty1() {
    String out = base64.formatString(BaseUtils.EMPTY_BYTES, 5, "", false);
    assertThat(out).isEmpty();
  }

  @Test
  void formatString_shorter() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 13, "", false);
    assertThat(out).isEqualTo("AQIDBAUGBwgJ");
  }

  @Test
  void formatString_sameLength() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 12, "", false);
    assertThat(out).isEqualTo("AQIDBAUGBwgJ");
  }

  @Test
  void formatString_oneBreak() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 10, "", false);
    assertThat(out).isEqualTo("AQIDBAUGBw\ngJ");
  }

  @Test
  void formatString_twoBreaks1() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 5, "", false);
    assertThat(out).isEqualTo("AQIDB\nAUGBw\ngJ");
  }

  @Test
  void formatString_twoBreaks2() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 4, "", false);
    assertThat(out).isEqualTo("AQID\nBAUG\nBwgJ");
  }

  @Test
  void formatString_shorterWithPrefix() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 13, "!_", false);
    assertThat(out).isEqualTo("!_AQIDBAUGBwgJ");
  }

  @Test
  void formatString_sameLengthWithPrefix() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 12, "!_", false);
    assertThat(out).isEqualTo("!_AQIDBAUGBwgJ");
  }

  @Test
  void formatString_oneBreakWithPrefix() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 10, "!_", false);
    assertThat(out).isEqualTo("!_AQIDBAUGBw\n!_gJ");
  }

  @Test
  void formatString_twoBreaks1WithPrefix() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 5, "!_", false);
    assertThat(out).isEqualTo("!_AQIDB\n!_AUGBw\n!_gJ");
  }

  @Test
  void formatString_twoBreaks2WithPrefix() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 4, "!_", false);
    assertThat(out).isEqualTo("!_AQID\n!_BAUG\n!_BwgJ");
  }

  @Test
  void formatString_shorterWithPrefixAndClose() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 13, "!_", true);
    assertThat(out).isEqualTo("!_AQIDBAUGBwgJ )");
  }

  @Test
  void formatString_sameLengthWithPrefixAndClose() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 12, "!_", true);
    assertThat(out).isEqualTo("!_AQIDBAUGBwgJ )");
  }

  @Test
  void formatString_oneBreakWithPrefixAndClose() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 10, "!_", true);
    assertThat(out).isEqualTo("!_AQIDBAUGBw\n!_gJ )");
  }

  @Test
  void formatString_twoBreaks1WithPrefixAndClose() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 5, "!_", true);
    assertThat(out).isEqualTo("!_AQIDB\n!_AUGBw\n!_gJ )");
  }

  @Test
  void formatString_twoBreaks2WithPrefixAndClose() {
    byte[] in = {1, 2, 3, 4, 5, 6, 7, 8, 9}; // "AQIDBAUGBwgJ" (12 chars)
    String out = base64.formatString(in, 4, "!_", true);
    assertThat(out).isEqualTo("!_AQID\n!_BAUG\n!_BwgJ )");
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void fromString_empty1(boolean useUrl) {
    byte[] out = base64.fromString("", useUrl);
    assertThat(out).isEmpty();
  }

  @Test
  void fromString_basic1() {
    byte[] exp = {0};
    byte[] out = base64.fromString("AA==");
    assertThat(out).containsExactly(exp);
  }

  @Test
  void fromString_basic1_url() {
    byte[] out = base64.fromString("AA==", true);
    assertThat(out).isNull();
  }

  @Test
  void fromString_basic2() {
    byte[] exp = {0, 0};
    byte[] out = base64.fromString("AAA=");
    assertThat(out).containsExactly(exp);
  }

  @Test
  void fromString_basic2_url() {
    byte[] out = base64.fromString("AAA=", true);
    assertThat(out).isNull();
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void fromString_basic3(boolean useUrl) {
    byte[] exp = {0, 0, 1};
    byte[] out = base64.fromString("AAAB", useUrl);
    assertThat(out).containsExactly(exp);
  }

  @Test
  void fromString_basic4() {
    byte[] exp = {(byte) 0xFC, 0, 0};
    byte[] out = base64.fromString("/AAA");
    assertThat(out).containsExactly(exp);
  }

  @Test
  void fromString_basic4_url() {
    byte[] out = base64.fromString("/AAA", true);
    assertThat(out).isNull();
  }

  @Test
  void fromString_basic5() {
    byte[] exp = {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF};
    byte[] out = base64.fromString("////");
    assertThat(out).containsExactly(exp);
  }

  @Test
  void fromString_basic5_url() {
    byte[] out = base64.fromString("////", true);
    assertThat(out).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void fromString_basic6(boolean useUrl) {
    byte[] exp = {1, 2, 3, 4, 5, 6, 7, 8, 9};
    byte[] out = base64.fromString("AQIDBAUGBwgJ", useUrl);
    assertThat(out).containsExactly(exp);
  }

  @ParameterizedTest
  @CsvSource({
    "AAA,true", "AA,true", "A,true", "BB==,true", "BBB=,true",
    "AAA,false", "AA,false", "A,false", "BB==,false", "BBB=,false",
  })
  void fromString_invalid1(String input, boolean useUrl) {
    byte[] out = base64.fromString(input, useUrl);
    assertThat(out).isNull();
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void fromString_invalid2(boolean useUrl) {
    byte[] exp = {0, 0, 1};
    byte[] out = base64.fromString("A.A.A.B.", useUrl);
    assertThat(out).containsExactly(exp);
  }

  @ParameterizedTest
  @ValueSource(strings = {"AA=A", "=AAA", "A=AA", "A===", "AA==AAAA", "AAA=AAAA"})
  void fromString_misplacedPadding(String input) {
    assertThat(base64.fromString(input)).isNull();
  }

  @Test
  void fromString_paddingInLastBlock() {
    assertThat(base64.fromString("AAAAAA==")).containsExactly(0, 0, 0, 0);
  }

  @Test
  void fromString_matchesOriginalForEdgeCases() {
    String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    String longInput = new String(new char[4096]).replace('\0', 'A');
    for (int i = 0; i < alphabet.length(); i++) {
      for (String input :
          new String[] {
            "A" + alphabet.charAt(i) + "==",
            "AA" + alphabet.charAt(i) + "=",
            "AAAAA" + alphabet.charAt(i) + "==",
            "AAAAAA" + alphabet.charAt(i) + "="
          }) {
        assertMatchesOriginal(input);
      }
    }

    for (String input :
        new String[] {
          "",
          "=",
          "====",
          "AA=A",
          "=AAA",
          "AA==AAAA",
          "AA==!!",
          "AA=.=!",
          "////",
          "____",
          "----",
          "++++",
          "A+A/A-A_",
          "\u00e9A\u20acA\ud83d\ude00==",
          "AA\u0000==",
          "AAA",
          "AA",
          "A",
          longInput,
          longInput.substring(1),
          longInput.substring(4) + "AA=="
        }) {
      assertMatchesOriginal(input);
    }
  }

  @Test
  void fromString_matchesOriginalForRandomInputs() {
    String characters =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_- .\n\u0000\u00e9\u20ac\ud83d\ude00";
    Random random = new Random(0x5eed);
    for (int iteration = 0; iteration < 20000; iteration++) {
      StringBuilder input = new StringBuilder();
      int length = random.nextInt(100);
      for (int i = 0; i < length; i++) {
        input.append(characters.charAt(random.nextInt(characters.length())));
      }
      assertMatchesOriginal(input.toString());
    }

    for (int length = 0; length < 1024; length++) {
      byte[] data = new byte[length];
      random.nextBytes(data);
      for (String encoded :
          new String[] {
            Base64.getEncoder().encodeToString(data),
            Base64.getUrlEncoder().withoutPadding().encodeToString(data)
          }) {
        assertMatchesOriginal(encoded);
        assertMatchesOriginal(
            "!"
                + encoded.substring(0, encoded.length() / 2)
                + ".\n"
                + encoded.substring(encoded.length() / 2)
                + "!");
      }
    }
  }

  private static void assertMatchesOriginal(String input) {
    for (boolean useUrl : new boolean[] {false, true}) {
      assertThat(base64.fromString(input, useUrl))
          .as("input %s, URL mode %s", input, useUrl)
          .isEqualTo(originalDecode(input, useUrl));
    }
  }

  private static byte[] originalDecode(String input, boolean useUrl) {
    String alphabet =
        useUrl
            ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    ByteArrayOutputStream filtered = new ByteArrayOutputStream();
    for (byte b : input.getBytes(StandardCharsets.US_ASCII)) {
      if (alphabet.indexOf((char) b) >= 0) {
        filtered.write(b);
      }
    }
    byte[] data = filtered.toByteArray();
    if (data.length % 4 != 0) {
      return null;
    }
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (int i = 0; i < data.length; i += 4) {
      int a = alphabet.indexOf(data[i]);
      int b = alphabet.indexOf(data[i + 1]);
      int c = alphabet.indexOf(data[i + 2]);
      int d = alphabet.indexOf(data[i + 3]);
      if (a == 64
          || b == 64
          || (c == 64 && d != 64)
          || (i < data.length - 4 && (c == 64 || d == 64))
          || (c == 64 && (b & 15) != 0)
          || (d == 64 && c != 64 && (c & 3) != 0)) {
        return null;
      }
      output.write((a << 2) + (b >> 4));
      if (c != 64) {
        output.write((b << 4) + (c >> 2));
        if (d != 64) {
          output.write((c << 6) + d);
        }
      }
    }
    return output.toByteArray();
  }
}

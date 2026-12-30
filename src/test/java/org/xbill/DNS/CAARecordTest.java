// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CAARecordTest {
  Name n = Name.fromConstantString("my.name.");

  @Test
  void mixedCaseTagRoundTripsAndPresentsLowercase() throws IOException {
    CAARecord caa = new CAARecord(n, DClass.IN, 3600, 0, "IsSuE", "example");
    assertThat(caa.getTag()).isEqualTo("issue");
    assertThat(caa.rrToString()).contains(" issue ");

    DNSOutput out = new DNSOutput();
    caa.rrToWire(out, null, false);
    CAARecord parsed = new CAARecord();
    parsed.rrFromWire(new DNSInput(out.toByteArray()));
    assertThat(parsed.getTag()).isEqualTo("issue");
  }

  @SuppressWarnings("deprecation")
  @Test
  void ctor_6arg() {
    CAARecord caa = new CAARecord(n, DClass.IN, 0, CAARecord.Flags.IssuerCritical, "1", "");
    assertThat(caa.getFlags()).isEqualTo(CAARecord.Flags.IssuerCritical);
    assertThat(caa.getTag()).isEqualTo("1");
    assertThat(caa.getValue()).isEmpty();
    assertThat(caa.getValueAsByteArray()).isEmpty();
  }

  @Test
  void flagNamesAndValues() {
    assertThat(CAARecord.Flags.string(0)).isEqualTo("IssuerCritical");
    assertThat(CAARecord.Flags.string(7)).isEqualTo("7");
    assertThat(CAARecord.Flags.value("IssuerCritical")).isZero();
    assertThat(CAARecord.Flags.value("7")).isEqualTo(7);
    assertThat(CAARecord.Flags.value("unknown")).isEqualTo(-1);
    CAARecord.Flags.check(7);
    assertThatThrownBy(() -> CAARecord.Flags.check(8)).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void flagListConstructor() {
    CAARecord caa =
        new CAARecord(
            n,
            DClass.IN,
            3600,
            Arrays.asList(CAARecord.Flags.ISSUER_CRITICAL, 7),
            "ISSUE",
            "example");
    assertThat(caa.getFlags()).isEqualTo(129);
    assertThat(caa.getFlag(0)).isTrue();
    assertThat(caa.getFlag(1)).isFalse();
    assertThat(caa.getFlag(7)).isTrue();
    assertThat(caa.getTag()).isEqualTo("issue");
    assertThat(caa.getValue()).isEqualTo("example");

    assertThat(new CAARecord(n, DClass.IN, 0, null, "issue", "").getFlags()).isZero();
    assertThat(new CAARecord(n, DClass.IN, 0, Collections.emptyList(), "issue", "").getFlags())
        .isZero();

    List<Integer> listOfNineInts = Collections.nCopies(9, 0);
    assertThatThrownBy(() -> new CAARecord(n, DClass.IN, 0, listOfNineInts, "issue", ""))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Number of flags exceeds allowed size of 8");

    List<Integer> nullListEntry = Arrays.asList(0, null);
    assertThatThrownBy(() -> new CAARecord(n, DClass.IN, 0, nullListEntry, "issue", ""))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Flag value must not be null");

    assertThatThrownBy(
            () -> new CAARecord(n, DClass.IN, 0, Collections.singletonList(9), "issue", ""))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void constructorsRejectBadValueEscapes() {
    assertThatThrownBy(() -> new CAARecord(n, DClass.IN, 0, 0, "issue", "\\256"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasCauseInstanceOf(TextParseException.class);
    assertThatThrownBy(
            () -> new CAARecord(n, DClass.IN, 0, Collections.emptyList(), "issue", "\\256"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasCauseInstanceOf(TextParseException.class);
  }

  @Test
  void nullAndBoundaryTags() {
    assertThatThrownBy(() -> new CAARecord(n, DClass.IN, 0, 0, null, ""))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("invalid tag");
    String tag = String.join("", Collections.nCopies(255, "a"));
    assertThat(new CAARecord(n, DClass.IN, 0, 0, tag, "").getTag()).isEqualTo(tag);
    assertThat(new CAARecord(n, DClass.IN, 0, 0, "09AZaz", "").getTag()).isEqualTo("09azaz");
  }

  @SuppressWarnings("deprecation")
  @ParameterizedTest
  @ValueSource(
      ints = {
        0, 256,
      })
  void validateTagLengths(int tagLength) {
    String tag = new String(new char[tagLength]);
    assertThatThrownBy(
            () -> new CAARecord(n, DClass.IN, 3600, CAARecord.Flags.IssuerCritical, tag, ""))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("invalid tag");
  }

  @SuppressWarnings("deprecation")
  @ParameterizedTest
  @ValueSource(
      strings = {
        ",", " ", "~",
      })
  void validateTagCharacters(String tag) {
    assertThatThrownBy(
            () -> new CAARecord(n, DClass.IN, 3600, CAARecord.Flags.IssuerCritical, tag, ""))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("invalid tag; must be");
  }

  @Test
  void validateTagCharactersFromWireFormat() {
    CAARecord caa = new CAARecord();
    DNSOutput out = new DNSOutput();
    out.writeU8(0); // flags
    out.writeCountedString(new byte[] {'a', 'b', '~'});
    DNSInput in = new DNSInput(out.toByteArray());
    assertThatThrownBy(() -> caa.rrFromWire(in))
        .isInstanceOf(WireParseException.class)
        .hasMessageStartingWith("invalid tag; must be");
  }

  @Test
  void validateTagCharactersFromRdata() {
    CAARecord caa = new CAARecord();
    try (Tokenizer st = new Tokenizer("0 ab~")) {
      assertThatThrownBy(() -> caa.rdataFromString(st, Name.root))
          .isInstanceOf(TextParseException.class)
          .hasMessageContaining("invalid tag; must be");
    }
  }

  @Test
  void validateEmptyTagFromWireFormat() {
    CAARecord caa = new CAARecord();
    DNSOutput out = new DNSOutput();
    out.writeU8(0); // flags
    out.writeCountedString(Utils.EMPTY_BYTES);
    DNSInput in = new DNSInput(out.toByteArray());
    assertThatThrownBy(() -> caa.rrFromWire(in))
        .isInstanceOf(WireParseException.class)
        .hasMessage("invalid tag");
  }

  @Test
  void validateEmptyTagFromRdata() {
    CAARecord caa = new CAARecord();
    try (Tokenizer st = new Tokenizer("0 \"\"")) {
      assertThatThrownBy(() -> caa.rdataFromString(st, Name.root))
          .isInstanceOf(TextParseException.class)
          .hasMessageEndingWith("invalid tag");
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {0, 256, 300})
  void validateValueLengths(int valueLength) {
    String value = new String(new char[valueLength]);
    CAARecord caa = new CAARecord(n, DClass.IN, 3600, CAARecord.Flags.ISSUER_CRITICAL, "1", value);
    assertThat(caa.getValueAsByteArray()).hasSize(valueLength);
  }

  @SuppressWarnings("deprecation")
  @Test
  void rdataFromString() throws IOException {
    Tokenizer t = new Tokenizer(CAARecord.Flags.IssuerCritical + " issue entrust.net");
    CAARecord caa = new CAARecord();
    caa.rdataFromString(t, null);
    assertThat(caa.getTag()).isEqualTo("issue");
    assertThat(caa.getValue()).isEqualTo("entrust.net");
    assertThat(caa.getValue(false)).isEqualTo("entrust.net");
    assertThat(caa.getValueAsByteArray())
        .containsExactly("entrust.net".getBytes(StandardCharsets.UTF_8));
  }

  @Test
  void validateLongValueCanRoundtrip() throws IOException {
    String value =
        IntStream.range(0, 360)
            .boxed()
            .map(
                i -> {
                  if (i < 120) {
                    return "a";
                  } else if (i == 120) {
                    return ".";
                  } else if (i < 240) {
                    return "b";
                  } else if (i == 240) {
                    return ".";
                  } else if (i < 360) {
                    return "c";
                  } else if (i == 360) {
                    return ".";
                  }
                  return "d";
                })
            .reduce("https://", (a, b) -> a + b);
    CAARecord caa = new CAARecord(n, DClass.IN, 3600, 1, "1", value);

    CAARecord caa2 = new CAARecord();
    DNSOutput out = new DNSOutput();
    caa.rrToWire(out, null, false);
    caa2.rrFromWire(new DNSInput(out.toByteArray()));
    assertThat(caa2.getValue()).hasToString(value);

    CAARecord caa3 = new CAARecord();
    caa3.rdataFromString(new Tokenizer(caa.rrToString()), Name.root);
    assertThat(caa3.getValue()).hasToString(value);
  }
}

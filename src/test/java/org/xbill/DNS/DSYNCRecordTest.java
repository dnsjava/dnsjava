// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.xbill.DNS.RecordTestSupport.EXAMPLE_ABS;
import static org.xbill.DNS.RecordTestSupport.TTL_1H;

import org.junit.jupiter.api.Test;

class DSYNCRecordTest {
  @Test
  void notifyRdataFormatsAndAccessors() throws Exception {
    Name target = Name.fromConstantString("cds-scanner.example.net.");
    DSYNCRecord r =
        new DSYNCRecord(
            EXAMPLE_ABS, DClass.IN, TTL_1H, Type.CSYNC, DSYNCRecord.Schemes.NOTIFY, 5359, target);
    RecordTestSupport.assertFormats(
        r,
        "CSYNC NOTIFY 5359 cds-scanner.example.net.",
        new byte[] {
          0,
          62,
          1,
          0x14,
          (byte) 0xef,
          11,
          'c',
          'd',
          's',
          '-',
          's',
          'c',
          'a',
          'n',
          'n',
          'e',
          'r',
          7,
          'e',
          'x',
          'a',
          'm',
          'p',
          'l',
          'e',
          3,
          'n',
          'e',
          't',
          0
        });
    assertThat(r.getRRType()).isEqualTo(Type.CSYNC);
    assertThat(r.getScheme()).isEqualTo(DSYNCRecord.Schemes.NOTIFY);
    assertThat(r.getPort()).isEqualTo(5359);
    assertThat(r.getTarget()).isEqualTo(target);
  }

  @Test
  void schemeMnemonicIsCaseInsensitive() throws Exception {
    Record r =
        Record.fromString(
            EXAMPLE_ABS, Type.DSYNC, DClass.IN, TTL_1H, "A notify 53 sync.example.", Name.root);
    assertThat(r.rdataToString()).isEqualTo("A NOTIFY 53 sync.example.");
  }

  @Test
  void schemeConversions() {
    assertThat(DSYNCRecord.Schemes.string(DSYNCRecord.Schemes.NOTIFY)).isEqualTo("NOTIFY");
    assertThat(DSYNCRecord.Schemes.value("notify")).isEqualTo(DSYNCRecord.Schemes.NOTIFY);
    assertThat(DSYNCRecord.Schemes.string(0)).isEqualTo("0");
    assertThat(DSYNCRecord.Schemes.string(255)).isEqualTo("255");
    assertThat(DSYNCRecord.Schemes.value("0")).isZero();
    assertThat(DSYNCRecord.Schemes.value("255")).isEqualTo(255);
    assertThat(DSYNCRecord.Schemes.value("256")).isEqualTo(-1);
    assertThat(DSYNCRecord.Schemes.value("-1")).isEqualTo(-1);
    assertThat(DSYNCRecord.Schemes.value("unknown")).isEqualTo(-1);
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> DSYNCRecord.Schemes.string(-1));
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> DSYNCRecord.Schemes.string(256));
  }

  @Test
  void numericScheme() throws Exception {
    DSYNCRecord r =
        new DSYNCRecord(
            EXAMPLE_ABS,
            DClass.IN,
            TTL_1H,
            Type.A,
            2,
            53,
            Name.fromConstantString("sync.example."));
    RecordTestSupport.assertFormats(
        r,
        "A 2 53 sync.example.",
        new byte[] {
          0, 1, 2, 0, 53, 4, 's', 'y', 'n', 'c', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0
        });
  }

  @Test
  void rejectsInvalidTextAndScheme() {
    assertTextRejected("UNKNOWN NOTIFY 53 sync.example.");
    assertTextRejected("A unknown 53 sync.example.");
    assertTextRejected("A 256 53 sync.example.");
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(
            () ->
                new DSYNCRecord(
                    EXAMPLE_ABS,
                    DClass.IN,
                    TTL_1H,
                    Type.A,
                    256,
                    53,
                    Name.fromConstantString("sync.example.")));
  }

  private static void assertTextRejected(String text) {
    assertThatExceptionOfType(TextParseException.class)
        .isThrownBy(
            () -> Record.fromString(EXAMPLE_ABS, Type.DSYNC, DClass.IN, TTL_1H, text, Name.root));
  }
}

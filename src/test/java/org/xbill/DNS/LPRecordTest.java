// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.xbill.DNS.RecordTestSupport.EXAMPLE_ABS;
import static org.xbill.DNS.RecordTestSupport.TTL_1H;

import org.junit.jupiter.api.Test;

class LPRecordTest {
  @Test
  void rdataFormatsAndAccessors() throws Exception {
    Name target = Name.fromConstantString("l64-subnet1.example.com.");
    LPRecord r = new LPRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, 10, target);
    RecordTestSupport.assertFormats(
        r,
        "10 l64-subnet1.example.com.",
        new byte[] {
          0, 10, 11, 'l', '6', '4', '-', 's', 'u', 'b', 'n', 'e', 't', '1', 7, 'e', 'x', 'a', 'm',
          'p', 'l', 'e', 3, 'c', 'o', 'm', 0
        });
    assertThat(r.getPreference()).isEqualTo(10);
    assertThat(r.getTarget()).isEqualTo(target);
  }

  @Test
  void rejectsOwnerAsTarget() {
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> new LPRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, 10, EXAMPLE_ABS));
    assertThatExceptionOfType(TextParseException.class)
        .isThrownBy(
            () ->
                Record.fromString(
                    EXAMPLE_ABS, Type.LP, DClass.IN, TTL_1H, "10 example.", Name.root));

    byte[] wire = {0, 10, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0};
    assertThat(Record.newRecord(EXAMPLE_ABS, Type.LP, DClass.IN, TTL_1H, wire)).isNull();
  }
}

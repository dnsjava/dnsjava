// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.xbill.DNS.RecordTestSupport.EXAMPLE_ABS;
import static org.xbill.DNS.RecordTestSupport.TTL_1H;

import org.junit.jupiter.api.Test;

class CSYNCRecordTest {
  @Test
  void rdataFormatsAndAccessors() throws Exception {
    CSYNCRecord r =
        new CSYNCRecord(
            EXAMPLE_ABS, DClass.IN, TTL_1H, 66, 3, new int[] {Type.A, Type.NS, Type.AAAA});
    RecordTestSupport.assertFormats(
        r, "66 3 A NS AAAA", new byte[] {0, 0, 0, 66, 0, 3, 0, 4, 0x60, 0, 0, 0x08});

    assertThat(r.getSerial()).isEqualTo(66);
    assertThat(r.getFlags()).isEqualTo(3);
    assertThat(r.getTypes()).containsExactly(Type.A, Type.NS, Type.AAAA);
    assertThat(r.hasType(Type.NS)).isTrue();
    assertThat(r.hasType(Type.MX)).isFalse();
  }

  @Test
  void emptyTypeBitmap() throws Exception {
    CSYNCRecord r = new CSYNCRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, 0, 0, new int[0]);
    RecordTestSupport.assertFormats(r, "0 0", new byte[] {0, 0, 0, 0, 0, 0});
  }

  @Test
  void rejectsOutOfRangeValues() {
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> new CSYNCRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, -1, 0, new int[0]));
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> new CSYNCRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, 0, 65536, new int[0]));
  }
}

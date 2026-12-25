// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.xbill.DNS.RecordTestSupport.EXAMPLE_ABS;
import static org.xbill.DNS.RecordTestSupport.TTL_1H;

import org.junit.jupiter.api.Test;

class EUI64RecordTest {
  private static final byte[] ADDRESS = {0, 0, 0x5e, (byte) 0xef, 0x10, 0, 0, 0x2a};

  @Test
  void rdataFormatsAndAccessors() throws Exception {
    EUI64Record r = new EUI64Record(EXAMPLE_ABS, DClass.IN, TTL_1H, ADDRESS);
    RecordTestSupport.assertFormats(r, "00-00-5e-ef-10-00-00-2a", ADDRESS);
    assertThat(r.getAddress()).containsExactly(ADDRESS);
  }

  @Test
  void rejectsInvalidAddressData() {
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> new EUI64Record(EXAMPLE_ABS, DClass.IN, TTL_1H, new byte[7]));
  }
}

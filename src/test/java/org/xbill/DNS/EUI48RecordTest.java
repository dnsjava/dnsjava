// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.xbill.DNS.RecordTestSupport.EXAMPLE_ABS;
import static org.xbill.DNS.RecordTestSupport.TTL_1H;

import org.junit.jupiter.api.Test;

class EUI48RecordTest {
  private static final byte[] ADDRESS = {0, 0, 0x5e, 0, 0x53, 0x2a};

  @Test
  void rdataFormatsAndAccessors() throws Exception {
    EUI48Record r = new EUI48Record(EXAMPLE_ABS, DClass.IN, TTL_1H, ADDRESS);
    RecordTestSupport.assertFormats(r, "00-00-5e-00-53-2a", ADDRESS);
    assertThat(r.getAddress()).containsExactly(ADDRESS);
  }

  @Test
  void rejectsInvalidAddressData() throws Exception {
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> new EUI48Record(EXAMPLE_ABS, DClass.IN, TTL_1H, null));
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> new EUI48Record(EXAMPLE_ABS, DClass.IN, TTL_1H, new byte[5]));

    for (String text :
        new String[] {"00-00-00", "00:00:5e:00:53:2a", "gg-00-5e-00-53-2a", "00-0g-5e-00-53-2a"}) {
      assertThatExceptionOfType(TextParseException.class)
          .isThrownBy(
              () -> Record.fromString(EXAMPLE_ABS, Type.EUI48, DClass.IN, TTL_1H, text, Name.root));
    }

    assertThat(Record.newRecord(EXAMPLE_ABS, Type.EUI48, DClass.IN, TTL_1H, new byte[5])).isNull();
  }
}

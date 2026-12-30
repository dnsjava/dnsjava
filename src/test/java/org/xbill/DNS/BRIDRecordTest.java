// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.xbill.DNS.RecordTestSupport.EXAMPLE_ABS;
import static org.xbill.DNS.RecordTestSupport.TTL_1H;

import org.junit.jupiter.api.Test;

class BRIDRecordTest {
  private static final byte[] DATA = {
    (byte) 0xa2,
    0,
    0,
    1,
    (byte) 0x81,
    (byte) 0x82,
    0,
    0x54,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0
  };

  @Test
  void rdataFormatsAndAccessors() throws Exception {
    BRIDRecord r = new BRIDRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, DATA);
    RecordTestSupport.assertFormats(r, "ogAAAYGCAFQAAAAAAAAAAAAAAAAAAAAAAAAAAA==", DATA);
    assertThat(r.getData()).containsExactly(DATA);
  }

  @Test
  void rejectsEmptyData() {
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> new BRIDRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, Utils.EMPTY_BYTES));
  }
}

// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.xbill.DNS.RecordTestSupport.EXAMPLE_ABS;
import static org.xbill.DNS.RecordTestSupport.TTL_1H;

import org.junit.jupiter.api.Test;

class L64RecordTest {
  @Test
  void rdataFormatsAndAccessors() throws Exception {
    long locator = 0x20010db811401000L;
    L64Record r = new L64Record(EXAMPLE_ABS, DClass.IN, TTL_1H, 10, locator);
    RecordTestSupport.assertFormats(
        r,
        "10 2001:0db8:1140:1000",
        new byte[] {0, 10, 0x20, 1, 0x0d, (byte) 0xb8, 0x11, 0x40, 0x10, 0});
    assertThat(r.getLocator()).isEqualTo(locator);
    assertThat(r.getPreference()).isEqualTo(10);
  }

  @Test
  void rejectsMalformedLocator() {
    assertThatExceptionOfType(TextParseException.class)
        .isThrownBy(
            () ->
                Record.fromString(
                    EXAMPLE_ABS, Type.L64, DClass.IN, TTL_1H, "10 2001:0db8", Name.root));
  }
}

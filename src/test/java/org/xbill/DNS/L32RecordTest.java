// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.xbill.DNS.RecordTestSupport.EXAMPLE_ABS;
import static org.xbill.DNS.RecordTestSupport.TTL_1H;

import java.net.InetAddress;
import org.junit.jupiter.api.Test;

class L32RecordTest {
  @Test
  void rdataFormatsAndAccessors() throws Exception {
    InetAddress locator = InetAddress.getByAddress(new byte[] {10, 1, 2, 0});
    L32Record r = new L32Record(EXAMPLE_ABS, DClass.IN, TTL_1H, 10, locator);
    RecordTestSupport.assertFormats(r, "10 10.1.2.0", new byte[] {0, 10, 10, 1, 2, 0});
    assertThat(r.getLocator()).isEqualTo(locator);
    assertThat(r.getPreference()).isEqualTo(10);
  }

  @Test
  void rejectsInvalidAddresses() throws Exception {
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> new L32Record(EXAMPLE_ABS, DClass.IN, TTL_1H, 0, (InetAddress) null));
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(
            () ->
                new L32Record(
                    EXAMPLE_ABS, DClass.IN, TTL_1H, 0, InetAddress.getByAddress(new byte[16])));
    assertThatExceptionOfType(TextParseException.class)
        .isThrownBy(
            () ->
                Record.fromString(
                    EXAMPLE_ABS, Type.L32, DClass.IN, TTL_1H, "10 300.1.2.3", Name.root));
  }
}

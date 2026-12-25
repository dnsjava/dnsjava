// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.xbill.DNS.RecordTestSupport.EXAMPLE_ABS;
import static org.xbill.DNS.RecordTestSupport.TTL_1H;

import java.util.Arrays;
import org.junit.jupiter.api.Test;

class RESINFORecordTest {
  @Test
  void listConstructorFormats() throws Exception {
    String[] values = {"qnamemin", "exterr=15-17", "infourl=https://resolver.example.com/guide"};
    RESINFORecord r = new RESINFORecord(EXAMPLE_ABS, DClass.IN, TTL_1H, Arrays.asList(values));
    RecordTestSupport.assertFormats(
        r,
        "qnamemin exterr=15-17 infourl=https://resolver.example.com/guide",
        RecordTestSupport.txtWire(values));
    assertThat(r.getStrings(false)).containsExactly(values);
  }

  @Test
  void stringConstructorFormats() throws Exception {
    RESINFORecord r = new RESINFORecord(EXAMPLE_ABS, DClass.IN, TTL_1H, "qnamemin");
    RecordTestSupport.assertFormats(
        r, "qnamemin", new byte[] {8, 'q', 'n', 'a', 'm', 'e', 'm', 'i', 'n'});
  }
}

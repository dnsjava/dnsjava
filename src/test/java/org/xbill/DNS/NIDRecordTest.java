// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.xbill.DNS.RecordTestSupport.EXAMPLE_ABS;
import static org.xbill.DNS.RecordTestSupport.TTL_1H;

import org.junit.jupiter.api.Test;

class NIDRecordTest {
  @Test
  void rdataFormatsAndAccessors() throws Exception {
    long nodeId = Long.parseUnsignedLong("00144fffff20ee64", 16);
    NIDRecord r = new NIDRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, 10, nodeId);
    RecordTestSupport.assertFormats(
        r,
        "10 0014:4fff:ff20:ee64",
        new byte[] {0, 10, 0, 0x14, 0x4f, (byte) 0xff, (byte) 0xff, 0x20, (byte) 0xee, 0x64});
    assertThat(r.getNodeId()).isEqualTo(nodeId);
    assertThat(r.getPreference()).isEqualTo(10);
  }

  @Test
  void rejectsMalformedIdentifier() {
    assertThatExceptionOfType(TextParseException.class)
        .isThrownBy(
            () ->
                Record.fromString(
                    EXAMPLE_ABS, Type.NID, DClass.IN, TTL_1H, "10 0014:4fff", Name.root));
    assertThatExceptionOfType(TextParseException.class)
        .isThrownBy(() -> ILNPRecord.parse64BitHex(null, new Tokenizer("")));
  }
}

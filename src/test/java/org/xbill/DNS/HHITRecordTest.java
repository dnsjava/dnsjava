// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.xbill.DNS.RecordTestSupport.EXAMPLE_ABS;
import static org.xbill.DNS.RecordTestSupport.TTL_1H;

import org.junit.jupiter.api.Test;

class HHITRecordTest {
  private static final byte[] DATA = {
    (byte) 0x83, 1, 0x69, '0', '0', '0', '1', ' ', '0', '0', '0', '2', 0x42, 1, 2
  };

  @Test
  void rdataFormatsAndAccessors() throws Exception {
    HHITRecord r = new HHITRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, DATA);
    RecordTestSupport.assertFormats(r, "gwFpMDAwMSAwMDAyQgEC", DATA);
    assertThat(r.getData()).containsExactly(DATA);
  }

  @Test
  void rejectsEmptyData() throws Exception {
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> new HHITRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, Utils.EMPTY_BYTES));
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> new HHITRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, null));
    assertThatExceptionOfType(WireParseException.class)
        .isThrownBy(() -> new HHITRecord().rrFromWire(new DNSInput(Utils.EMPTY_BYTES)));
    assertThatExceptionOfType(TextParseException.class)
        .isThrownBy(
            () -> Record.fromString(EXAMPLE_ABS, Type.HHIT, DClass.IN, TTL_1H, "\"\"", Name.root));
    assertThatExceptionOfType(TextParseException.class)
        .isThrownBy(
            () ->
                new HHITRecord()
                    .rdataFromString(
                        new Tokenizer("") {
                          @Override
                          public byte[] getBase64(boolean required) {
                            return Utils.EMPTY_BYTES;
                          }
                        },
                        Name.root));
  }
}

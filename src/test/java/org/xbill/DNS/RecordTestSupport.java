// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

final class RecordTestSupport {
  static final Name EXAMPLE_ABS = Name.fromConstantString("example.");
  static final long TTL_1H = 3600;

  private RecordTestSupport() {}

  static void assertFormats(Record r, String text, byte[] expectedWire) throws Exception {
    assertThat(r.rrToString()).isEqualTo(text);

    DNSOutput output = new DNSOutput();
    r.rrToWire(output, null, false);
    assertThat(output.toByteArray()).containsExactly(expectedWire);

    Record fromText =
        Record.fromString(EXAMPLE_ABS, r.getType(), DClass.IN, TTL_1H, text, Name.root);
    assertThat(fromText).isInstanceOf(r.getClass());
    assertThat(fromText.rrToString()).isEqualTo(text);

    Record fromWire = Record.newRecord(EXAMPLE_ABS, r.getType(), DClass.IN, TTL_1H, expectedWire);
    assertThat(fromWire).isInstanceOf(r.getClass());
    assertThat(fromWire.rrToString()).isEqualTo(text);
  }

  static byte[] txtWire(String... strings) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (String string : strings) {
      byte[] bytes = string.getBytes(StandardCharsets.US_ASCII);
      out.write(bytes.length);
      out.write(bytes, 0, bytes.length);
    }

    return out.toByteArray();
  }
}

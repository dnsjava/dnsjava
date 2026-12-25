// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.xbill.DNS.RecordTestSupport.EXAMPLE_ABS;
import static org.xbill.DNS.RecordTestSupport.TTL_1H;

import java.lang.reflect.Field;
import java.net.InetAddress;
import org.junit.jupiter.api.Test;

class AMTRELAYRecordTest {
  @Test
  void ipv4Relay() throws Exception {
    InetAddress address = InetAddress.getByAddress(new byte[] {(byte) 203, 0, 113, 15});
    AMTRELAYRecord r = new AMTRELAYRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, 10, false, address);
    RecordTestSupport.assertFormats(
        r, "10 0 1 203.0.113.15", new byte[] {10, 1, (byte) 203, 0, 113, 15});
    assertThat(r.getPrecedence()).isEqualTo(10);
    assertThat(r.isDiscoveryOptional()).isFalse();
    assertThat(r.getRelayType()).isEqualTo(AMTRELAYRecord.IPV4);
    assertThat(r.getRelayAddress()).isEqualTo(address);
    assertThat(r.getRelayName()).isNull();
  }

  @Test
  void ipv6Relay() throws Exception {
    byte[] addressBytes = {0x20, 1, 0x0d, (byte) 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x15};
    InetAddress address = InetAddress.getByAddress(addressBytes);
    AMTRELAYRecord r = new AMTRELAYRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, 10, false, address);
    RecordTestSupport.assertFormats(
        r,
        "10 0 2 2001:db8:0:0:0:0:0:15",
        new byte[] {10, 2, 0x20, 1, 0x0d, (byte) 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x15});
    assertThat(r.getRelayType()).isEqualTo(AMTRELAYRecord.IPV6);
    assertThat(r.getRelayAddress()).isEqualTo(address);
  }

  @Test
  void domainNameRelay() throws Exception {
    Name relay = Name.fromConstantString("amtrelays.example.com.");
    AMTRELAYRecord r = new AMTRELAYRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, 128, true, relay);
    RecordTestSupport.assertFormats(
        r,
        "128 1 3 amtrelays.example.com.",
        new byte[] {
          (byte) 128,
          (byte) 0x83,
          9,
          'a',
          'm',
          't',
          'r',
          'e',
          'l',
          'a',
          'y',
          's',
          7,
          'e',
          'x',
          'a',
          'm',
          'p',
          'l',
          'e',
          3,
          'c',
          'o',
          'm',
          0
        });
    assertThat(r.getRelayType()).isEqualTo(AMTRELAYRecord.DOMAIN_NAME);
    assertThat(r.getRelayName()).isEqualTo(relay);
    assertThat(r.getRelayAddress()).isNull();
  }

  @Test
  void noRelay() throws Exception {
    AMTRELAYRecord r = new AMTRELAYRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, 8, false);
    RecordTestSupport.assertFormats(r, "8 0 0 .", new byte[] {8, 0});
    assertThat(r.getRelayType()).isEqualTo(AMTRELAYRecord.NO_RELAY);
    assertThat(r.getRelayName()).isNull();
    assertThat(r.getRelayAddress()).isNull();
  }

  @Test
  void rejectsInvalidInput() throws Exception {
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> new AMTRELAYRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, -1, false));
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(
            () -> new AMTRELAYRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, 0, false, (InetAddress) null));

    assertTextRejected("10 2 1 203.0.113.15");
    assertTextRejected("10 0 0 example.");
    assertTextRejected("10 0 4 .");
    assertTextRejected("10 0 1 300.0.0.1");

    assertThat(
            Record.newRecord(EXAMPLE_ABS, Type.AMTRELAY, DClass.IN, TTL_1H, new byte[] {10, 0, 0}))
        .isNull();
    assertThat(Record.newRecord(EXAMPLE_ABS, Type.AMTRELAY, DClass.IN, TTL_1H, new byte[] {10, 4}))
        .isNull();
    assertThat(
            Record.newRecord(EXAMPLE_ABS, Type.AMTRELAY, DClass.IN, TTL_1H, new byte[] {10, 1, 1}))
        .isNull();
  }

  private static void assertTextRejected(String text) {
    assertThatExceptionOfType(TextParseException.class)
        .isThrownBy(
            () ->
                Record.fromString(EXAMPLE_ABS, Type.AMTRELAY, DClass.IN, TTL_1H, text, Name.root));
  }

  @Test
  void rendererRejectsInvalidInternalRelayType() throws Exception {
    AMTRELAYRecord r = new AMTRELAYRecord(EXAMPLE_ABS, DClass.IN, TTL_1H, 0, false);
    Field relayType = AMTRELAYRecord.class.getDeclaredField("relayType");
    relayType.setAccessible(true);
    relayType.setInt(r, 4);

    assertThatExceptionOfType(IllegalStateException.class).isThrownBy(r::rrToString);
    assertThatExceptionOfType(IllegalStateException.class)
        .isThrownBy(() -> r.rrToWire(new DNSOutput(), null, false));
  }
}

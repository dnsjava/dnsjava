// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import org.junit.jupiter.api.Test;

class EdnsZoneVersionOptionTest {
  @Test
  void typeMnemonics() {
    assertThat(EdnsZoneVersionOption.Types.string(0)).isEqualTo("SOA-SERIAL");
    assertThat(EdnsZoneVersionOption.Types.string(42)).isEqualTo("42");
    assertThat(EdnsZoneVersionOption.Types.value("soa-serial")).isZero();
    assertThat(EdnsZoneVersionOption.Types.value("unknown")).isEqualTo(-1);
  }

  @Test
  void requestAndSoaSerialRoundTrip() throws IOException {
    EdnsZoneVersionOption request = new EdnsZoneVersionOption();
    assertThat(request.isRequest()).isTrue();
    assertThat(request.getResponse()).isNull();
    assertThat(request.optionToString()).isEqualTo("-");
    assertThat(EDNSOption.fromWire(request.toWire())).isEqualTo(request);

    byte[] serial = {1, 2, 3, 4};
    EdnsZoneVersionOption response =
        new EdnsZoneVersionOption(2, EdnsZoneVersionOption.Types.SOA_SERIAL, serial);
    assertThat(response.isRequest()).isFalse();
    assertThat(response.getResponse().getLabelCount()).isEqualTo(2);
    assertThat(response.getResponse().getType()).isEqualTo(EdnsZoneVersionOption.Types.SOA_SERIAL);
    assertThat(response.getResponse().getSoaSerial()).isEqualTo(16909060L);
    assertThat(response.optionToString()).isEqualTo("SOA-SERIAL 16909060");
    assertThat(EDNSOption.fromWire(response.toWire())).isEqualTo(response);

    byte[] copy = response.getResponse().getVersion();
    copy[0] = 9;
    assertThat(response.getResponse().getVersion()[0]).isEqualTo((byte) 1);
  }

  @Test
  void unknownTypeAndMalformedWire() throws IOException {
    EdnsZoneVersionOption unknown = new EdnsZoneVersionOption(3, 42, new byte[] {1, 2});
    assertThat(unknown.isRequest()).isFalse();
    assertThat(unknown.getResponse()).isNotNull();
    assertThat(unknown.optionToString()).isEqualTo("3 42 0102");
    assertThat(EDNSOption.fromWire(unknown.toWire())).isEqualTo(unknown);
    EdnsZoneVersionOption.ZoneVersionOptionResponse response = unknown.getResponse();
    assertThatThrownBy(response::getSoaSerial)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("Type is not SOA-SERIAL");

    assertThatThrownBy(() -> EDNSOption.fromWire(new byte[] {0, 19, 0, 1, 2}))
        .isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> EDNSOption.fromWire(new byte[] {0, 19, 0, 5, 2, 0, 1, 2, 3}))
        .isInstanceOf(WireParseException.class);
  }

  @Test
  void requestWireClearsPreviousResponse() throws IOException {
    EdnsZoneVersionOption option = new EdnsZoneVersionOption(2, 0, new byte[] {-1, -1, -1, -1});
    assertThat(option.getResponse().getSoaSerial()).isEqualTo(0xFFFFFFFFL);
    option.optionFromWire(new DNSInput(Utils.EMPTY_BYTES));
    assertThat(option.isRequest()).isTrue();
    assertThat(option.getResponse()).isNull();
  }

  @Test
  void rejectsInvalidConstructorValues() {
    assertThatThrownBy(() -> new EdnsZoneVersionOption(-1, 0, new byte[4]))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EdnsZoneVersionOption(2, 256, new byte[4]))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EdnsZoneVersionOption(2, 0, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EdnsZoneVersionOption(2, 0, new byte[3]))
        .isInstanceOf(IllegalArgumentException.class);
  }
}

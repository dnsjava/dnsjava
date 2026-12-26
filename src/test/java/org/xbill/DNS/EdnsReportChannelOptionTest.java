// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import org.junit.jupiter.api.Test;

class EdnsReportChannelOptionTest {
  @Test
  void nameRoundTrip() throws IOException {
    Name channel = Name.fromString("report.example.");
    EdnsReportChannelOption option = new EdnsReportChannelOption(channel);
    assertThat(option.getChannel()).isEqualTo(channel);
    assertThat(option.optionToString()).isEqualTo("report.example.");
    assertThat(EDNSOption.fromWire(option.toWire())).isEqualTo(option);
  }

  @Test
  void defaultRequiresNameAndRejectsTrailingBytes() {
    EdnsReportChannelOption option = new EdnsReportChannelOption();
    assertThat(option.getChannel()).isNull();
    assertThat(option.optionToString()).isEqualTo("-");
    assertThatThrownBy(() -> option.toWire()).isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(
            () ->
                EDNSOption.fromWire(
                    new byte[] {0, 18, 0, 10, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 1}))
        .isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> EDNSOption.fromWire(new byte[] {0, 18, 0, 1, (byte) 0xff}))
        .isInstanceOf(WireParseException.class);
  }
}

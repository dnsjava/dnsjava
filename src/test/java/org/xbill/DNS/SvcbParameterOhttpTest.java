// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import org.junit.jupiter.api.Test;

class SvcbParameterOhttpTest {
  @Test
  void valuelessWireAndPresentationRoundTrip() throws IOException {
    SvcbParameterOhttp ohttp = new SvcbParameterOhttp();
    ohttp.fromString(null);
    ohttp.fromWire(Utils.EMPTY_BYTES);
    assertThat(ohttp.getKey()).isEqualTo(SVCBBase.OHTTP);
    assertThat(ohttp.toWire()).isEmpty();
    assertThat(ohttp.toString()).isEmpty();
  }

  @Test
  void rejectsNonemptyWireAndPresentationValues() {
    SvcbParameterOhttp ohttp = new SvcbParameterOhttp();
    assertThatThrownBy(() -> ohttp.fromString("x")).isInstanceOf(TextParseException.class);
    assertThatThrownBy(() -> ohttp.fromWire(new byte[] {1})).isInstanceOf(WireParseException.class);
  }
}

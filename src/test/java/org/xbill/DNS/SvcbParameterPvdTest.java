// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import org.junit.jupiter.api.Test;

class SvcbParameterPvdTest {
  @Test
  void valuelessWireAndPresentationRoundTrip() throws IOException {
    SvcbParameterPvd pvd = new SvcbParameterPvd();
    pvd.fromString(null);
    pvd.fromString("");
    pvd.fromWire(Utils.EMPTY_BYTES);
    assertThat(pvd.getKey()).isEqualTo(SVCBBase.PVD);
    assertThat(pvd.toWire()).isEmpty();
    assertThat(pvd.toString()).isEmpty();
  }

  @Test
  void rejectsNonemptyWireAndPresentationValues() {
    SvcbParameterPvd pvd = new SvcbParameterPvd();
    assertThatThrownBy(() -> pvd.fromString("x")).isInstanceOf(TextParseException.class);
    assertThatThrownBy(() -> pvd.fromWire(new byte[] {1})).isInstanceOf(WireParseException.class);
  }
}

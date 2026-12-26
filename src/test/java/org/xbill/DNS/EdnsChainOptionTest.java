// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import org.junit.jupiter.api.Test;

class EdnsChainOptionTest {
  @Test
  void discoveryAndNameRoundTrip() throws IOException {
    EdnsChainOption discovery = new EdnsChainOption();
    assertThat(discovery.getClosestTrustPoint()).isEmpty();
    assertThat(discovery.optionToString()).isEqualTo("-");
    assertThat(EDNSOption.fromWire(discovery.toWire())).isEqualTo(discovery);

    Name closest = Name.fromString("example.");
    EdnsChainOption chain = new EdnsChainOption(closest);
    assertThat(chain.getClosestTrustPoint()).hasValue(closest);
    assertThat(chain.optionToString()).isEqualTo("example.");
    assertThat(EDNSOption.fromWire(chain.toWire())).isEqualTo(chain);
  }

  @Test
  void rejectsTrailingBytesAndMalformedName() {
    assertThatThrownBy(
            () ->
                EDNSOption.fromWire(
                    new byte[] {0, 13, 0, 10, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 1}))
        .isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> EDNSOption.fromWire(new byte[] {0, 13, 0, 1, (byte) 0xff}))
        .isInstanceOf(WireParseException.class);
  }
}

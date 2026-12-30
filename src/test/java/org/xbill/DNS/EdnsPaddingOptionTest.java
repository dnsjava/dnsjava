// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import org.junit.jupiter.api.Test;

class EdnsPaddingOptionTest {
  @Test
  void paddingRoundTripAndAccessorCopy() throws IOException {
    byte[] data = {0, 1, (byte) 0xff};
    EdnsPaddingOption padding = new EdnsPaddingOption(data);
    assertThat(padding.getCode()).isEqualTo(EDNSOption.Code.PADDING);
    assertThat(padding.getPadding()).containsExactly(data);
    assertThat(padding.optionToString()).isEqualTo("0001FF");
    assertThat(EDNSOption.fromWire(padding.toWire())).isEqualTo(padding);

    byte[] copy = padding.getPadding();
    copy[0] = 9;
    assertThat(padding.getPadding()[0]).isZero();
  }

  @Test
  void emptyAndMalformedConstructor() {
    EdnsPaddingOption empty = new EdnsPaddingOption(Utils.EMPTY_BYTES);
    assertThat(empty.getPadding()).isEmpty();

    assertThatThrownBy(() -> new EdnsPaddingOption(null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void defaultAndWirePaddingToString() throws IOException {
    EdnsPaddingOption padding = new EdnsPaddingOption();
    assertThat(padding.optionToString()).isEmpty();
    assertThat(padding.getPadding()).isEmpty();
    assertThat(padding.toWire()).containsExactly(0, 12, 0, 0);

    EdnsPaddingOption parsed = new EdnsPaddingOption();
    EDNSOption option = EDNSOption.fromWire(new byte[] {0, 12, 0, 2, 0, 1});
    assertThat(option).isInstanceOf(EdnsPaddingOption.class);
    parsed = (EdnsPaddingOption) option;
    assertThat(parsed.getPadding()).containsExactly(0, 1);
  }
}

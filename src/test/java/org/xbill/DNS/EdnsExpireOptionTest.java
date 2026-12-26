// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import org.junit.jupiter.api.Test;

class EdnsExpireOptionTest {
  @Test
  void emptyAndResponseRoundTrip() throws IOException {
    EdnsExpireOption query = new EdnsExpireOption();
    assertThat(query.getExpire()).isEmpty();
    assertThat(query.optionToString()).isEqualTo("-");
    assertThat(EDNSOption.fromWire(query.toWire())).isEqualTo(query);

    EdnsExpireOption response = new EdnsExpireOption(123);
    assertThat(response.getExpire()).hasValue(123);
    assertThat(response.optionToString()).isEqualTo("123");
    assertThat(EDNSOption.fromWire(response.toWire())).isEqualTo(response);
  }

  @Test
  void rejectsInvalidLengthAndValue() {
    assertThatThrownBy(() -> EDNSOption.fromWire(new byte[] {0, 9, 0, 2, 0, 1}))
        .isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> new EdnsExpireOption(-1)).isInstanceOf(IllegalArgumentException.class);
  }
}

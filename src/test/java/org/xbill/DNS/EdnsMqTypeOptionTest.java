// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;

class EdnsMqTypeOptionTest {
  @Test
  void queryAndResponseRoundTrip() throws IOException {
    EdnsMqTypeOption query =
        new EdnsMqTypeOption(EDNSOption.Code.MQTYPE_QUERY, Arrays.asList(Type.AAAA, Type.HTTPS));
    assertThat(query.getTypes()).containsExactly(Type.AAAA, Type.HTTPS);
    assertThat(query.optionToString()).isEqualTo("[AAAA, HTTPS]");
    assertThat(EDNSOption.fromWire(query.toWire())).isEqualTo(query);

    EdnsMqTypeOption response =
        new EdnsMqTypeOption(EDNSOption.Code.MQTYPE_RESPONSE, Collections.emptyList());
    assertThat(response.getTypes()).isEmpty();
    assertThat(response.optionToString()).isEqualTo("[empty]");
    assertThat(EDNSOption.fromWire(response.toWire())).isEqualTo(response);
  }

  @Test
  void varargsDuplicatesAndOutOfRange() {
    EdnsMqTypeOption query = new EdnsMqTypeOption(EDNSOption.Code.MQTYPE_QUERY, Type.A, Type.AAAA);
    assertThat(query.getTypes()).containsExactly(Type.A, Type.AAAA);

    assertThat(new EdnsMqTypeOption(EDNSOption.Code.MQTYPE_QUERY, (List<Integer>) null).getTypes())
        .isEmpty();
    assertThat(new EdnsMqTypeOption(EDNSOption.Code.MQTYPE_QUERY, (int[]) null).getTypes())
        .isEmpty();
    assertThatThrownBy(() -> new EdnsMqTypeOption(EDNSOption.Code.MQTYPE_QUERY, Type.A, Type.A))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(
            () -> new EdnsMqTypeOption(EDNSOption.Code.MQTYPE_QUERY, Arrays.asList(Type.A, Type.A)))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EdnsMqTypeOption(EDNSOption.Code.MQTYPE_QUERY, -1))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EdnsMqTypeOption(EDNSOption.Code.MQTYPE_QUERY, 65536))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void validatesCodeEmptyOddAndDuplicateWire() {
    assertThatThrownBy(() -> new EdnsMqTypeOption(1)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EdnsMqTypeOption(EDNSOption.Code.MQTYPE_QUERY).toWire())
        .isInstanceOf(IllegalStateException.class);

    assertThatThrownBy(() -> EDNSOption.fromWire(new byte[] {0, 20, 0, 0}))
        .isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> EDNSOption.fromWire(new byte[] {0, 20, 0, 3, 0, 1, 2}))
        .isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> EDNSOption.fromWire(new byte[] {0, 20, 0, 4, 0, 1, 0, 1}))
        .isInstanceOf(WireParseException.class);
  }
}

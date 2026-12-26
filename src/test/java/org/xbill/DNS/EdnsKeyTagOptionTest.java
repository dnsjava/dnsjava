// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import org.junit.jupiter.api.Test;

class EdnsKeyTagOptionTest {
  @Test
  void listAndEmptyRoundTrip() throws IOException {
    EdnsKeyTagOption tags = new EdnsKeyTagOption(Arrays.asList(1, 65535));
    assertThat(tags.getKeyTags()).containsExactly(1, 65535);
    assertThat(tags.optionToString()).isEqualTo("[1, 65535]");
    assertThat(EDNSOption.fromWire(tags.toWire())).isEqualTo(tags);

    EdnsKeyTagOption empty = new EdnsKeyTagOption(Collections.emptyList());
    assertThat(empty.getKeyTags()).isEmpty();
    assertThat(empty.optionToString()).isEqualTo("[]");
  }

  @Test
  void varargsAndMalformedWire() throws IOException {
    EdnsKeyTagOption tags = new EdnsKeyTagOption(7, 42);
    assertThat(tags.getKeyTags()).containsExactly(7, 42);
    assertThat(EDNSOption.fromWire(tags.toWire())).isEqualTo(tags);

    assertThatThrownBy(() -> EDNSOption.fromWire(new byte[] {0, 14, 0, 1, 1}))
        .isInstanceOf(WireParseException.class);
  }

  @Test
  void rejectsOutOfRangeAndPreservesNullInput() {
    assertThatThrownBy(() -> new EdnsKeyTagOption(-1)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EdnsKeyTagOption(65536))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(new EdnsKeyTagOption((int[]) null).getKeyTags()).isEmpty();
    assertThat(new EdnsKeyTagOption((java.util.List<Integer>) null).getKeyTags()).isEmpty();
  }
}

// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;

class SvcbParameterTlsSupportedGroupsTest {
  @Test
  void wireAndPresentationRoundTrip() throws IOException {
    SvcbParameterTlsSupportedGroups groups =
        new SvcbParameterTlsSupportedGroups(Arrays.asList(29, 23));
    assertThat(groups.getKey()).isEqualTo(SVCBBase.TLS_SUPPORTED_GROUPS);
    assertThat(groups.getValues()).containsExactly(29, 23);
    assertThat(groups).hasToString("29,23");
    assertThat(groups.toWire()).containsExactly(0, 29, 0, 23);

    SvcbParameterTlsSupportedGroups parsed = new SvcbParameterTlsSupportedGroups();
    parsed.fromWire(groups.toWire());
    assertThat(parsed.getValues()).containsExactly(29, 23);
  }

  @Test
  void rejectsEmptyDuplicateAndOutOfRangeConstructorValues() {
    assertThatThrownBy(() -> new SvcbParameterTlsSupportedGroups(Collections.emptyList()))
        .isInstanceOf(IllegalArgumentException.class);
    //noinspection DataFlowIssue
    assertThatThrownBy(() -> new SvcbParameterTlsSupportedGroups(null))
        .isInstanceOf(IllegalArgumentException.class);
    List<Integer> sameItemsList = Arrays.asList(29, 29);
    assertThatThrownBy(() -> new SvcbParameterTlsSupportedGroups(sameItemsList))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new SvcbParameterTlsSupportedGroups(Collections.singletonList(-1)))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void rejectsMalformedPresentationAndWireValues() {
    SvcbParameterTlsSupportedGroups groups = new SvcbParameterTlsSupportedGroups();
    assertThatThrownBy(() -> groups.fromString("")).isInstanceOf(TextParseException.class);
    assertThatThrownBy(() -> groups.fromString(null)).isInstanceOf(TextParseException.class);
    assertThatThrownBy(() -> groups.fromString("29,abc")).isInstanceOf(TextParseException.class);
    assertThatThrownBy(() -> groups.fromString("65536")).isInstanceOf(TextParseException.class);
    assertThatThrownBy(() -> groups.fromString("29,29")).isInstanceOf(TextParseException.class);

    assertThatThrownBy(() -> groups.fromWire(Utils.EMPTY_BYTES))
        .isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> groups.fromWire(null)).isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> groups.fromWire(new byte[] {0}))
        .isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> groups.fromWire(new byte[] {0, 29, 0, 29}))
        .isInstanceOf(WireParseException.class);
  }
}

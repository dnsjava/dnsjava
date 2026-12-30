// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class SvcbParameterDohPathTest {
  @Test
  void wireAndPresentationRoundTrip() throws IOException {
    SvcbParameterDohPath doh = new SvcbParameterDohPath();
    doh.fromString("/dns-query{?dns}");
    assertThat(doh.getTemplate()).isEqualTo("/dns-query{?dns}");
    assertThat(doh).hasToString("/dns-query{?dns}");

    SvcbParameterDohPath parsed = new SvcbParameterDohPath();
    parsed.fromWire(doh.toWire());
    assertThat(parsed.getTemplate()).isEqualTo(doh.getTemplate());
  }

  @Test
  void constructorAndAccessor() throws IOException {
    SvcbParameterDohPath doh = new SvcbParameterDohPath("/dns-query{dns}");
    assertThat(doh.getKey()).isEqualTo(SVCBBase.DOHPATH);
    assertThat(doh.toWire()).isNotEmpty();
    assertThat(doh).hasToString("/dns-query{dns}");
  }

  @Test
  void rejectsMissingDnsVariableAndInvalidForms() {
    SvcbParameterDohPath doh = new SvcbParameterDohPath();
    assertThatThrownBy(() -> doh.fromString("/dns-query")).isInstanceOf(TextParseException.class);
    assertThatThrownBy(() -> doh.fromString("https://example/dns-query{?dns}"))
        .isInstanceOf(TextParseException.class);
  }

  @Test
  void rejectsMalformedValues() {
    SvcbParameterDohPath empty = new SvcbParameterDohPath();
    assertThat(empty.toWire()).isEmpty();
    assertThat(empty.toString()).isEmpty();
    assertThatThrownBy(() -> empty.fromWire(Utils.EMPTY_BYTES))
        .isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> empty.fromWire(null)).isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> empty.fromWire(StandardCharsets.UTF_8.encode("/dns-query").array()))
        .isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> empty.fromString("")).isInstanceOf(TextParseException.class);
    assertThatThrownBy(() -> empty.fromString(null)).isInstanceOf(TextParseException.class);
  }

  @Test
  void rejectsRelativeFormFragmentAndMalformedTemplateBranches() {
    SvcbParameterDohPath empty = new SvcbParameterDohPath();
    assertThatThrownBy(() -> empty.fromString("//example/dns-query{?dns}"))
        .isInstanceOf(TextParseException.class);
    assertThatThrownBy(() -> empty.fromString("mailto:dns@example{?dns}"))
        .isInstanceOf(TextParseException.class);
    assertThatThrownBy(() -> empty.fromString("/dns-query{?dns#fragment"))
        .isInstanceOf(TextParseException.class);
    assertThatThrownBy(() -> empty.fromString("/dns-query{"))
        .isInstanceOf(TextParseException.class);
  }
}

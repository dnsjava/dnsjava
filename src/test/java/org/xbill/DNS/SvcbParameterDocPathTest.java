// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import org.junit.jupiter.api.Test;

class SvcbParameterDocPathTest {
  @Test
  void rfc9953Section321Examples() throws IOException {
    SvcbParameterDocPath root = new SvcbParameterDocPath();
    root.fromString("");
    assertThat(root.toString()).isEmpty();
    assertThat(root.toWire()).isEmpty();

    SvcbParameterDocPath dns = new SvcbParameterDocPath();
    dns.fromString("dns");
    assertThat(dns).hasToString("dns");
    assertThat(dns.toWire()).containsExactly(3, 'd', 'n', 's');

    SvcbParameterDocPath dnsParsed = new SvcbParameterDocPath();
    dnsParsed.fromWire(new byte[] {3, 'd', 'n', 's'});
    assertThat(dnsParsed).hasToString("dns");
    assertThat(dnsParsed.getSegments()).containsExactly("dns".getBytes());

    SvcbParameterDocPath ns = new SvcbParameterDocPath();
    ns.fromString("n,s");
    assertThat(ns).hasToString("n,s");
    assertThat(ns.toWire()).containsExactly(1, 'n', 1, 's');

    SvcbParameterDocPath nsParsed = new SvcbParameterDocPath();
    nsParsed.fromWire(new byte[] {1, 'n', 1, 's'});
    assertThat(nsParsed).hasToString("n,s");
    assertThat(nsParsed.getSegments()).containsExactly("n".getBytes(), "s".getBytes());
  }

  @Test
  void rootAndSegmentRoundTrip() throws IOException {
    SvcbParameterDocPath root = new SvcbParameterDocPath();
    root.fromString(null);
    assertThat(root.toWire()).isEmpty();
    assertThat(root.toString()).isEmpty();

    SvcbParameterDocPath path = new SvcbParameterDocPath();
    path.fromString("n,s");
    assertThat(path.getKey()).isEqualTo(SVCBBase.DOCPATH);
    assertThat(path.toWire()).containsExactly(1, 'n', 1, 's');

    SvcbParameterDocPath parsed = new SvcbParameterDocPath();
    parsed.fromWire(path.toWire());
    assertThat(parsed).hasToString("n,s");
  }

  @Test
  void constructorBoundariesAndEscaping() throws IOException {
    SvcbParameterDocPath path = new SvcbParameterDocPath(Arrays.asList("dns", "example"));
    assertThat(path.getSegments()).hasSize(2);
    assertThat(path).hasToString("dns,example");

    SvcbParameterDocPath escaped = new SvcbParameterDocPath();
    escaped.fromString("a\\,b,c");
    assertThat(escaped.getSegments()).hasSize(3);
    assertThat(escaped).hasToString("a,b,c");

    char[] maxSegment = new char[255];
    Arrays.fill(maxSegment, 'x');
    path.fromString(new String(maxSegment));
    assertThat(path.toWire()).hasSize(256);
  }

  @Test
  void rejectsInvalidConstructorAndPresentationValues() {
    assertThatThrownBy(() -> new SvcbParameterDocPath(null)).isInstanceOf(TextParseException.class);
    assertThatThrownBy(() -> new SvcbParameterDocPath(Collections.singletonList("")))
        .isInstanceOf(TextParseException.class);

    char[] longSegment = new char[256];
    Arrays.fill(longSegment, 'x');
    assertThatThrownBy(
            () -> new SvcbParameterDocPath(Collections.singletonList(new String(longSegment))))
        .isInstanceOf(TextParseException.class);

    SvcbParameterDocPath path = new SvcbParameterDocPath();
    assertThatThrownBy(() -> path.fromString("a,,b")).isInstanceOf(TextParseException.class);
  }

  @Test
  void rejectsMalformedWireValues() throws IOException {
    SvcbParameterDocPath path = new SvcbParameterDocPath();
    path.fromWire(null);
    assertThat(path.toWire()).isEmpty();

    assertThatThrownBy(() -> path.fromWire(new byte[] {0})).isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> path.fromWire(new byte[] {3, 'a'}))
        .isInstanceOf(WireParseException.class);
  }
}

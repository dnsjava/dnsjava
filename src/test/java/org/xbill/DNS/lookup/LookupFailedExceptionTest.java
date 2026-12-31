// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS.lookup;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.xbill.DNS.Name;
import org.xbill.DNS.Type;

class LookupFailedExceptionTest {
  @Test
  void ctor_noNameAndType() {
    LookupFailedException exception = new LookupFailedException();
    assertThat(exception).hasMessage(null).hasNoCause();
    assertThat(exception.getName()).isNull();
    assertThat(exception.getType()).isZero();
    assertThat(exception.isAuthenticated()).isFalse();
  }

  @Test
  void ctor_withMessage() {
    LookupFailedException exception = new LookupFailedException("message");
    assertThat(exception).hasMessage("message").hasNoCause();
    assertThat(exception.getName()).isNull();
    assertThat(exception.getType()).isZero();
    assertThat(exception.isAuthenticated()).isFalse();
  }

  @Test
  void ctor_withMessageAndInner() {
    LookupFailedException exception =
        new LookupFailedException("message", new IOException("network stuff"));
    assertThat(exception).hasMessage("message").hasCauseInstanceOf(IOException.class);
    assertThat(exception.getName()).isNull();
    assertThat(exception.getType()).isZero();
    assertThat(exception.isAuthenticated()).isFalse();
  }

  @ParameterizedTest
  @ValueSource(ints = {Type.A, Type.AAAA, Type.DNSKEY})
  void ctor_withNameAndType(int type) {
    Name name = Name.fromConstantString("a.b.");
    LookupFailedException exception = new LookupFailedException(name, type);
    assertThat(exception)
        .hasMessageContainingAll("Lookup for", Type.string(type), name.toString())
        .hasNoCause();
    assertThat(exception.getName()).isEqualTo(name);
    assertThat(exception.getType()).isEqualTo(type);
    assertThat(exception.isAuthenticated()).isFalse();
  }
}

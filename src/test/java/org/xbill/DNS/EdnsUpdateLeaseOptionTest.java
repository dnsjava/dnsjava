// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import org.junit.jupiter.api.Test;

class EdnsUpdateLeaseOptionTest {
  @Test
  void leaseAndKeyLeaseRoundTrip() throws IOException {
    EdnsUpdateLeaseOption lease = new EdnsUpdateLeaseOption(10, 20);
    assertThat(lease.getCode()).isEqualTo(EDNSOption.Code.UL);
    assertThat(lease.getLease()).isEqualTo(10);
    assertThat(lease.getKeyLease()).hasValue(20);
    assertThat(lease.optionToString()).isEqualTo("10 20");
    assertThat(EDNSOption.fromWire(lease.toWire())).isEqualTo(lease);

    EdnsUpdateLeaseOption shortLease = new EdnsUpdateLeaseOption(30);
    assertThat(shortLease.getKeyLease()).isEmpty();
    assertThat(shortLease.optionToString()).isEqualTo("30");
    assertThat(EDNSOption.fromWire(shortLease.toWire())).isEqualTo(shortLease);
  }

  @Test
  void rejectsInvalidLengthsAndLeaseValues() {
    assertThatThrownBy(() -> EDNSOption.fromWire(new byte[] {0, 2, 0, 3, 0, 0, 0}))
        .isInstanceOf(WireParseException.class);
    assertThatThrownBy(() -> new EdnsUpdateLeaseOption(-1))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EdnsUpdateLeaseOption(0, 0x100000000L))
        .isInstanceOf(IllegalArgumentException.class);
  }
}

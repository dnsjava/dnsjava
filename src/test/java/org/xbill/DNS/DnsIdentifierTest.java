// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class DnsIdentifierTest {
  @Test
  void dnsSecurityAndTlsaIdentifiersRoundTrip() {
    assertThat(DNSSEC.Algorithm.string(DNSSEC.Algorithm.ML_DSA_44)).isEqualTo("MLDSA44");
    assertThat(DNSSEC.Algorithm.string(DNSSEC.Algorithm.MTL_ML_DSA_44)).isEqualTo("MTLMLDSA44");
    assertThat(TLSARecord.Selector.C509).isEqualTo(2);
  }
}

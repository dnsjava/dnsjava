// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import org.xbill.DNS.Name;

/** Tests utils for Windows resolver providers. */
abstract class WindowsResolverConfigProviderTestBase {
  protected static void readsConfiguredSuffixes(ResolverConfigProvider provider) throws Exception {
    String expectedSuffixes = System.getenv("DNSJAVA_EXPECTED_WINDOWS_SUFFIXES");
    assumeTrue(expectedSuffixes != null && !expectedSuffixes.isEmpty());

    List<Name> nameSuffixes = new ArrayList<>();
    for (String suffix : expectedSuffixes.split(" ")) {
      nameSuffixes.add(Name.fromString(suffix, Name.root));
    }

    assertThat(provider.searchPaths()).containsAll(nameSuffixes);
  }

  protected static void windowsServersContainedInJndi(ResolverConfigProvider provider) {
    JndiContextResolverConfigProvider jndi = new JndiContextResolverConfigProvider();
    jndi.initialize();

    // The servers returned via Windows API must be in the JNDI list, but not necessarily the other
    // way round. Unless there are IPv6 servers which are not in the registry and Java <= 15 does
    // not find.
    for (InetSocketAddress winServer : provider.servers()) {
      assertThat(jndi.servers()).contains(winServer);
    }
  }
}

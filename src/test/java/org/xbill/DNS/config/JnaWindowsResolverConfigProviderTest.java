// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

/**
 * Tests the JNA Windows resolver provider.
 *
 * <p>This test verifies the configured Windows search path.
 */
@EnabledOnOs(OS.WINDOWS)
@SuppressWarnings("java:S2699") // assertions are in WindowsResolverConfigProviderTestBase
class JnaWindowsResolverConfigProviderTest extends WindowsResolverConfigProviderTestBase {
  @Test
  void readsConfiguredSuffixes() throws Exception {
    JnaWindowsResolverConfigProvider provider = new JnaWindowsResolverConfigProvider();
    provider.initialize();
    readsConfiguredSuffixes(provider);
  }

  @Test
  void windowsServersContainedInJndi() throws Exception {
    JnaWindowsResolverConfigProvider provider = new JnaWindowsResolverConfigProvider();
    provider.initialize();
    windowsServersContainedInJndi(provider);
  }
}

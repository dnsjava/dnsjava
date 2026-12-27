// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.Name;

/**
 * Tests Windows registry search path handling.
 *
 * <p>These tests exercise suffix lists, policy precedence, and primary suffix devolution.
 */
class WindowsRegistrySearchPathsTest {
  private final Map<String, String> strings = new HashMap<>();
  private final Map<String, Integer> integers = new HashMap<>();
  private final BaseResolverConfigProvider provider =
      new BaseResolverConfigProvider() {
        @Override
        public void initialize() {}

        @Override
        public boolean isEnabled() {
          return true;
        }
      };

  @Test
  void policySearchListOverridesLocalListAndDevolution() throws Throwable {
    string(WindowsRegistrySearchPaths.TCPIP_PARAMETERS_KEY, "SearchList", "local.example");
    string(
        WindowsRegistrySearchPaths.GROUP_POLICY_OPTIONS_KEY,
        "SearchList",
        " first.example, second.example ");
    string(WindowsRegistrySearchPaths.TCPIP_PARAMETERS_KEY, "Domain", "a.b.example");
    read();
    assertThat(provider.searchPaths())
        .containsExactly(Name.fromString("first.example."), Name.fromString("second.example."));
  }

  @Test
  void devolvesOnlyToConfiguredLevel() throws Throwable {
    string(WindowsRegistrySearchPaths.TCPIP_PARAMETERS_KEY, "Domain", "a.b.c.example");
    integer(WindowsRegistrySearchPaths.TCPIP_PARAMETERS_KEY, "DomainNameDevolutionLevel", 2);
    integer(WindowsRegistrySearchPaths.GROUP_POLICY_OPTIONS_KEY, "DomainNameDevolutionLevel", 3);
    read();
    assertThat(provider.searchPaths())
        .containsExactly(Name.fromString("a.b.c.example."), Name.fromString("b.c.example."));
  }

  @Test
  void policyCanDisableDevolution() throws Throwable {
    string(WindowsRegistrySearchPaths.TCPIP_PARAMETERS_KEY, "Domain", "a.b.example");
    integer(WindowsRegistrySearchPaths.TCPIP_PARAMETERS_KEY, "UseDomainNameDevolution", 1);
    integer(WindowsRegistrySearchPaths.GROUP_POLICY_OPTIONS_KEY, "UseDomainNameDevolution", 0);
    read();
    assertThat(provider.searchPaths()).containsExactly(Name.fromString("a.b.example."));
  }

  @Test
  void defaultDevolutionStopsAtTwoLabels() throws Throwable {
    string(WindowsRegistrySearchPaths.TCPIP_PARAMETERS_KEY, "Domain", "a.b.example.");
    read();
    assertThat(provider.searchPaths())
        .containsExactly(Name.fromString("a.b.example."), Name.fromString("b.example."));
  }

  private void read() throws Throwable {
    WindowsRegistrySearchPaths.addTo(
        provider,
        new WindowsRegistrySearchPaths.Registry() {
          @Override
          public String readString(String key, String name) {
            return strings.get(key + "\\" + name);
          }

          @Override
          public Integer readInt(String key, String name) {
            return integers.get(key + "\\" + name);
          }
        });
  }

  private void string(String key, String name, String value) {
    strings.put(key + "\\" + name, value);
  }

  private void integer(String key, String name, int value) {
    integers.put(key + "\\" + name, value);
  }
}

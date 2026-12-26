// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS.config;

import lombok.extern.slf4j.Slf4j;
import org.xbill.DNS.Name;
import org.xbill.DNS.TextParseException;

/**
 * Reads global Windows DNS search settings.
 *
 * <p>The native providers supply registry access while this class applies the shared search-list
 * and primary-suffix devolution rules.
 */
@Slf4j
final class WindowsRegistrySearchPaths {
  static final String GROUP_POLICY_OPTIONS_KEY =
      "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient";
  static final String TCPIP_PARAMETERS_KEY =
      "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";

  interface Registry {
    String readString(String key, String name);

    Integer readInt(String key, String name);
  }

  private WindowsRegistrySearchPaths() {}

  static void addTo(BaseResolverConfigProvider provider, Registry registry) {
    String searchList = registry.readString(GROUP_POLICY_OPTIONS_KEY, "SearchList");
    if (searchList == null || searchList.trim().isEmpty()) {
      searchList = registry.readString(TCPIP_PARAMETERS_KEY, "SearchList");
    }

    if (searchList != null && !searchList.trim().isEmpty()) {
      for (String suffix : searchList.split(",")) {
        provider.addSearchPath(suffix.trim());
      }

      return;
    }

    String domain = registry.readString(TCPIP_PARAMETERS_KEY, "Domain");
    if (domain == null || domain.isEmpty()) {
      return;
    }

    provider.addSearchPath(domain);

    Integer enabled = integer(registry, "UseDomainNameDevolution");
    if (enabled != null && enabled == 0) {
      return;
    }

    Integer configuredLevel = integer(registry, "DomainNameDevolutionLevel");
    int level = configuredLevel == null ? 2 : Math.max(2, configuredLevel);

    try {
      Name domainName = Name.fromString(domain, Name.root);
      for (int i = 1; i < domainName.labels() - level; i++) {
        Name n = new Name(domainName, i);
        if (!n.equals(Name.root)) {
          provider.addSearchPath(n);
        }
      }
    } catch (TextParseException e) {
      log.warn("Domain from registry is not a valid DNS name", e);
    }
  }

  private static Integer integer(Registry registry, String name) {
    Integer value = registry.readInt(GROUP_POLICY_OPTIONS_KEY, name);
    return value != null ? value : registry.readInt(TCPIP_PARAMETERS_KEY, name);
  }
}

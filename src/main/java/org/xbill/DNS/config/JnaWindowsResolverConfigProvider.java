// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS.config;

import static org.xbill.DNS.config.JnaIPHlpAPI.AF_UNSPEC;
import static org.xbill.DNS.config.JnaIPHlpAPI.GAA_FLAG_SKIP_ANYCAST;
import static org.xbill.DNS.config.JnaIPHlpAPI.GAA_FLAG_SKIP_FRIENDLY_NAME;
import static org.xbill.DNS.config.JnaIPHlpAPI.GAA_FLAG_SKIP_MULTICAST;
import static org.xbill.DNS.config.JnaIPHlpAPI.GAA_FLAG_SKIP_UNICAST;
import static org.xbill.DNS.config.JnaIPHlpAPI.INSTANCE;
import static org.xbill.DNS.config.JnaIPHlpAPI.IP_ADAPTER_ADDRESSES_LH;
import static org.xbill.DNS.config.JnaIPHlpAPI.IP_ADAPTER_DNS_SERVER_ADDRESS_XP;
import static org.xbill.DNS.config.JnaIPHlpAPI.IP_ADAPTER_DNS_SUFFIX;

import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.platform.win32.Advapi32Util;
import com.sun.jna.platform.win32.Win32Exception;
import com.sun.jna.platform.win32.WinError;
import com.sun.jna.platform.win32.WinReg;
import com.sun.jna.ptr.IntByReference;
import java.io.Closeable;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import lombok.SneakyThrows;
import lombok.extern.slf4j.Slf4j;
import org.xbill.DNS.SimpleResolver;

/**
 * JNA implementation of the Windows resolver configuration provider.
 *
 * <p>It reads DNS servers and interface suffixes through the Windows IP Helper API and global
 * suffix settings from the registry.
 */
@Slf4j
final class JnaWindowsResolverConfigProvider extends BaseResolverConfigProvider {
  static {
    log.debug(
        "Checking for JNA classes: {} and {}",
        Memory.class.getName(),
        Win32Exception.class.getName());
  }

  @Override
  @SneakyThrows
  @SuppressWarnings({
    "java:S1905", // close is only supported since JNA 5.12
    "java:S2093", // try-with is not supported with reassigned variables
  })
  public void initialize() throws InitializationException {
    log.debug("Using JNA Windows resolver config provider");
    reset();

    // Global suffixes are search by Windows first, then adapter specific entries
    WindowsRegistrySearchPaths.addTo(this, new JnaRegistry());

    Memory buffer = null;
    try {
      buffer = new Memory(15 * 1024L);
      IntByReference size = new IntByReference(0);
      int flags =
          GAA_FLAG_SKIP_UNICAST
              | GAA_FLAG_SKIP_ANYCAST
              | GAA_FLAG_SKIP_MULTICAST
              | GAA_FLAG_SKIP_FRIENDLY_NAME;
      int error = INSTANCE.GetAdaptersAddresses(AF_UNSPEC, flags, Pointer.NULL, buffer, size);
      if (error == WinError.ERROR_BUFFER_OVERFLOW) {
        //noinspection ConstantValue -- close is only supported since JNA 5.12
        if (buffer instanceof Closeable) {
          ((Closeable) buffer).close();
        }

        buffer = new Memory(size.getValue());
        error = INSTANCE.GetAdaptersAddresses(AF_UNSPEC, flags, Pointer.NULL, buffer, size);
        if (error != WinError.ERROR_SUCCESS) {
          throw new InitializationException(new Win32Exception(error));
        }
      }

      readAdapterAddresses(new IP_ADAPTER_ADDRESSES_LH(buffer));
    } finally {
      //noinspection DataFlowIssue -- close is only supported since JNA 5.12
      if (buffer instanceof Closeable) {
        ((Closeable) buffer).close();
      }
    }
  }

  private void readAdapterAddresses(IP_ADAPTER_ADDRESSES_LH result) {
    do {
      log.debug("Adapter: index={}, name={}", result.IfIndex, result.AdapterName);
      if (result.OperStatus == 1) {
        readIpAddresses(result);
        readSearchPaths(result);
      }

      result = result.Next;
    } while (result != null);
  }

  private void readIpAddresses(IP_ADAPTER_ADDRESSES_LH result) {
    IP_ADAPTER_DNS_SERVER_ADDRESS_XP dns = result.FirstDnsServerAddress;
    while (dns != null) {
      InetAddress address;
      try {
        address = dns.Address.toAddress();
        if (address instanceof Inet4Address || !address.isSiteLocalAddress()) {
          addNameserver(new InetSocketAddress(address, SimpleResolver.DEFAULT_PORT));
        } else {
          log.debug(
              "Skipped site-local IPv6 server address {} on adapter index {}",
              address,
              result.IfIndex);
        }
      } catch (UnknownHostException e) {
        log.warn("Invalid nameserver address on adapter index {}", result.IfIndex, e);
      }

      dns = dns.Next;
    }
  }

  private void readSearchPaths(IP_ADAPTER_ADDRESSES_LH result) {
    addSearchPath(result.DnsSuffix.toString());

    IP_ADAPTER_DNS_SUFFIX suffix = result.FirstDnsSuffix;
    while (suffix != null) {
      addSearchPath(Native.toString(suffix._String));
      suffix = suffix.Next;
    }
  }

  /**
   * Provides JNA access to Windows registry values.
   *
   * <p>It reads the global DNS client settings from the local machine registry.
   */
  private static final class JnaRegistry implements WindowsRegistrySearchPaths.Registry {
    @Override
    public String readString(String key, String name) {
      try {
        return Advapi32Util.registryGetStringValue(WinReg.HKEY_LOCAL_MACHINE, key, name);
      } catch (Win32Exception e) {
        logRegistryException(key, name, e);
      }

      return null;
    }

    private void logRegistryException(String key, String name, Win32Exception e) {
      if (isMissing(e)) {
        log.debug("{}\\\\{} is missing, returning null", key, name);
      } else {
        log.warn("Could not read {}\\\\{}, returning null", key, name);
      }
    }

    @Override
    public Integer readInt(String key, String name) {
      try {
        return Advapi32Util.registryGetIntValue(WinReg.HKEY_LOCAL_MACHINE, key, name);
      } catch (Win32Exception e) {
        logRegistryException(key, name, e);
      }

      return null;
    }

    private static boolean isMissing(Win32Exception e) {
      return e.getErrorCode() == WinError.ERROR_FILE_NOT_FOUND
          || e.getErrorCode() == WinError.ERROR_PATH_NOT_FOUND;
    }
  }
}

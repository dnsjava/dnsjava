// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS.config;

import static com.sun.jna.platform.win32.WinError.ERROR_BUFFER_OVERFLOW;
import static com.sun.jna.platform.win32.WinError.ERROR_FILE_NOT_FOUND;
import static com.sun.jna.platform.win32.WinError.ERROR_PATH_NOT_FOUND;
import static com.sun.jna.platform.win32.WinError.ERROR_SUCCESS;
import static java.lang.foreign.MemoryLayout.PathElement.groupElement;
import static org.xbill.DNS.config.IPHlpAPI.AF_INET;
import static org.xbill.DNS.config.IPHlpAPI.AF_INET6;
import static org.xbill.DNS.config.IPHlpAPI.AF_UNSPEC;
import static org.xbill.DNS.config.IPHlpAPI.GAA_FLAG_SKIP_ANYCAST;
import static org.xbill.DNS.config.IPHlpAPI.GAA_FLAG_SKIP_FRIENDLY_NAME;
import static org.xbill.DNS.config.IPHlpAPI.GAA_FLAG_SKIP_MULTICAST;
import static org.xbill.DNS.config.IPHlpAPI.GAA_FLAG_SKIP_UNICAST;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SequenceLayout;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.Stream;
import lombok.experimental.UtilityClass;
import lombok.extern.slf4j.Slf4j;
import org.xbill.DNS.Name;
import org.xbill.DNS.SimpleResolver;

/**
 * Resolver config provider for Windows using the Foreign Function and Memory API.
 *
 * <p>This implementation replaces JNA for Java 25 and newer JVMs.
 *
 * @see <a
 *     href="https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses">GetAdaptersAddresses</a>
 */
@Slf4j
@SuppressWarnings("restricted")
public class WindowsResolverConfigProvider implements ResolverConfigProvider {
  private static final String WINDOWS_ALLOWED_JNI = "dnsjava.configprovider.windows.allowed_jni";

  private BaseResolverConfigProvider inner;

  /** Creates a Windows resolver configuration provider. */
  public WindowsResolverConfigProvider() {
    if (!System.getProperty("os.name").contains("Windows")) {
      return;
    }

    var config = System.getProperty(WINDOWS_ALLOWED_JNI);
    if (config == null || config.trim().isEmpty()) {
      config = "ffm,jna";
    }

    var configuredImplementations =
        new ArrayList<>(
            Stream.of(config.toLowerCase(Locale.ROOT).split(",")).map(String::trim).toList());
    if (!WindowsResolverConfigProvider.class.getModule().isNativeAccessEnabled()) {
      log.debug("Native access is not enabled, removing ffm as possible implementation");
      configuredImplementations.remove("ffm");
    }

    selectImplementation(configuredImplementations);
  }

  private void selectImplementation(List<String> implementations) {
    for (var candidate : implementations) {
      log.debug("Testing candidate {}", candidate);
      try {
        switch (candidate) {
          case "ffm":
            inner = new FfmWindowsResolverConfigProvider();
            break;
          case "jna":
            inner = new JnaWindowsResolverConfigProvider();
            break;
          default:
            inner = null;
            break;
        }

        if (inner != null) {
          log.debug("Using candidate {}", candidate);
          return;
        }
      } catch (IllegalStateException | LinkageError e) {
        log.debug("{} implementation unavailable", candidate, e);
      }
    }

    log.debug("No viable candidate found");
  }

  boolean usesFfm() {
    return inner instanceof FfmWindowsResolverConfigProvider;
  }

  @Override
  public void initialize() throws InitializationException {
    if (inner == null) {
      throw new InitializationException("Neither FFM nor JNA native access is available");
    }

    try {
      inner.initialize();
    } catch (RuntimeException | LinkageError e) {
      log.debug("Windows native implementation initialization failed", e);
      throw new InitializationException(e.getClass().getSimpleName() + ": " + e.getMessage());
    }
  }

  @Override
  public List<InetSocketAddress> servers() {
    return inner.servers();
  }

  @Override
  public List<Name> searchPaths() {
    return inner.searchPaths();
  }

  @Override
  public boolean isEnabled() {
    return inner != null;
  }

  @UtilityClass
  private static final class FfmIPHlpAPI implements IPHlpAPI {
    static final MethodHandle GET_ADAPTERS_ADDRESSES = createGetAdaptersAddresses();

    private static MethodHandle createGetAdaptersAddresses() {
      var library = SymbolLookup.libraryLookup("IPHlpAPI", Arena.global());
      return Linker.nativeLinker()
          .downcallHandle(
              library.find("GetAdaptersAddresses").orElseThrow(),
              FunctionDescriptor.of(
                  ValueLayout.JAVA_INT,
                  ValueLayout.JAVA_INT.withName("Family"),
                  ValueLayout.JAVA_INT.withName("Flags"),
                  ValueLayout.ADDRESS.withName("Reserved"),
                  ValueLayout.ADDRESS.withName("AdapterAddresses"),
                  ValueLayout.ADDRESS.withName("SizePointer")));
    }

    /**
     * Provides foreign-function access to the Windows registry.
     *
     * <p>It reads DNS configuration values without requiring JNA.
     *
     * @see <a
     *     href="https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-reggetvaluew">RegGetValueW</a>
     */
    private static final class FFMRegistry implements WindowsRegistrySearchPaths.Registry {
      private static final int REG_SZ = 2;
      private static final int REG_DWORD = 16;
      private static final MethodHandle REG_GET_VALUE =
          Linker.nativeLinker()
              .downcallHandle(
                  SymbolLookup.libraryLookup("Advapi32", Arena.global())
                      .find("RegGetValueW")
                      .orElseThrow(),
                  FunctionDescriptor.of(
                      ValueLayout.JAVA_INT,
                      ValueLayout.ADDRESS.withName("hkey"),
                      ValueLayout.ADDRESS.withName("lpSubKey"),
                      ValueLayout.ADDRESS.withName("lpValue"),
                      ValueLayout.JAVA_INT.withName("dwFlags"),
                      ValueLayout.ADDRESS.withName("pdwType"),
                      ValueLayout.ADDRESS.withName("pvData"),
                      ValueLayout.ADDRESS.withName("pcbData")));
      private static final MemorySegment HKEY_LOCAL_MACHINE = MemorySegment.ofAddress(0x80000002L);

      @Override
      public String readString(String key, String name) {
        return read(key, name, REG_SZ)
            .map(
                bytes -> {
                  String value = new String(bytes, StandardCharsets.UTF_16LE);
                  int end = value.indexOf('\0');
                  return end < 0 ? value : value.substring(0, end);
                })
            .orElse(null);
      }

      @Override
      public Integer readInt(String key, String name) {
        return read(key, name, REG_DWORD)
            .map(
                bytes -> {
                  if (bytes.length != Integer.BYTES) {
                    log.warn("Invalid registry DWORD: {}", name);
                    return null;
                  }

                  return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt();
                })
            .orElse(null);
      }

      private static Optional<byte[]> read(String key, String name, int type) {
        try (var arena = Arena.ofConfined()) {
          var keyString = arena.allocateFrom(key, StandardCharsets.UTF_16LE);
          var nameString = arena.allocateFrom(name, StandardCharsets.UTF_16LE);
          var size = arena.allocate(ValueLayout.JAVA_INT);
          int error = getValue(keyString, nameString, type, MemorySegment.NULL, size);
          if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            return Optional.empty();
          }

          while (error == ERROR_SUCCESS || error == ERROR_BUFFER_OVERFLOW) {
            var data =
                arena.allocate(
                    Math.max(1, Integer.toUnsignedLong(size.get(ValueLayout.JAVA_INT, 0))));
            error = getValue(keyString, nameString, type, data, size);
            if (error == ERROR_SUCCESS) {
              return Optional.of(
                  data.asSlice(0, Integer.toUnsignedLong(size.get(ValueLayout.JAVA_INT, 0)))
                      .toArray(ValueLayout.JAVA_BYTE));
            }
          }

          log.warn("RegGetValueW failed for {}\\\\{}: {}", key, name, error);
          return Optional.empty();
        }
      }

      private static int getValue(
          MemorySegment key, MemorySegment name, int type, MemorySegment data, MemorySegment size) {
        try {
          return (int)
              REG_GET_VALUE.invokeExact(
                  HKEY_LOCAL_MACHINE, key, name, type, MemorySegment.NULL, data, size);
        } catch (Throwable e) {
          throw wrapThrowable(e);
        }
      }
    }

    @SuppressWarnings("SameParameterValue")
    static int getAdaptersAddresses(
        int family, int flags, MemorySegment adapterAddresses, MemorySegment sizePointer) {
      try {
        return (int)
            GET_ADAPTERS_ADDRESSES.invokeExact(
                family, flags, MemorySegment.NULL, adapterAddresses, sizePointer);
      } catch (Throwable e) {
        throw wrapThrowable(e);
      }
    }

    private static Error wrapThrowable(Throwable ex) {
      if (ex instanceof Error) {
        throw (Error) ex;
      }

      if (ex instanceof RuntimeException) {
        throw (RuntimeException) ex;
      }

      throw new InternalError("uncaught exception", ex);
    }
  }

  @Slf4j
  static final class FfmWindowsResolverConfigProvider extends BaseResolverConfigProvider {
    // These layouts mirror the 64-bit structures declared in IPHlpAPI.
    private static final SequenceLayout DNS_SUFFIX_CHARS =
        MemoryLayout.sequenceLayout(256, ValueLayout.JAVA_CHAR);
    private static final SequenceLayout IPV4_ADDRESS =
        MemoryLayout.sequenceLayout(4, ValueLayout.JAVA_BYTE).withByteAlignment(Integer.BYTES);
    private static final SequenceLayout IPV6_ADDRESS =
        MemoryLayout.sequenceLayout(16, ValueLayout.JAVA_BYTE).withByteAlignment(Short.BYTES);

    private static final StructLayout SOCKET_ADDRESS =
        MemoryLayout.structLayout(
            ValueLayout.ADDRESS.withName("lpSockaddr"),
            ValueLayout.JAVA_INT.withName("iSockaddrLength"),
            MemoryLayout.paddingLayout(Integer.BYTES));
    private static final StructLayout GUID =
        MemoryLayout.structLayout(
            ValueLayout.JAVA_INT.withName("Data1"),
            ValueLayout.JAVA_SHORT.withName("Data2"),
            ValueLayout.JAVA_SHORT.withName("Data3"),
            MemoryLayout.sequenceLayout(8, ValueLayout.JAVA_BYTE).withName("Data4"));
    private static final StructLayout ADAPTER_ADDRESSES =
        MemoryLayout.structLayout(
            ValueLayout.JAVA_INT.withName("Length"),
            ValueLayout.JAVA_INT.withName("IfIndex"),
            ValueLayout.ADDRESS.withName("Next"),
            ValueLayout.ADDRESS.withName("AdapterName"),
            ValueLayout.ADDRESS.withName("FirstUnicastAddress"),
            ValueLayout.ADDRESS.withName("FirstAnycastAddress"),
            ValueLayout.ADDRESS.withName("FirstMulticastAddress"),
            ValueLayout.ADDRESS.withName("FirstDnsServerAddress"),
            ValueLayout.ADDRESS.withName("DnsSuffix"),
            ValueLayout.ADDRESS.withName("Description"),
            ValueLayout.ADDRESS.withName("FriendlyName"),
            MemoryLayout.sequenceLayout(8, ValueLayout.JAVA_BYTE).withName("PhysicalAddress"),
            ValueLayout.JAVA_INT.withName("PhysicalAddressLength"),
            ValueLayout.JAVA_INT.withName("Flags"),
            ValueLayout.JAVA_INT.withName("Mtu"),
            ValueLayout.JAVA_INT.withName("IfType"),
            ValueLayout.JAVA_INT.withName("OperStatus"),
            ValueLayout.JAVA_INT.withName("Ipv6IfIndex"),
            MemoryLayout.sequenceLayout(16, ValueLayout.JAVA_INT).withName("ZoneIndices"),
            ValueLayout.ADDRESS.withName("FirstPrefix"),
            ValueLayout.JAVA_LONG.withName("TransmitLinkSpeed"),
            ValueLayout.JAVA_LONG.withName("ReceiveLinkSpeed"),
            ValueLayout.ADDRESS.withName("FirstWinsServerAddress"),
            ValueLayout.ADDRESS.withName("FirstGatewayAddress"),
            ValueLayout.JAVA_INT.withName("Ipv4Metric"),
            ValueLayout.JAVA_INT.withName("Ipv6Metric"),
            ValueLayout.JAVA_LONG.withName("Luid"),
            SOCKET_ADDRESS.withName("Dhcpv4Server"),
            ValueLayout.JAVA_INT.withName("CompartmentId"),
            GUID.withName("NetworkGuid"),
            ValueLayout.JAVA_INT.withName("ConnectionType"),
            ValueLayout.JAVA_INT.withName("TunnelType"),
            MemoryLayout.paddingLayout(Integer.BYTES),
            SOCKET_ADDRESS.withName("Dhcpv6Server"),
            MemoryLayout.sequenceLayout(130, ValueLayout.JAVA_BYTE).withName("Dhcpv6ClientDuid"),
            MemoryLayout.paddingLayout(Short.BYTES),
            ValueLayout.JAVA_INT.withName("Dhcpv6ClientDuidLength"),
            ValueLayout.JAVA_INT.withName("Dhcpv6Iaid"),
            MemoryLayout.paddingLayout(Integer.BYTES),
            ValueLayout.ADDRESS.withName("FirstDnsSuffix"));
    private static final StructLayout DNS_SERVER_ADDRESS =
        MemoryLayout.structLayout(
            ValueLayout.JAVA_INT.withName("Length"),
            ValueLayout.JAVA_INT.withName("Reserved"),
            ValueLayout.ADDRESS.withName("Next"),
            SOCKET_ADDRESS.withName("Address"));
    private static final StructLayout DNS_SUFFIX =
        MemoryLayout.structLayout(
            ValueLayout.ADDRESS.withName("Next"), DNS_SUFFIX_CHARS.withName("String"));
    private static final StructLayout SOCKADDR_IN =
        MemoryLayout.structLayout(
            ValueLayout.JAVA_SHORT.withName("sin_family"),
            ValueLayout.JAVA_SHORT.withName("sin_port"),
            IPV4_ADDRESS.withName("sin_addr"),
            MemoryLayout.sequenceLayout(8, ValueLayout.JAVA_BYTE).withName("sin_zero"));
    private static final StructLayout SOCKADDR_IN6 =
        MemoryLayout.structLayout(
            ValueLayout.JAVA_SHORT.withName("sin6_family"),
            ValueLayout.JAVA_SHORT.withName("sin6_port"),
            ValueLayout.JAVA_INT.withName("sin6_flowinfo"),
            IPV6_ADDRESS.withName("sin6_addr"),
            ValueLayout.JAVA_INT.withName("sin6_scope_id"));

    private static final VarHandle ADAPTER_IF_INDEX =
        ADAPTER_ADDRESSES.varHandle(groupElement("IfIndex"));
    private static final VarHandle ADAPTER_OPER_STATUS =
        ADAPTER_ADDRESSES.varHandle(groupElement("OperStatus"));
    private static final VarHandle ADAPTER_NEXT = ADAPTER_ADDRESSES.varHandle(groupElement("Next"));
    private static final VarHandle ADAPTER_DNS_SERVERS =
        ADAPTER_ADDRESSES.varHandle(groupElement("FirstDnsServerAddress"));
    private static final VarHandle ADAPTER_DNS_SUFFIX =
        ADAPTER_ADDRESSES.varHandle(groupElement("DnsSuffix"));
    private static final VarHandle ADAPTER_FIRST_DNS_SUFFIX =
        ADAPTER_ADDRESSES.varHandle(groupElement("FirstDnsSuffix"));
    private static final VarHandle DNS_SERVER_NEXT =
        DNS_SERVER_ADDRESS.varHandle(groupElement("Next"));
    private static final VarHandle DNS_SERVER_SOCKADDR =
        DNS_SERVER_ADDRESS.varHandle(groupElement("Address"), groupElement("lpSockaddr"));
    private static final VarHandle DNS_SUFFIX_NEXT = DNS_SUFFIX.varHandle(groupElement("Next"));
    private static final VarHandle ADDRESS_FAMILY =
        SOCKADDR_IN.varHandle(groupElement("sin_family"));
    private static final VarHandle IPV6_SCOPE_ID =
        SOCKADDR_IN6.varHandle(groupElement("sin6_scope_id"));

    private static final long DNS_SUFFIX_STRING_OFFSET =
        DNS_SUFFIX.byteOffset(groupElement("String"));
    private static final long IPV4_ADDRESS_OFFSET =
        SOCKADDR_IN.byteOffset(groupElement("sin_addr"));
    private static final long IPV6_ADDRESS_OFFSET =
        SOCKADDR_IN6.byteOffset(groupElement("sin6_addr"));
    private static final int IF_OPER_STATUS_UP = 1;

    FfmWindowsResolverConfigProvider() {
      log.debug(
          "Checking for FFM method handle: GET_ADAPTERS_ADDRESSES={}",
          FfmIPHlpAPI.GET_ADAPTERS_ADDRESSES != null);
    }

    @Override
    public void initialize() throws InitializationException {
      log.debug("Using Java 25+ FFM Windows resolver config provider");
      reset();

      try (var arena = Arena.ofConfined()) {
        var size = arena.allocate(ValueLayout.JAVA_INT);
        size.set(ValueLayout.JAVA_INT, 0, 15 * 1024);
        var buffer = arena.allocate(15 * 1024L, ADAPTER_ADDRESSES.byteAlignment());
        var flags =
            GAA_FLAG_SKIP_UNICAST
                | GAA_FLAG_SKIP_ANYCAST
                | GAA_FLAG_SKIP_MULTICAST
                | GAA_FLAG_SKIP_FRIENDLY_NAME;
        int error = FfmIPHlpAPI.getAdaptersAddresses(AF_UNSPEC, flags, buffer, size);

        if (error == ERROR_BUFFER_OVERFLOW) {
          var requiredSize = Integer.toUnsignedLong(size.get(ValueLayout.JAVA_INT, 0));
          buffer = arena.allocate(requiredSize, ADAPTER_ADDRESSES.byteAlignment());
          size.set(ValueLayout.JAVA_INT, 0, (int) requiredSize);
          error = FfmIPHlpAPI.getAdaptersAddresses(AF_UNSPEC, flags, buffer, size);
        }

        if (error != ERROR_SUCCESS) {
          throw new InitializationException(
              "GetAdaptersAddresses failed with Win32 error " + error);
        }

        WindowsRegistrySearchPaths.addTo(this, new FfmIPHlpAPI.FFMRegistry());
        readAdapterAddresses(buffer);
      }
    }

    private void readAdapterAddresses(MemorySegment buffer) {
      var adapter = buffer;
      do {
        var operStatus = (int) ADAPTER_OPER_STATUS.get(adapter, 0L);
        var ifIndex = (int) ADAPTER_IF_INDEX.get(adapter, 0L);
        if (operStatus == IF_OPER_STATUS_UP) {
          readIpAddresses(buffer, adapter, ifIndex);
          readSearchPaths(buffer, adapter);
        }

        adapter = pointerAt((MemorySegment) ADAPTER_NEXT.get(adapter, 0L), buffer);
      } while (!adapter.equals(MemorySegment.NULL));
    }

    private void readIpAddresses(MemorySegment buffer, MemorySegment adapter, int ifIndex) {
      var dns = pointerAt((MemorySegment) ADAPTER_DNS_SERVERS.get(adapter, 0L), buffer);
      while (!dns.equals(MemorySegment.NULL)) {
        var address = pointerAt((MemorySegment) DNS_SERVER_SOCKADDR.get(dns, 0L), buffer);
        if (!address.equals(MemorySegment.NULL)) {
          try {
            var inetAddress = socketAddress(address);
            if (inetAddress != null
                && (inetAddress instanceof Inet4Address || !inetAddress.isSiteLocalAddress())) {
              addNameserver(new InetSocketAddress(inetAddress, SimpleResolver.DEFAULT_PORT));
            } else if (inetAddress != null) {
              log.debug(
                  "Skipped site-local IPv6 server address {} on adapter index {}",
                  inetAddress,
                  ifIndex);
            }
          } catch (UnknownHostException e) {
            log.warn("Invalid nameserver address on adapter index {}", ifIndex, e);
          }
        }

        dns = pointerAt((MemorySegment) DNS_SERVER_NEXT.get(dns, 0L), buffer);
      }
    }

    private void readSearchPaths(MemorySegment buffer, MemorySegment adapter) {
      var dnsSuffix = pointerAt((MemorySegment) ADAPTER_DNS_SUFFIX.get(adapter, 0L), buffer);
      if (!dnsSuffix.equals(MemorySegment.NULL)) {
        addSearchPath(dnsSuffix.getString(0, StandardCharsets.UTF_16LE));
      }

      var suffix = pointerAt((MemorySegment) ADAPTER_FIRST_DNS_SUFFIX.get(adapter, 0L), buffer);
      while (!suffix.equals(MemorySegment.NULL)) {
        addSearchPath(
            suffix
                .asSlice(DNS_SUFFIX_STRING_OFFSET, DNS_SUFFIX_CHARS.byteSize())
                .getString(0, StandardCharsets.UTF_16LE));
        suffix = pointerAt((MemorySegment) DNS_SUFFIX_NEXT.get(suffix, 0L), buffer);
      }
    }

    private static InetAddress socketAddress(MemorySegment sockaddr) throws UnknownHostException {
      var family = Short.toUnsignedInt((short) ADDRESS_FAMILY.get(sockaddr, 0L));
      if (family == AF_INET) {
        var address =
            sockaddr
                .asSlice(IPV4_ADDRESS_OFFSET, IPV4_ADDRESS.byteSize())
                .toArray(ValueLayout.JAVA_BYTE);
        return InetAddress.getByAddress(address);
      }

      if (family == AF_INET6) {
        var address =
            sockaddr
                .asSlice(IPV6_ADDRESS_OFFSET, IPV6_ADDRESS.byteSize())
                .toArray(ValueLayout.JAVA_BYTE);
        var scopeId = (int) IPV6_SCOPE_ID.get(sockaddr, 0L);
        return Inet6Address.getByAddress("", address, scopeId);
      }

      return null;
    }

    private static MemorySegment pointerAt(MemorySegment pointer, MemorySegment buffer) {
      if (pointer.equals(MemorySegment.NULL)) {
        return MemorySegment.NULL;
      }

      // The API returns pointers into the caller's buffer; keep their bounds tied to it.
      return buffer.asSlice(pointer.address() - buffer.address());
    }
  }
}

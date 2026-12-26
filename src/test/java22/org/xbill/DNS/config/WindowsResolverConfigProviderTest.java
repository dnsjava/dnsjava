// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetSocketAddress;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledForJreRange;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.JRE;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Tests Windows native resolver selection.
 *
 * <p>These tests require the Java 22 implementation and exercise its native providers on Windows.
 */
@EnabledOnOs(OS.WINDOWS)
@EnabledForJreRange(min = JRE.JAVA_22)
@ResourceLock("java.lang.System.properties")
class WindowsResolverConfigProviderTest {
  private static final String PROPERTY = "dnsjava.configprovider.windows.allowed_jni";
  private String previousValue;

  @BeforeEach
  void saveProperty() {
    previousValue = System.getProperty(PROPERTY);
    System.clearProperty(PROPERTY);
  }

  @AfterEach
  void restoreProperty() {
    if (previousValue == null) {
      System.clearProperty(PROPERTY);
    } else {
      System.setProperty(PROPERTY, previousValue);
    }
  }

  @Test
  void defaultPrefersFfm() {
    WindowsResolverConfigProvider provider = new WindowsResolverConfigProvider();
    assertImplementation(provider, true);
  }

  @ParameterizedTest
  @CsvSource({"jna, false", "ffm, true", "'jna,ffm', false", "'ffm,jna', true"})
  void selectsConfiguredFirstImplementation(String value, boolean ffm) {
    System.setProperty(PROPERTY, value);
    WindowsResolverConfigProvider provider = new WindowsResolverConfigProvider();
    assertImplementation(provider, ffm);
  }

  @Test
  void ffmActuallyReadsWindowsConfiguration() throws Exception {
    System.setProperty(PROPERTY, "ffm");
    WindowsResolverConfigProvider provider = new WindowsResolverConfigProvider();
    provider.initialize();
    assertImplementation(provider, true);

    JndiContextResolverConfigProvider jndi = new JndiContextResolverConfigProvider();
    jndi.initialize();
    WindowsResolverConfigProvider win = new WindowsResolverConfigProvider();
    win.initialize();

    // The servers returned via Windows API must be in the JNDI list, but not necessarily the other
    // way round. Unless there are IPv6 servers which are not in the registry and Java <= 15 does
    // not find.
    for (InetSocketAddress winServer : win.servers()) {
      assertThat(jndi.servers()).contains(winServer);
    }
  }

  @Test
  void defaultsToJnaWhenNativeAccessIsNotEnabled() throws Exception {
    String java = ProcessHandle.current().info().command().orElseThrow();
    ProcessBuilder builder =
        new ProcessBuilder(
            java,
            "-cp",
            System.getProperty("java.class.path"),
            NoNativeAccessProbe.class.getName());
    builder.environment().remove("JDK_JAVA_OPTIONS");
    builder.environment().remove("JAVA_TOOL_OPTIONS");
    builder.environment().remove("_JAVA_OPTIONS");
    builder.redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.INHERIT);

    Process process = builder.start();
    try {
      assertThat(process.waitFor(30, TimeUnit.SECONDS)).isTrue();
      assertThat(process.exitValue()).isZero();
    } finally {
      if (process.isAlive()) {
        process.destroyForcibly();
      }
    }
  }

  private static void assertImplementation(WindowsResolverConfigProvider provider, boolean ffm) {
    assertThat(provider.isEnabled()).isTrue();
    assertThat(provider.usesFfm()).isEqualTo(ffm);
  }

  /**
   * Checks provider selection without native access enabled.
   *
   * <p>Runs in a separate JVM so its native-access configuration is independent of the test runner.
   */
  public static final class NoNativeAccessProbe {
    public static void main(String[] args) {
      assertThat(WindowsResolverConfigProvider.class.getModule().isNativeAccessEnabled()).isFalse();
      System.clearProperty(PROPERTY);
      assertImplementation(new WindowsResolverConfigProvider(), false);

      System.setProperty(PROPERTY, " ");
      assertImplementation(new WindowsResolverConfigProvider(), false);

      for (String value : new String[] {"ffm", "ffm,jna"}) {
        System.setProperty(PROPERTY, value);
        assertImplementation(new WindowsResolverConfigProvider(), true);
      }

      for (String value : new String[] {"jna", "jna,ffm"}) {
        System.setProperty(PROPERTY, value);
        assertImplementation(new WindowsResolverConfigProvider(), false);
      }
    }
  }
}

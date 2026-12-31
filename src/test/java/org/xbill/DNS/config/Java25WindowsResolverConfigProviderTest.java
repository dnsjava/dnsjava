// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import lombok.extern.slf4j.Slf4j;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.condition.EnabledForJreRange;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.JRE;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.opentest4j.TestAbortedException;

/**
 * Tests Windows native resolver selection.
 *
 * <p>These tests require the Java 25 implementation and exercise its native providers on Windows.
 */
@Slf4j
@EnabledOnOs(OS.WINDOWS)
@EnabledForJreRange(min = JRE.JAVA_25)
@ResourceLock("java.lang.System.properties")
class Java25WindowsResolverConfigProviderTest extends WindowsResolverConfigProviderTestBase {
  private static final String ALLOWED_JNI_PROPERTY = "dnsjava.configprovider.windows.allowed_jni";

  private static Stream<Arguments> getNativeAccessImplementationCheckArguments() {
    return Stream.of(
        Arguments.of(null, true, true),
        Arguments.of("", true, true),
        Arguments.of("jna", true, false),
        Arguments.of("ffm", true, true),
        Arguments.of("ffm,jna", true, true),
        Arguments.of("jna,ffm", true, false),
        Arguments.of("garbage", false, true));
  }

  @ParameterizedTest
  @MethodSource("getNativeAccessImplementationCheckArguments")
  void selectsConfiguredFirstImplementation(String value, boolean enabled, boolean ffm)
      throws Exception {
    assertImplementation(value, enabled, ffm);
  }

  private static Stream<Arguments> getNativeAccessDisabledImplementationCheckArguments() {
    return Stream.of(
        Arguments.of(null, true, false),
        Arguments.of("", true, false),
        Arguments.of("jna", true, false),
        Arguments.of("ffm", false, false),
        Arguments.of("ffm,jna", true, false),
        Arguments.of("jna,ffm", true, false),
        Arguments.of("garbage", false, false));
  }

  private static Stream<Arguments> getNoJnaImplementationCheckArguments() {
    return Stream.of(
        Arguments.of(null, true, true),
        Arguments.of("", true, true),
        Arguments.of("jna", false, true),
        Arguments.of("ffm", true, true),
        Arguments.of("ffm,jna", true, true),
        Arguments.of("jna,ffm", true, true),
        Arguments.of("garbage", false, true));
  }

  @ParameterizedTest
  @MethodSource("getNativeAccessDisabledImplementationCheckArguments")
  @MethodSource("getNoJnaImplementationCheckArguments")
  @Tag("slow")
  void implementationCheckWithNativeAccessFlags(
      String property, boolean enabled, boolean ffm, @TempDir Path tmp) throws Exception {
    Class<?> processHandle = Class.forName("java.lang.ProcessHandle");
    Object currentProcess = processHandle.getMethod("current").invoke(null);
    Object processInfo = processHandle.getMethod("info").invoke(currentProcess);
    Optional<?> java =
        (Optional<?>)
            Class.forName("java.lang.ProcessHandle$Info").getMethod("command").invoke(processInfo);
    assertThat(java).as("current running jvm").isNotEmpty();

    // "Convert" the classpath to a module-path so we can explicitly allow native access only to JNA
    ArrayList<String> cp =
        new ArrayList<>(
            Arrays.asList(System.getProperty("java.class.path").split(File.pathSeparator)));
    ArrayList<String> mp = new ArrayList<>(cp.size());
    ArrayList<String> newCp = new ArrayList<>(2);
    for (String cpe : cp) {
      // Use all jars that are on the classpath now, but exclude jcstress because it causes
      // module-path issues and is not required here.
      // Directories ending with classes is our locally built dnsjava code
      if (cpe.endsWith(".jar") && !cpe.contains("jcstress")) {
        if (!cpe.contains("jna") || !ffm) {
          mp.add("\"" + cpe + "\"");
        }
      } else if (cpe.endsWith("classes") || cpe.contains("classes\\META-INF\\versions")) {
        newCp.add("\"" + cpe + "\"");
      }
    }

    ProcessBuilder builder =
        new ProcessBuilder(
            (String) java.get(),
            "-p",
            String.join(File.pathSeparator, mp),
            "--add-modules=ALL-MODULE-PATH",
            "--enable-native-access=" + (ffm ? "ALL-UNNAMED" : "com.sun.jna"),
            "--illegal-native-access=deny",
            "-cp",
            String.join(File.pathSeparator, newCp),
            NoNativeAccessProbe.class.getName(),
            "_" + property,
            Boolean.toString(enabled),
            Boolean.toString(ffm));

    // Strip any default options that might allow native access indirectly
    builder.environment().remove("JDK_JAVA_OPTIONS");
    builder.environment().remove("JAVA_TOOL_OPTIONS");
    builder.environment().remove("_JAVA_OPTIONS");

    // The file indirection (as opposed to inheriting I/O) is required for Maven Surefire. Without
    // it, the output of the started process corrupts communication and the logs are not visible at
    // all
    builder
        .redirectOutput(tmp.resolve("stdout").toFile())
        .redirectError(tmp.resolve("stderr").toFile());

    log.info("Forking JVM for '{}', expecting enabled={}, ffm={}", property, enabled, false);
    log.info("Java CMD: {}", String.join(" ", builder.command()));
    Process process = builder.start();
    try {
      assertThat(process.waitFor(30, TimeUnit.SECONDS)).isTrue();
      assertThat(process.exitValue()).isZero();
    } finally {
      if (process.isAlive()) {
        process.destroyForcibly();
      }

      log.info(
          "stdout from forked JVM:\n{}",
          new String(Files.readAllBytes(tmp.resolve("stdout")), StandardCharsets.UTF_8));
      log.info(
          "stderr from forked JVM:\n{}",
          new String(Files.readAllBytes(tmp.resolve("stderr")), StandardCharsets.UTF_8));
    }
  }

  private static void assertImplementation(String value, boolean enabled, boolean ffm)
      throws Exception {
    log.info(
        "Testing property " + ALLOWED_JNI_PROPERTY + "='{}'. Expecting enabled={}, ffm={}",
        value,
        enabled,
        ffm);
    try {
      if (value != null) {
        System.setProperty(ALLOWED_JNI_PROPERTY, value);
      }

      WindowsResolverConfigProvider provider = new WindowsResolverConfigProvider();
      assertThat(provider.isEnabled()).as("provider enabled").isEqualTo(enabled);
      if (enabled) {
        provider.initialize();
        assertThat(provider.usesFfm()).as("uses Java 25+ FFM").isEqualTo(ffm);
        if (ffm) {
          windowsServersContainedInJndi(provider);
          readsConfiguredSuffixes(provider);
        }
      }
    } finally {
      System.clearProperty(ALLOWED_JNI_PROPERTY);
    }
  }

  /**
   * Checks provider selection without native access enabled.
   *
   * <p>Runs in a separate JVM so its native-access configuration is independent of the test runner.
   */
  public static final class NoNativeAccessProbe {
    public static void main(String[] args) throws Exception {
      assertThat(args).hasSize(3);
      String property = args[0].substring(1);
      boolean enabled = Boolean.parseBoolean(args[1]);
      boolean ffm = Boolean.parseBoolean(args[2]);

      Object module =
          Class.class.getMethod("getModule").invoke(WindowsResolverConfigProvider.class);
      boolean nativeAccessEnabled =
          (Boolean)
              Class.forName("java.lang.Module").getMethod("isNativeAccessEnabled").invoke(module);
      assertThat(nativeAccessEnabled).as("native-access JVM flag").isEqualTo(ffm);
      assertThat(WindowsResolverConfigProvider.class.getDeclaredClasses())
          .extracting(Class::getSimpleName)
          .as("Java 25 implementation is loaded")
          .contains("FfmIPHlpAPI");

      if (property.equalsIgnoreCase("null")) {
        property = null;
      }

      try {
        Java25WindowsResolverConfigProviderTest.assertImplementation(property, enabled, ffm);
      } catch (TestAbortedException e) {
        if (!e.getMessage().contains("not true")) {
          throw e;
        }
      }
    }
  }
}

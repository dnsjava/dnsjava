// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS.hosts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.when;

import java.io.BufferedWriter;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.nio.file.spi.FileSystemProvider;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.commons.io.file.spi.FileSystemProviders;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.xbill.DNS.Name;
import org.xbill.DNS.ReverseMap;
import org.xbill.DNS.Type;

@Tag("slow")
class HostsFileParserTest {
  private static final Name kubernetesName = Name.fromConstantString("kubernetes.docker.internal.");
  private static final byte[] localhostBytes = {127, 0, 0, 1};
  private static Path hostsFileWindows;
  private static Path hostsFileInvalid;
  private static InetAddress kubernetesAddress;

  @TempDir Path tempDir;

  @BeforeAll
  static void beforeAll() throws URISyntaxException, UnknownHostException {
    hostsFileWindows = Paths.get(HostsFileParserTest.class.getResource("/hosts_example").toURI());
    hostsFileInvalid = Paths.get(HostsFileParserTest.class.getResource("/hosts_invalid").toURI());
    kubernetesAddress = InetAddress.getByAddress(kubernetesName.toString(), localhostBytes);
  }

  @Test
  void testArguments() {
    assertThatExceptionOfType(NullPointerException.class)
        .isThrownBy(() -> new HostsFileParser(null));
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> new HostsFileParser(tempDir));
  }

  @Test
  void handleNoValidClock() {
    HostsFileParser p = new HostsFileParser(hostsFileWindows);
    p.setClock(Clock.fixed(Instant.MIN, ZoneId.systemDefault()));
    assertDoesNotThrow(() -> p.getAddressForHost(Name.root, Type.A));
  }

  @Test
  void handleNoModificationTime() throws IOException {
    FileSystemProvider spiedFsp = spy(FileSystemProviders.getFileSystemProvider(hostsFileWindows));
    doAnswer(
            a -> {
              BasicFileAttributes attributes = spy((BasicFileAttributes) a.callRealMethod());
              when(attributes.lastModifiedTime()).thenReturn(FileTime.from(Instant.MIN));
              return attributes;
            })
        .when(spiedFsp)
        .readAttributes(any(), eq(BasicFileAttributes.class));
    HostsFileParser p = new HostsFileParser(spiedPath(spiedFsp, hostsFileWindows));
    assertDoesNotThrow(() -> p.getAddressForHost(Name.root, Type.A));
  }

  private static Path spiedPath(FileSystemProvider spiedFsp, Path path) {
    Path spiedPath = spy(spiedFsp.getPath(path.toUri()));
    when(spiedPath.getFileSystem())
        .thenAnswer(
            a -> {
              FileSystem spiedFs = spy((FileSystem) a.callRealMethod());
              doReturn(spiedFsp).when(spiedFs).provider();
              return spiedFs;
            });
    return spiedPath;
  }

  @Test
  void testLookupType() {
    HostsFileParser hostsFileParser = new HostsFileParser(hostsFileWindows);
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> hostsFileParser.getAddressForHost(kubernetesName, Type.MX));
  }

  @Test
  void testEntireFileParsing() throws IOException {
    HostsFileParser hostsFileParser = new HostsFileParser(hostsFileWindows);
    assertThat(
            hostsFileParser
                .getAddressForHost(kubernetesName, Type.A)
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(kubernetesAddress);
  }

  @Test
  void testDefaultPathHonoursJdkNetHostsFile() throws IOException {
    Path hostsFile = tempDir.resolve("jdk-net-hosts-file");
    Files.write(
        hostsFile, "192.0.2.1 jdk-net-hosts-file.example\n".getBytes(StandardCharsets.UTF_8));
    try {
      System.setProperty("jdk.net.hosts.file", hostsFile.toString());
      HostsFileParser hostsFileParser = new HostsFileParser();
      assertThat(
              hostsFileParser.getAddressForHost(
                  Name.fromConstantString("jdk-net-hosts-file.example."), Type.A))
          .contains(
              InetAddress.getByAddress(
                  "jdk-net-hosts-file.example.", new byte[] {(byte) 192, 0, 2, 1}));
    } finally {
      System.clearProperty("jdk.net.hosts.file");
    }
  }

  @Test
  void testMissingFileIsEmptyResult() throws IOException {
    HostsFileParser hostsFileParser = new HostsFileParser(tempDir.resolve("missing"));
    assertThat(hostsFileParser.getAddressForHost(kubernetesName, Type.A)).isEmpty();
  }

  @Test
  void testCacheLookupAfterFileDeleteWithoutChangeChecking() throws IOException {
    Path tempHosts = Files.copy(hostsFileWindows, tempDir, StandardCopyOption.REPLACE_EXISTING);
    HostsFileParser hostsFileParser = new HostsFileParser(tempHosts, false);
    assertThat(hostsFileParser.cacheSize()).isZero();
    assertThat(
            hostsFileParser
                .getAddressForHost(kubernetesName, Type.A)
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(kubernetesAddress);
    assertThat(hostsFileParser.cacheSize()).as("Cache must not be empty").isGreaterThan(1);
    Files.delete(tempHosts);
    assertThat(
            hostsFileParser
                .getAddressForHost(kubernetesName, Type.A)
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(kubernetesAddress);
  }

  @Test
  void testFileDeletionClearsCache() throws IOException {
    Path tempHosts =
        Files.copy(
            hostsFileWindows,
            tempDir.resolve("testFileWatcherClearsCache"),
            StandardCopyOption.REPLACE_EXISTING);
    HostsFileParser hostsFileParser = new HostsFileParser(tempHosts);
    Clock clock = mock(Clock.class);
    hostsFileParser.setClock(clock);
    Instant now = Clock.systemUTC().instant();
    when(clock.instant()).thenReturn(now);
    assertThat(hostsFileParser.cacheSize()).isZero();
    assertThat(
            hostsFileParser
                .getAddressForHost(kubernetesName, Type.A)
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(kubernetesAddress);
    assertThat(hostsFileParser.cacheSize()).as("Cache must not be empty").isGreaterThan(1);
    Files.delete(tempHosts);
    when(clock.instant()).thenReturn(now.plus(Duration.ofMinutes(6)));
    assertThat(hostsFileParser.getAddressForHost(kubernetesName, Type.A)).isEmpty();
    assertThat(hostsFileParser.cacheSize()).isZero();
  }

  @Test
  void testFileChangeClearsCache() throws IOException {
    Path tempHosts =
        Files.copy(
            hostsFileWindows,
            tempDir.resolve("testFileWatcherClearsCache"),
            StandardCopyOption.REPLACE_EXISTING);
    Files.setLastModifiedTime(tempHosts, FileTime.fromMillis(0));
    HostsFileParser hostsFileParser = new HostsFileParser(tempHosts);
    Clock clock = mock(Clock.class);
    hostsFileParser.setClock(clock);
    Instant now = Clock.systemUTC().instant();
    when(clock.instant()).thenReturn(now);
    assertThat(hostsFileParser.cacheSize()).isZero();
    assertThat(
            hostsFileParser
                .getAddressForHost(kubernetesName, Type.A)
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(kubernetesAddress);
    assertThat(hostsFileParser.cacheSize()).as("Cache must not be empty").isGreaterThan(1);
    Name testName = Name.fromConstantString("testFileChangeClearsCache.");
    try (BufferedWriter w =
        Files.newBufferedWriter(tempHosts, StandardCharsets.UTF_8, StandardOpenOption.APPEND)) {
      w.append("127.0.0.1  ").append(testName.toString());
      w.newLine();
    }

    Files.setLastModifiedTime(tempHosts, FileTime.fromMillis(10_0000));
    when(clock.instant()).thenReturn(now.plus(Duration.ofMinutes(6)));
    assertThat(
            hostsFileParser
                .getAddressForHost(testName, Type.A)
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(InetAddress.getByAddress(testName.toString(), localhostBytes));
  }

  @Test
  void testLookupDuringReloadFindsUnchangedEntry() throws Exception {
    Path tempHosts =
        Files.copy(
            hostsFileWindows,
            tempDir.resolve("testLookupDuringReloadFindsUnchangedEntry"),
            StandardCopyOption.REPLACE_EXISTING);
    Files.setLastModifiedTime(tempHosts, FileTime.fromMillis(0));
    CountDownLatch reloadIsReading = new CountDownLatch(1);
    CountDownLatch lookupDone = new CountDownLatch(1);
    AtomicInteger reads = new AtomicInteger();
    FileSystemProvider spiedFsp = spy(FileSystemProviders.getFileSystemProvider(tempHosts));
    doAnswer(
            a -> {
              if (reads.incrementAndGet() == 2) {
                reloadIsReading.countDown();
                lookupDone.await(5, TimeUnit.SECONDS);
              }
              return a.callRealMethod();
            })
        .when(spiedFsp)
        .newInputStream(any());
    HostsFileParser hostsFileParser = new HostsFileParser(spiedPath(spiedFsp, tempHosts));
    Clock clock = mock(Clock.class);
    hostsFileParser.setClock(clock);
    Instant now = Clock.systemUTC().instant();
    when(clock.instant()).thenReturn(now);
    assertThat(hostsFileParser.getAddressForHost(kubernetesName, Type.A))
        .contains(kubernetesAddress);

    try (BufferedWriter w =
        Files.newBufferedWriter(tempHosts, StandardCharsets.UTF_8, StandardOpenOption.APPEND)) {
      w.append("127.0.0.1  testLookupDuringReloadFindsUnchangedEntry.");
      w.newLine();
    }
    Files.setLastModifiedTime(tempHosts, FileTime.fromMillis(10_0000));
    when(clock.instant()).thenReturn(now.plus(Duration.ofMinutes(6)));
    FutureTask<Optional<InetAddress>> reload =
        new FutureTask<>(() -> hostsFileParser.getAddressForHost(kubernetesName, Type.A));
    new Thread(reload).start();
    assertThat(reloadIsReading.await(5, TimeUnit.SECONDS)).isTrue();

    Optional<InetAddress> duringReload = hostsFileParser.getAddressForHost(kubernetesName, Type.A);
    lookupDone.countDown();

    assertThat(reload.get(5, TimeUnit.SECONDS)).contains(kubernetesAddress);
    assertThat(duringReload).contains(kubernetesAddress);
  }

  @Test
  void testLookupDuringFirstReadWaitsForIt() throws Exception {
    CountDownLatch firstReadIsReading = new CountDownLatch(1);
    CountDownLatch releaseFirstRead = new CountDownLatch(1);
    FileSystemProvider spiedFsp = spy(FileSystemProviders.getFileSystemProvider(hostsFileWindows));
    doAnswer(
            a -> {
              firstReadIsReading.countDown();
              releaseFirstRead.await(5, TimeUnit.SECONDS);
              return a.callRealMethod();
            })
        .when(spiedFsp)
        .newInputStream(any());
    HostsFileParser hostsFileParser = new HostsFileParser(spiedPath(spiedFsp, hostsFileWindows));
    FutureTask<Optional<InetAddress>> firstRead =
        new FutureTask<>(() -> hostsFileParser.getAddressForHost(kubernetesName, Type.A));
    new Thread(firstRead).start();
    assertThat(firstReadIsReading.await(5, TimeUnit.SECONDS)).isTrue();

    FutureTask<Optional<InetAddress>> duringFirstRead =
        new FutureTask<>(() -> hostsFileParser.getAddressForHost(kubernetesName, Type.A));
    new Thread(duringFirstRead).start();
    assertThat(hostsFileParser.hasCache()).as("Cache published before it is read").isFalse();
    assertThat(duringFirstRead.isDone()).as("Lookup answered before the first read").isFalse();
    releaseFirstRead.countDown();

    assertThat(firstRead.get(5, TimeUnit.SECONDS)).contains(kubernetesAddress);
    assertThat(duringFirstRead.get(5, TimeUnit.SECONDS)).contains(kubernetesAddress);
  }

  @Test
  void testInvalidContentIsIgnored() throws IOException {
    HostsFileParser hostsFileParser = new HostsFileParser(hostsFileInvalid);
    assertThat(
            hostsFileParser
                .getAddressForHost(Name.fromConstantString("localhost."), Type.A)
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(InetAddress.getByAddress("localhost", localhostBytes));
    assertThat(
            hostsFileParser
                .getAddressForHost(Name.fromConstantString("localalias."), Type.A)
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(InetAddress.getByAddress("localalias", localhostBytes));
    assertThat(hostsFileParser.getAddressForHost(Name.fromConstantString("some-junk."), Type.A))
        .isEmpty();
    assertThat(hostsFileParser.getAddressForHost(Name.fromConstantString("example.org."), Type.A))
        .isNotEmpty();
  }

  @Test
  void testBigFileIsNotCompletelyCachedA() throws IOException {
    HostsFileParser hostsFileParser = generateLargeHostsFile("testBigFileIsNotCompletelyCachedA");
    hostsFileParser
        .getAddressForHost(Name.fromConstantString("localhost-10."), Type.A)
        .orElseThrow(() -> new IllegalStateException("Host entry not found"));
    assertThat(hostsFileParser.cacheSize()).isOne();
  }

  @Test
  void testBigFileCompletelyCachedA() throws IOException {
    try {
      System.setProperty("dnsjava.hostsfile.max_size_bytes", 1024 * 1024 * 1024 + "");
      HostsFileParser hostsFileParser = generateLargeHostsFile("testBigFileCompletelyCachedA");
      hostsFileParser
          .getAddressForHost(Name.fromConstantString("localhost-10."), Type.A)
          .orElseThrow(() -> new IllegalStateException("Host entry not found"));
      assertThat(hostsFileParser.cacheSize()).isEqualTo(1280);
    } finally {
      System.clearProperty("dnsjava.hostsfile.max_size_bytes");
    }
  }

  @Test
  void testBigFileIsNotCompletelyCachedAAAA() throws IOException {
    HostsFileParser hostsFileParser =
        generateLargeHostsFile("testBigFileIsNotCompletelyCachedAAAA");
    hostsFileParser
        .getAddressForHost(Name.fromConstantString("localhost-10."), Type.AAAA)
        .orElseThrow(() -> new IllegalStateException("Host entry not found"));
    assertThat(hostsFileParser.cacheSize()).isOne();
  }

  private HostsFileParser generateLargeHostsFile(String name) throws IOException {
    return new HostsFileParser(generateLargeHostsFilePath(name));
  }

  private Path generateLargeHostsFilePath(String name) throws IOException {
    Path generatedLargeFile = tempDir.resolve(name);
    try (BufferedWriter w = Files.newBufferedWriter(generatedLargeFile)) {
      for (int i = 0; i < 1024; i++) {
        w.append("127.0.0.")
            .append(String.valueOf(i))
            .append(" localhost-")
            .append(String.valueOf(i));
        w.newLine();
        w.append("::")
            .append(Integer.toHexString(i))
            .append(" localhost-")
            .append(String.valueOf(i));
        w.newLine();
      }
    }
    return generatedLargeFile;
  }

  @Test
  void testFileGrownBeyondFullCacheSizeIsSearched() throws IOException {
    Path tempHosts =
        Files.copy(
            hostsFileWindows,
            tempDir.resolve("testFileGrownBeyondFullCacheSizeIsSearched"),
            StandardCopyOption.REPLACE_EXISTING);
    Files.setLastModifiedTime(tempHosts, FileTime.fromMillis(0));
    HostsFileParser hostsFileParser = new HostsFileParser(tempHosts);
    Clock clock = mock(Clock.class);
    hostsFileParser.setClock(clock);
    Instant now = Clock.systemUTC().instant();
    when(clock.instant()).thenReturn(now);
    assertThat(hostsFileParser.getAddressForHost(kubernetesName, Type.A))
        .contains(kubernetesAddress);

    Files.move(
        generateLargeHostsFilePath("testFileGrownBeyondFullCacheSizeIsSearched-large"),
        tempHosts,
        StandardCopyOption.REPLACE_EXISTING);
    Files.setLastModifiedTime(tempHosts, FileTime.fromMillis(10_0000));
    when(clock.instant()).thenReturn(now.plus(Duration.ofMinutes(6)));

    assertThat(hostsFileParser.getAddressForHost(Name.fromConstantString("localhost-10."), Type.A))
        .contains(InetAddress.getByAddress("localhost-10.", new byte[] {127, 0, 0, 10}));
  }

  @Test
  void testBigFileNotFoundA() throws IOException {
    HostsFileParser hostsFileParser = generateLargeHostsFile("testBigFileNotFoundA");
    hostsFileParser
        .getAddressForHost(Name.fromConstantString("localhost-1024."), Type.A)
        .ifPresent(
            entry -> {
              throw new IllegalStateException("Host entry not found");
            });
    assertThat(hostsFileParser.cacheSize()).isZero();
  }

  @Test
  void testBigFileNotFoundAAAA() throws IOException {
    HostsFileParser hostsFileParser = generateLargeHostsFile("testBigFileNotFoundAAAA");
    hostsFileParser
        .getAddressForHost(Name.fromConstantString("localhost-1024."), Type.AAAA)
        .ifPresent(
            entry -> {
              throw new IllegalStateException("Host entry not found");
            });
    assertThat(hostsFileParser.cacheSize()).isZero();
  }

  @Test
  void testDualStackLookup() throws IOException {
    HostsFileParser hostsFileParser = new HostsFileParser(hostsFileInvalid);
    assertThat(
            hostsFileParser
                .getAddressForHost(Name.fromConstantString("localhost."), Type.A)
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(InetAddress.getByAddress("localhost", localhostBytes));
    byte[] ipv6Localhost = new byte[16];
    ipv6Localhost[15] = 1;
    assertThat(
            hostsFileParser
                .getAddressForHost(Name.fromConstantString("localhost."), Type.AAAA)
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(InetAddress.getByAddress("localhost", ipv6Localhost));
  }

  @Test
  void testDuplicateItemReturnsFirst() throws IOException {
    HostsFileParser hostsFileParser = new HostsFileParser(hostsFileInvalid);
    assertThat(
            hostsFileParser
                .getAddressForHost(Name.fromConstantString("example.com."), Type.A)
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(InetAddress.getByAddress("example.com", new byte[] {127, 0, 0, 5}));

    // lookup a second time to validate the cache entry
    assertThat(
            hostsFileParser
                .getAddressForHost(Name.fromConstantString("example.com."), Type.A)
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(InetAddress.getByAddress("example.com", new byte[] {127, 0, 0, 5}));
  }

  @Test
  void testDuplicateItemReturnsFirstOnLargeFile() throws IOException {
    Path generatedLargeFile = tempDir.resolve("testDuplicateItemReturnsFirstOnLargeFile");
    try (BufferedWriter w = Files.newBufferedWriter(generatedLargeFile)) {
      for (int i = 1; i < 1024; i++) {
        w.append("127.0.0.").append(String.valueOf(i)).append(" localhost");
        w.newLine();
      }
    }
    HostsFileParser hostsFileParser = new HostsFileParser(generatedLargeFile);
    assertThat(
            hostsFileParser
                .getAddressForHost(Name.fromConstantString("localhost."), Type.A)
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1}));
  }

  @Test
  void testReverseLookupNullArgument() {
    HostsFileParser hostsFileParser = new HostsFileParser(hostsFileWindows);
    assertThatExceptionOfType(NullPointerException.class)
        .isThrownBy(() -> hostsFileParser.getNameForReverseLookup(null));
  }

  @Test
  void testReverseLookup() throws IOException {
    HostsFileParser hostsFileParser = new HostsFileParser(hostsFileWindows);
    assertThat(
            hostsFileParser
                .getNameForReverseLookup(ReverseMap.fromAddress(localhostBytes))
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(kubernetesName);
  }

  @Test
  void testReverseLookupNotFound() throws IOException {
    HostsFileParser hostsFileParser = new HostsFileParser(hostsFileWindows);
    assertThat(
            hostsFileParser.getNameForReverseLookup(
                ReverseMap.fromAddress(new byte[] {8, 8, 8, 8})))
        .isEmpty();
  }

  @Test
  void testReverseLookupReturnsFirstName() throws IOException {
    // hosts_example maps 192.168.10.96 to host.docker.internal and gateway.docker.internal
    HostsFileParser hostsFileParser = new HostsFileParser(hostsFileWindows);
    assertThat(
            hostsFileParser
                .getNameForReverseLookup(
                    ReverseMap.fromAddress(new byte[] {(byte) 192, (byte) 168, 10, 96}))
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(Name.fromConstantString("host.docker.internal."));
  }

  @Test
  void testBigFileReverseLookup() throws IOException {
    HostsFileParser hostsFileParser = generateLargeHostsFile("testBigFileReverseLookup");
    assertThat(
            hostsFileParser
                .getNameForReverseLookup(ReverseMap.fromAddress(new byte[] {127, 0, 0, 10}))
                .orElseThrow(() -> new IllegalStateException("Host entry not found")))
        .isEqualTo(Name.fromConstantString("localhost-10."));
  }

  @Test
  void testBigFileReverseNotFound() throws IOException {
    HostsFileParser hostsFileParser = generateLargeHostsFile("testBigFileReverseNotFound");
    assertThat(
            hostsFileParser.getNameForReverseLookup(
                ReverseMap.fromAddress(new byte[] {127, 1, 1, 1})))
        .isEmpty();
  }
}

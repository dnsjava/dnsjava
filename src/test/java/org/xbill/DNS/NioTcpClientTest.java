// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.fail;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.xbill.DNS.NioClient.SELECTOR_TIMEOUT_PROPERTY;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketOption;
import java.net.SocketTimeoutException;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.Pipe;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.time.Duration;
import java.util.ArrayList;
import java.util.ConcurrentModificationException;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import lombok.extern.slf4j.Slf4j;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.opentest4j.AssertionFailedError;
import org.xbill.DNS.utils.base16;

@Slf4j
@Tag("slow")
class NioTcpClientTest {
  @Test
  void testCloseWithoutStart() {
    assertDoesNotThrow(NioClient::close);
  }

  @ParameterizedTest
  @ValueSource(ints = {0, 1001})
  void testSelectorTimeoutLimits(int timeout) {
    System.setProperty(SELECTOR_TIMEOUT_PROPERTY, Integer.toString(timeout));
    try {
      assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(NioClient::runSelector);
    } finally {
      System.clearProperty(SELECTOR_TIMEOUT_PROPERTY);
    }
  }

  /**
   * Verifies that NioClient.processReadyKeys() does not throw a ConcurrentModificationException
   * when channels are registered with the selector while processReadyKeys() is iterating over
   * selector.selectedKeys(). This simulates concurrent modifications that can occur under high
   * load.
   *
   * <p>The test starts the selector thread, registers an initial key, and then rapidly registers
   * new channels from another thread while making them ready. It fails if a
   * ConcurrentModificationException is observed during the process.
   *
   * <p>Since this involves concurrency timing, the test may be flaky and not fail consistently,
   * even if the underlying issue exists.
   */
  @Test
  void testProcessReadyKeysShouldNotThrowConcurrentModificationException() throws Exception {
    // Speed up selector loop
    System.setProperty(SELECTOR_TIMEOUT_PROPERTY, "10");

    try {
      // Start selector thread
      Selector selector = NioClient.selector();

      // Add initial key to ensure selectedKeys isn't empty
      Pipe initialPipe = Pipe.open();
      initialPipe.source().configureBlocking(false);
      SelectionKey key = initialPipe.source().register(selector, SelectionKey.OP_READ);
      key.attach(
          (NioClient.KeyProcessor)
              readyKey -> {
                try {
                  // Slow down processing
                  Thread.sleep(10);
                } catch (InterruptedException ignored) {
                  // ignore
                }
              });

      // Watch for unexpected exceptions
      AtomicReference<Throwable> sawCME = new AtomicReference<>(null);
      Field selectorThreadField = NioClient.class.getDeclaredField("selectorThread");
      selectorThreadField.setAccessible(true);
      ((Thread) selectorThreadField.get(null))
          .setUncaughtExceptionHandler(
              (t, e) -> {
                if (e instanceof ConcurrentModificationException) {
                  // Violation of expected behavior
                  sawCME.set(e);
                }
              });

      List<Pipe> allPipes = new ArrayList<>();
      Queue<Pipe> registrationQueue = new ConcurrentLinkedQueue<>();
      NioClient.setRegistrationsTask(
          sel -> {
            Pipe pipe = registrationQueue.poll();
            if (pipe != null) {
              try {
                SelectionKey sk = pipe.source().register(sel, SelectionKey.OP_READ);
                sk.attach(
                    (NioClient.KeyProcessor)
                        readyKey -> {
                          try {
                            Thread.sleep(10);
                          } catch (InterruptedException ignored) {
                            // ignore
                          }
                        });
              } catch (ClosedChannelException e) {
                throw new RuntimeException(e);
              }
            }
          },
          true);

      // Thread that registers new channels and makes some ready
      Thread t1 =
          new Thread(
              () -> {
                try {
                  for (int i = 0; i < 100; i++) {
                    Pipe pipe = Pipe.open();
                    pipe.source().configureBlocking(false);
                    registrationQueue.add(pipe);
                    allPipes.add(pipe);

                    // Make the channel ready to trigger selectedKeys modification
                    if (i % 2 == 0) {
                      pipe.sink().write(ByteBuffer.wrap("x".getBytes()));
                    }

                    // Help trigger overlap
                    Thread.sleep(2);
                  }
                } catch (Exception ignored) {
                  // ignore
                }
              });

      // Thread that makes the remaining registrations ready
      Thread t2 =
          new Thread(
              () -> {
                try {
                  for (int i = 0; i < 100; i++) {
                    // Make the channel ready to trigger selectedKeys modification
                    if (i % 2 != 0) {
                      allPipes.get(i).sink().write(ByteBuffer.wrap("x".getBytes()));
                    }

                    // Help trigger overlap
                    Thread.sleep(2);
                  }
                } catch (Exception ignored) {
                  // ignore
                }
              });

      t1.start();
      t2.start();
      t1.join(5000);
      t2.join(5000);
      NioClient.close();

      // Assume correctness: fail if any exception was observed
      assertThat(sawCME.get()).isNull();
    } finally {
      System.clearProperty(SELECTOR_TIMEOUT_PROPERTY);
    }
  }

  @Test
  void testResponseStream() throws InterruptedException, IOException {
    try {
      // start the selector thread early
      NioClient.selector();
      NioTcpClient nioTcpClient = new NioTcpClient();

      Record qr = Record.newRecord(Name.fromConstantString("example.com."), Type.A, DClass.IN);
      Message[] q = new Message[30];
      for (int i = 0; i < q.length; i++) {
        q[i] = Message.newQuery(qr);
        // This is not actually valid data, but it increases the payload sufficiently to fill the
        // send buffer, forcing NioTcpClient.Transaction#send into the retry
        // see https://github.com/dnsjava/dnsjava/issues/357
        for (int j = 0; j < 2048; j++) {
          q[i].addRecord(
              new AAAARecord(
                  Name.fromConstantString("example.com."), DClass.IN, 3600, new byte[16]),
              Section.AUTHORITY);
        }
      }

      CountDownLatch cdlServerThreadStart = new CountDownLatch(1);
      CountDownLatch cdlServerThreadEnd = new CountDownLatch(1);
      CountDownLatch cdlQueryRepliesReceived = new CountDownLatch(q.length);
      List<Throwable> exceptions = new ArrayList<>();
      try (ServerSocket ss = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
        ss.setReceiveBufferSize(16);
        ss.setSoTimeout(15000);
        Thread server =
            new Thread(
                () -> {
                  try {
                    cdlServerThreadStart.countDown();
                    Socket s = ss.accept();
                    for (int i = 0; i < q.length; i++) {
                      log.debug("Waiting for reply #{}, id={}", i, q[i].getHeader().getID());
                      try {
                        InputStream is = s.getInputStream();
                        byte[] lengthData = new byte[2];
                        int readLength = is.read(lengthData);
                        assertThat(readLength).isEqualTo(2);
                        byte[] messageData =
                            new byte[((lengthData[0] & 0xff) << 8) + (lengthData[1] & 0xff)];
                        log.debug("Expecting message length={}", messageData.length);
                        int totalReadMessageLength = 0;
                        while (totalReadMessageLength < messageData.length) {
                          int readMessageLength =
                              is.read(
                                  messageData,
                                  totalReadMessageLength,
                                  messageData.length - totalReadMessageLength);
                          log.debug(
                              "Received {} of {} bytes",
                              totalReadMessageLength,
                              messageData.length);
                          totalReadMessageLength += readMessageLength;
                        }

                        assertThat(totalReadMessageLength).isEqualTo(messageData.length);
                        log.debug(
                            "Receive for #{}, id={} complete, parsing message",
                            i,
                            q[i].getHeader().getID());
                        Message serverReceivedMessage = new Message(messageData);

                        Message answer = new Message();
                        answer.getHeader().setRcode(Rcode.NOERROR);
                        answer.getHeader().setID(serverReceivedMessage.getHeader().getID());
                        answer.addRecord(serverReceivedMessage.getQuestion(), Section.QUESTION);
                        answer.addRecord(
                            new ARecord(
                                Name.fromConstantString("example.com."),
                                DClass.IN,
                                900,
                                InetAddress.getLoopbackAddress()),
                            Section.ANSWER);
                        byte[] answerData = answer.toWire();
                        ByteBuffer answerBuffer = ByteBuffer.allocate(answerData.length + 2);
                        answerBuffer.put((byte) (answerData.length >>> 8));
                        answerBuffer.put((byte) (answerData.length & 0xFF));
                        answerBuffer.put(answerData);
                        s.getOutputStream().write(answerBuffer.array());

                      } catch (IOException e) {
                        log.warn("Writing message to client failed", e);
                        exceptions.add(e);
                      }
                    }
                  } catch (IOException e) {
                    log.warn("Server failed", e);
                    exceptions.add(e);
                  }

                  cdlServerThreadEnd.countDown();
                });
        server.setDaemon(true);
        server.start();

        if (!cdlServerThreadStart.await(15, TimeUnit.SECONDS)) {
          fail("timed out waiting for server thread to start");
        }

        for (int j = 0; j < q.length; j++) {
          int jj = j;
          nioTcpClient
              .sendAndReceiveTcp(
                  null,
                  (InetSocketAddress) ss.getLocalSocketAddress(),
                  q[j],
                  q[j].toWire(),
                  Duration.ofSeconds(15))
              .whenComplete(
                  (d, e1) -> {
                    if (e1 == null) {
                      try {
                        assertThat(new Message(d).getHeader().getID())
                            .isEqualTo(q[jj].getHeader().getID());
                      } catch (IOException | AssertionFailedError e2) {
                        exceptions.add(e2);
                      }
                    } else {
                      log.warn("sendrcv failed", e1);
                      exceptions.add(e1);
                    }
                    cdlQueryRepliesReceived.countDown();
                  });
        }

        if (!cdlQueryRepliesReceived.await(15, TimeUnit.SECONDS)) {
          fail("timed out waiting for answers in client");
        }

        if (!cdlServerThreadEnd.await(15, TimeUnit.SECONDS)) {
          fail("timeout waiting for server to stop");
        }
      }

      for (Throwable t : exceptions) {
        log.error("Failure during test run", t);
      }
      assertThat(exceptions).as("Test had exceptions in async code").isEmpty();
    } finally {
      NioClient.close();
    }
  }

  /**
   * Verifies that a failed write does not kill the shared selector thread. The server never reads
   * and resets the connection while the client still has partially written transactions queued: the
   * resulting write failure in ChannelState#processWrite must fail the pending transactions and
   * must not escape with a CancelledKeyException, neither from setting interestOps on the canceled
   * key in processWrite nor from the isReadable check on it in processReadyKey.
   */
  @Test
  void testWriteFailureDoesNotKillSelectorThread() throws Exception {
    try {
      // start the selector thread early
      NioClient.selector();
      NioTcpClient nioTcpClient = new NioTcpClient();

      // Watch the selector thread for escaping exceptions, without this they are only
      // visible as a silently died thread
      AtomicReference<Throwable> uncaughtException = new AtomicReference<>(null);
      Field selectorThreadField = NioClient.class.getDeclaredField("selectorThread");
      selectorThreadField.setAccessible(true);
      Thread selectorThread = (Thread) selectorThreadField.get(null);
      selectorThread.setUncaughtExceptionHandler((t, e) -> uncaughtException.set(e));

      // Large queries so that the client's socket send buffer fills up and transactions stay
      // queued in processWrite, waiting for OP_WRITE (same trick as in testResponseStream)
      Record qr = Record.newRecord(Name.fromConstantString("example.com."), Type.A, DClass.IN);
      Message[] q = new Message[10];
      for (int i = 0; i < q.length; i++) {
        q[i] = Message.newQuery(qr);
        for (int j = 0; j < 2048; j++) {
          q[i].addRecord(
              new AAAARecord(
                  Name.fromConstantString("example.com."), DClass.IN, 3600, new byte[16]),
              Section.AUTHORITY);
        }
      }

      CountDownLatch cdlQueriesSubmitted = new CountDownLatch(1);
      CountDownLatch cdlQueriesFailed = new CountDownLatch(q.length);
      List<Throwable> exceptions = new ArrayList<>();
      try (ServerSocket ss = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
        ss.setReceiveBufferSize(16);
        ss.setSoTimeout(15000);
        Thread server =
            new Thread(
                () -> {
                  try {
                    Socket s = ss.accept();
                    // Never read; wait until the client has queued all transactions and
                    // filled its send buffer, then reset the connection so that the next
                    // write fails
                    if (!cdlQueriesSubmitted.await(15, TimeUnit.SECONDS)) {
                      exceptions.add(
                          new AssertionError("timed out waiting for queries to be submitted"));
                    }
                    Thread.sleep(500);
                    s.setSoLinger(true, 0);
                    s.close();
                  } catch (IOException | InterruptedException e) {
                    exceptions.add(e);
                  }
                });
        server.setDaemon(true);
        server.start();

        for (Message query : q) {
          nioTcpClient
              .sendAndReceiveTcp(
                  null,
                  (InetSocketAddress) ss.getLocalSocketAddress(),
                  query,
                  query.toWire(),
                  Duration.ofSeconds(15))
              .whenComplete(
                  (d, e) -> {
                    if (e == null) {
                      exceptions.add(new AssertionError("Got an answer but expected a failure"));
                    }
                    cdlQueriesFailed.countDown();
                  });
        }
        cdlQueriesSubmitted.countDown();

        // With the write failure unhandled, the selector thread dies: the pending
        // transactions then never complete (their timeouts run on that thread) and this
        // times out
        if (!cdlQueriesFailed.await(15, TimeUnit.SECONDS)) {
          fail("timed out waiting for the transactions to fail");
        }
      }

      // The transactions fail (from handleChannelException) just before the selector thread
      // would die from an escaping exception, so give the thread a grace period to prove it
      // survived rather than immediately checking a possibly-still-unset uncaughtException
      selectorThread.join(500);
      assertThat(selectorThread.isAlive()).isTrue();
      assertThat(uncaughtException.get()).isNull();
      for (Throwable t : exceptions) {
        log.error("Failure during test run", t);
      }
      assertThat(exceptions).as("Test had exceptions in async code").isEmpty();
    } finally {
      NioClient.close();
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"000101", "0000", "0002", "000201"})
  void testTooShortResponseStream(String base16ResponseBytes)
      throws InterruptedException, IOException {
    byte[] responseBytes = base16.fromString(base16ResponseBytes);
    try {
      // start the selector thread early
      NioClient.selector();
      NioTcpClient nioTcpClient = new NioTcpClient();

      Record qr = Record.newRecord(Name.fromConstantString("example.com."), Type.A, DClass.IN);
      Message q = Message.newQuery(qr);
      CountDownLatch cdlServerThreadStart = new CountDownLatch(1);
      CountDownLatch cdlServerThreadEnd = new CountDownLatch(1);
      CountDownLatch cdlWaitForResult = new CountDownLatch(1);
      List<Throwable> exceptions = new ArrayList<>();
      try (ServerSocket ss = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
        ss.setSoTimeout(15000);
        Thread server =
            new Thread(
                () -> {
                  try {
                    cdlServerThreadStart.countDown();
                    Socket s = ss.accept();
                    assertThatCode(
                            () -> {
                              InputStream is = s.getInputStream();
                              byte[] lengthData = new byte[2];
                              int readLength = is.read(lengthData);
                              assertThat(readLength).isEqualTo(2);
                              byte[] messageData =
                                  new byte[((lengthData[0] & 0xff) << 8) + (lengthData[1] & 0xff)];
                              int totalReadMessageLength = 0;
                              while (totalReadMessageLength < messageData.length) {
                                int readMessageLength =
                                    is.read(
                                        messageData,
                                        totalReadMessageLength,
                                        messageData.length - totalReadMessageLength);
                                totalReadMessageLength += readMessageLength;
                              }
                              assertThat(totalReadMessageLength).isEqualTo(messageData.length);

                              // Send an invalid response, too short to contain an ID
                              OutputStream os = s.getOutputStream();
                              os.write(responseBytes);
                              os.flush();
                            })
                        .withFailMessage("")
                        .doesNotThrowAnyException();
                  } catch (SocketTimeoutException ste) {
                    log.warn("Timeout waiting for a client connection", ste);
                    exceptions.add(ste);
                  } catch (IOException e) {
                    log.warn("Server failed", e);
                    exceptions.add(e);
                  }

                  cdlServerThreadEnd.countDown();
                });
        server.setDaemon(true);
        server.start();

        if (!cdlServerThreadStart.await(15, TimeUnit.SECONDS)) {
          fail("timed out waiting for server thread to start");
        }

        nioTcpClient
            .sendAndReceiveTcp(
                null,
                (InetSocketAddress) ss.getLocalSocketAddress(),
                q,
                q.toWire(),
                Duration.ofSeconds(1))
            .whenComplete(
                (r, e) -> {
                  cdlWaitForResult.countDown();
                  if (e == null) {
                    exceptions.add(new AssertionError("Got an answer but expected timeout"));
                  }
                });

        if (!cdlWaitForResult.await(15, TimeUnit.SECONDS)) {
          fail("Timeout");
        }

        if (!cdlServerThreadEnd.await(15, TimeUnit.SECONDS)) {
          fail("timeout waiting for server to stop");
        }
      }

      for (Throwable t : exceptions) {
        log.error("Failure during test run", t);
      }
      assertThat(exceptions).as("Test had exceptions in async code").isEmpty();
    } finally {
      NioClient.close();
    }
  }

  private static void clearKeepAliveProperties() {
    System.clearProperty(NioTcpClient.KEEPALIVE_PROPERTY);
    System.clearProperty(NioTcpClient.KEEPIDLE_PROPERTY);
    System.clearProperty(NioTcpClient.KEEPINTERVAL_PROPERTY);
    System.clearProperty(NioTcpClient.KEEPCOUNT_PROPERTY);
  }

  @SuppressWarnings("unchecked")
  private static Integer getExtendedKeepAliveOption(SocketChannel channel, String fieldName)
      throws Exception {
    SocketOption<Integer> option;
    try {
      option =
          (SocketOption<Integer>)
              Class.forName("jdk.net.ExtendedSocketOptions").getField(fieldName).get(null);
    } catch (ReflectiveOperationException e) {
      // ExtendedSocketOptions requires Java 11+, nothing to assert on older runtimes
      return null;
    }
    try {
      return channel.getOption(option);
    } catch (UnsupportedOperationException e) {
      // Option not supported on this platform, applyKeepAliveOptions degrades gracefully
      return null;
    }
  }

  private static void assertExtendedKeepAliveOption(
      SocketChannel channel, String fieldName, Integer expected) throws Exception {
    Integer actual = getExtendedKeepAliveOption(channel, fieldName);
    if (actual != null) {
      assertThat(actual).as(fieldName).isEqualTo(expected);
    }
  }

  @Test
  void testKeepAliveUnsetKeepsSystemDefaults() throws Exception {
    clearKeepAliveProperties();
    try (SocketChannel channel = SocketChannel.open()) {
      Boolean keepAliveBefore = channel.getOption(StandardSocketOptions.SO_KEEPALIVE);
      Integer keepIdleBefore = getExtendedKeepAliveOption(channel, "TCP_KEEPIDLE");
      Integer keepIntervalBefore = getExtendedKeepAliveOption(channel, "TCP_KEEPINTERVAL");
      Integer keepCountBefore = getExtendedKeepAliveOption(channel, "TCP_KEEPCOUNT");
      NioTcpClient.applyKeepAliveOptions(channel);
      assertThat(channel.getOption(StandardSocketOptions.SO_KEEPALIVE)).isEqualTo(keepAliveBefore);
      assertExtendedKeepAliveOption(channel, "TCP_KEEPIDLE", keepIdleBefore);
      assertExtendedKeepAliveOption(channel, "TCP_KEEPINTERVAL", keepIntervalBefore);
      assertExtendedKeepAliveOption(channel, "TCP_KEEPCOUNT", keepCountBefore);
    } finally {
      clearKeepAliveProperties();
    }
  }

  @Test
  void testKeepAliveEnabledExplicitly() throws Exception {
    clearKeepAliveProperties();
    System.setProperty(NioTcpClient.KEEPALIVE_PROPERTY, "true");
    try (SocketChannel channel = SocketChannel.open()) {
      NioTcpClient.applyKeepAliveOptions(channel);
      assertThat(channel.getOption(StandardSocketOptions.SO_KEEPALIVE)).isTrue();
    } finally {
      clearKeepAliveProperties();
    }
  }

  @Test
  void testKeepAliveDisabled() throws Exception {
    clearKeepAliveProperties();
    System.setProperty(NioTcpClient.KEEPALIVE_PROPERTY, "false");
    System.setProperty(NioTcpClient.KEEPIDLE_PROPERTY, "60");
    try (SocketChannel channel = SocketChannel.open()) {
      Integer keepIdleBefore = getExtendedKeepAliveOption(channel, "TCP_KEEPIDLE");
      NioTcpClient.applyKeepAliveOptions(channel);
      assertThat(channel.getOption(StandardSocketOptions.SO_KEEPALIVE)).isFalse();
      // Timing options are not applied when keepalive is explicitly disabled
      assertExtendedKeepAliveOption(channel, "TCP_KEEPIDLE", keepIdleBefore);
    } finally {
      clearKeepAliveProperties();
    }
  }

  @Test
  void testKeepAliveCustomValues() throws Exception {
    clearKeepAliveProperties();
    System.setProperty(NioTcpClient.KEEPIDLE_PROPERTY, "60");
    System.setProperty(NioTcpClient.KEEPINTERVAL_PROPERTY, "10");
    System.setProperty(NioTcpClient.KEEPCOUNT_PROPERTY, "3");
    try (SocketChannel channel = SocketChannel.open()) {
      Boolean keepAliveBefore = channel.getOption(StandardSocketOptions.SO_KEEPALIVE);
      NioTcpClient.applyKeepAliveOptions(channel);
      // keepalive itself was not set, so SO_KEEPALIVE keeps its system default
      assertThat(channel.getOption(StandardSocketOptions.SO_KEEPALIVE)).isEqualTo(keepAliveBefore);
      assertExtendedKeepAliveOption(channel, "TCP_KEEPIDLE", 60);
      assertExtendedKeepAliveOption(channel, "TCP_KEEPINTERVAL", 10);
      assertExtendedKeepAliveOption(channel, "TCP_KEEPCOUNT", 3);
    } finally {
      clearKeepAliveProperties();
    }
  }

  @Test
  void testKeepAliveInvalidValueLeavesSystemDefault() throws Exception {
    clearKeepAliveProperties();
    System.setProperty(NioTcpClient.KEEPIDLE_PROPERTY, "not-a-number");
    try (SocketChannel channel = SocketChannel.open()) {
      Boolean keepAliveBefore = channel.getOption(StandardSocketOptions.SO_KEEPALIVE);
      Integer keepIdleBefore = getExtendedKeepAliveOption(channel, "TCP_KEEPIDLE");
      assertThatCode(() -> NioTcpClient.applyKeepAliveOptions(channel)).doesNotThrowAnyException();
      assertThat(channel.getOption(StandardSocketOptions.SO_KEEPALIVE)).isEqualTo(keepAliveBefore);
      assertExtendedKeepAliveOption(channel, "TCP_KEEPIDLE", keepIdleBefore);
    } finally {
      clearKeepAliveProperties();
    }
  }
}

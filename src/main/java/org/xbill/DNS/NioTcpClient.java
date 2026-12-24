// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketOption;
import java.net.SocketTimeoutException;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.time.Duration;
import java.util.Iterator;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import lombok.EqualsAndHashCode;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.xbill.DNS.io.TcpIoClient;

@Slf4j
final class NioTcpClient extends NioClient implements TcpIoClient {
  static final String KEEPALIVE_PROPERTY = "dnsjava.tcp.keepalive";
  static final String KEEPIDLE_PROPERTY = "dnsjava.tcp.keepidle";
  static final String KEEPINTERVAL_PROPERTY = "dnsjava.tcp.keepinterval";
  static final String KEEPCOUNT_PROPERTY = "dnsjava.tcp.keepcount";

  private final Queue<ChannelState> registrationQueue = new ConcurrentLinkedQueue<>();
  private final Map<ChannelKey, ChannelState> channelMap = new ConcurrentHashMap<>();

  NioTcpClient() {
    setRegistrationsTask(this::processPendingRegistrations, true);
    setTimeoutTask(this::checkTransactionTimeouts, true);
    setCloseTask(this::closeTcp, true);
  }

  private void processPendingRegistrations(Selector selector) {
    while (!registrationQueue.isEmpty()) {
      ChannelState state = registrationQueue.poll();
      if (state == null) {
        continue;
      }

      try {
        if (!state.channel.isConnected()) {
          state.channel.register(selector, SelectionKey.OP_CONNECT, state);
        } else {
          state.channel.keyFor(selector).interestOps(SelectionKey.OP_WRITE);
        }
      } catch (IOException e) {
        state.handleChannelException(e);
      }
    }
  }

  private void checkTransactionTimeouts() {
    for (ChannelState state : channelMap.values()) {
      for (Iterator<Transaction> it = state.pendingTransactions.iterator(); it.hasNext(); ) {
        Transaction t = it.next();
        if (t.endTime - System.nanoTime() < 0) {
          t.f.completeExceptionally(new SocketTimeoutException("Query timed out"));
          it.remove();
        }
      }
    }
  }

  private void closeTcp() {
    registrationQueue.clear();
    EOFException closing = new EOFException("Client is closing");
    for (ChannelState state : channelMap.values()) {
      state.handleTransactionException(closing);
      state.handleChannelException(closing);
    }
    channelMap.clear();
  }

  @RequiredArgsConstructor
  private static final class Transaction {
    private final Message query;
    private final byte[] queryData;
    private final long endTime;
    private final SocketChannel channel;
    private final CompletableFuture<byte[]> f;
    private ByteBuffer queryDataBuffer;
    long bytesWrittenTotal = 0;

    boolean send() throws IOException {
      // send can be invoked multiple times if the entire buffer couldn't be written at once
      if (bytesWrittenTotal == queryData.length + 2) {
        return true;
      }

      if (queryDataBuffer == null) {
        // combine length+message to avoid multiple TCP packets
        // https://datatracker.ietf.org/doc/html/rfc7766#section-8
        queryDataBuffer = ByteBuffer.allocate(queryData.length + 2);
        queryDataBuffer.put((byte) (queryData.length >>> 8));
        queryDataBuffer.put((byte) (queryData.length & 0xFF));
        queryDataBuffer.put(queryData);
        queryDataBuffer.flip();
      }

      verboseLog(
          "TCP write: transaction id=" + query.getHeader().getID(),
          channel.socket().getLocalSocketAddress(),
          channel.socket().getRemoteSocketAddress(),
          queryDataBuffer);

      while (queryDataBuffer.hasRemaining()) {
        long bytesWritten = channel.write(queryDataBuffer);
        bytesWrittenTotal += bytesWritten;
        if (bytesWritten == 0) {
          log.debug(
              "Insufficient room for the data in the underlying output buffer for transaction {}, retrying",
              query.getHeader().getID());
          return false;
        } else if (bytesWrittenTotal < queryData.length) {
          log.debug(
              "Wrote {} of {} bytes data for transaction {}",
              bytesWrittenTotal,
              queryData.length,
              query.getHeader().getID());
        }
      }

      log.debug(
          "Send for transaction {} is complete, wrote {} bytes",
          query.getHeader().getID(),
          bytesWrittenTotal);
      return true;
    }
  }

  @RequiredArgsConstructor
  private class ChannelState implements KeyProcessor {
    private final SocketChannel channel;
    final Queue<Transaction> pendingTransactions = new ConcurrentLinkedQueue<>();
    ByteBuffer responseLengthData = ByteBuffer.allocate(2);
    ByteBuffer responseData = ByteBuffer.allocate(Message.MAXLENGTH);
    int readState = 0;

    @Override
    public void processReadyKey(SelectionKey key) {
      if (key.isValid()) {
        if (key.isConnectable()) {
          processConnect(key);
        } else {
          if (key.isWritable()) {
            processWrite(key);
          }
          // processWrite may have canceled the key on a write failure; isReadable would
          // then throw a CancelledKeyException and kill the selector thread
          if (key.isValid() && key.isReadable()) {
            processRead(key);
          }
        }
      } else {
        handleTransactionException(new EOFException("Invalid key"));
      }
    }

    void handleTransactionException(IOException e) {
      for (Iterator<Transaction> it = pendingTransactions.iterator(); it.hasNext(); ) {
        Transaction t = it.next();
        t.f.completeExceptionally(e);
        it.remove();
      }
    }

    private void handleChannelException(IOException e) {
      handleTransactionException(e);
      for (Map.Entry<ChannelKey, ChannelState> entry : channelMap.entrySet()) {
        if (entry.getValue() == this) {
          channelMap.remove(entry.getKey());
          try {
            channel.close();
          } catch (IOException ex) {
            log.warn(
                "Failed to close channel l={}/r={}",
                entry.getKey().local,
                entry.getKey().remote,
                ex);
          }
          return;
        }
      }
    }

    private void processConnect(SelectionKey key) {
      try {
        channel.finishConnect();
        key.interestOps(SelectionKey.OP_WRITE);
      } catch (IOException e) {
        handleChannelException(e);
        key.cancel();
      }
    }

    private void processRead(SelectionKey key) {
      try {
        if (readState == 0) {
          int read = channel.read(responseLengthData);
          if (read < 0) {
            handleChannelException(new EOFException());
            key.cancel();
            return;
          }

          if (responseLengthData.position() == 2) {
            int length =
                ((responseLengthData.get(0) & 0xFF) << 8) + (responseLengthData.get(1) & 0xFF);
            responseLengthData.flip();
            responseData.limit(length);
            readState = 1;
          }
        }

        int read = channel.read(responseData);
        if (read < 0) {
          handleChannelException(new EOFException());
          key.cancel();
          return;
        } else if (responseData.hasRemaining()) {
          return;
        }
      } catch (IOException e) {
        handleChannelException(e);
        key.cancel();
        return;
      }

      readState = 0;
      responseData.flip();
      byte[] data = new byte[responseData.limit()];
      System.arraycopy(
          responseData.array(), responseData.arrayOffset(), data, 0, responseData.limit());

      // The message was shorter than the minimum length to find the transaction, abort
      if (data.length < 2) {
        verboseLog(
            "TCP read: response too short for a valid reply, discarding",
            channel.socket().getLocalSocketAddress(),
            channel.socket().getRemoteSocketAddress(),
            data);
        return;
      }

      int id = ((data[0] & 0xFF) << 8) + (data[1] & 0xFF);
      verboseLog(
          "TCP read: transaction id=" + id,
          channel.socket().getLocalSocketAddress(),
          channel.socket().getRemoteSocketAddress(),
          data);

      for (Iterator<Transaction> it = pendingTransactions.iterator(); it.hasNext(); ) {
        Transaction t = it.next();
        int qid = t.query.getHeader().getID();
        if (id == qid) {
          t.f.complete(data);
          it.remove();
          return;
        }
      }

      log.warn("Transaction for answer to id {} not found", id);
    }

    private void processWrite(SelectionKey key) {
      for (Transaction t : pendingTransactions) {
        try {
          if (!t.send()) {
            // Write was incomplete because the output buffer was full. Wait until the selector
            // tells us that we can write again
            key.interestOps(SelectionKey.OP_WRITE);
            return;
          }
        } catch (IOException e) {
          // A failed write leaves the TCP stream in an undefined state for all transactions
          // multiplexed on this channel, fail them and close the channel. Return without
          // touching interestOps, on the now canceled key it would throw
          // CancelledKeyException and kill the selector thread.
          handleChannelException(e);
          key.cancel();
          return;
        }
      }

      key.interestOps(SelectionKey.OP_READ);
    }
  }

  @RequiredArgsConstructor
  @EqualsAndHashCode
  private static class ChannelKey {
    final InetSocketAddress local;
    final InetSocketAddress remote;
  }

  @Override
  public CompletableFuture<byte[]> sendAndReceiveTcp(
      InetSocketAddress local,
      InetSocketAddress remote,
      Message query,
      byte[] data,
      Duration timeout) {
    CompletableFuture<byte[]> f = new CompletableFuture<>();
    try {
      final Selector selector = selector();
      long endTime = System.nanoTime() + timeout.toNanos();
      ChannelState channel =
          channelMap.computeIfAbsent(
              new ChannelKey(local, remote),
              key -> {
                log.debug("Opening async channel for l={}/r={}", local, remote);
                SocketChannel c = null;
                try {
                  c = SocketChannel.open();
                  applyKeepAliveOptions(c);
                  c.configureBlocking(false);
                  if (local != null) {
                    c.bind(local);
                  }

                  c.connect(remote);
                  return new ChannelState(c);
                } catch (IOException e) {
                  if (c != null) {
                    try {
                      c.close();
                    } catch (IOException ee) {
                      // ignore
                    }
                  }
                  f.completeExceptionally(e);
                  return null;
                }
              });
      if (channel != null) {
        if (log.isTraceEnabled()) {
          Record question = query.getQuestion();
          if (question == null) {
            log.trace("Creating transaction for id {}", query.getHeader().getID());
          } else {
            log.trace(
                "Creating transaction for id {} ({}/{})",
                query.getHeader().getID(),
                question.getName(),
                Type.string(question.getType()));
          }
        }

        Transaction t = new Transaction(query, data, endTime, channel.channel, f);
        channel.pendingTransactions.add(t);
        registrationQueue.add(channel);
        selector.wakeup();
      }
    } catch (IOException e) {
      f.completeExceptionally(e);
    }

    return f;
  }

  /**
   * Applies the TCP keepalive configuration to a newly created channel. Keepalive prevents a
   * firewall or other network device from silently dropping an idle pooled connection, which would
   * make later queries reusing it fail.
   *
   * <p>The following system properties are honored. A property that is not set leaves the
   * corresponding socket option at its system default; only explicitly configured values are
   * applied:
   *
   * <dl>
   *   <dt>{@code dnsjava.tcp.keepalive}
   *   <dd>Enable or disable {@code SO_KEEPALIVE}.
   *   <dt>{@code dnsjava.tcp.keepidle}
   *   <dd>Idle time in seconds before the first keepalive probe ({@code TCP_KEEPIDLE}).
   *   <dt>{@code dnsjava.tcp.keepinterval}
   *   <dd>Interval in seconds between keepalive probes ({@code TCP_KEEPINTERVAL}).
   *   <dt>{@code dnsjava.tcp.keepcount}
   *   <dd>Number of unacknowledged probes before the connection is dropped ({@code TCP_KEEPCOUNT}).
   * </dl>
   *
   * <p>The timing options are not applied when {@code dnsjava.tcp.keepalive} is explicitly set to
   * {@code false}. They are {@code jdk.net.ExtendedSocketOptions} (Java 11+) and are set
   * reflectively so that this class keeps working on Java 8; on older runtimes or platforms without
   * support for an option, that option is silently skipped. A failure to apply any of these options
   * never fails the connection itself.
   */
  static void applyKeepAliveOptions(SocketChannel channel) {
    String keepAlive = System.getProperty(KEEPALIVE_PROPERTY);
    if (keepAlive != null) {
      boolean enabled = Boolean.parseBoolean(keepAlive);
      try {
        channel.setOption(StandardSocketOptions.SO_KEEPALIVE, enabled);
      } catch (IOException | UnsupportedOperationException e) {
        log.warn("Could not set SO_KEEPALIVE={} on TCP channel", enabled, e);
        return;
      }
      if (!enabled) {
        return;
      }
    }
    setExtendedKeepAliveOption(channel, "TCP_KEEPIDLE", KEEPIDLE_PROPERTY);
    setExtendedKeepAliveOption(channel, "TCP_KEEPINTERVAL", KEEPINTERVAL_PROPERTY);
    setExtendedKeepAliveOption(channel, "TCP_KEEPCOUNT", KEEPCOUNT_PROPERTY);
  }

  private static void setExtendedKeepAliveOption(
      SocketChannel channel, String optionField, String property) {
    String configured = System.getProperty(property);
    if (configured == null) {
      return;
    }
    int value;
    try {
      value = Integer.parseInt(configured);
    } catch (NumberFormatException e) {
      log.warn("Ignoring invalid value '{}' for {}", configured, property);
      return;
    }
    try {
      @SuppressWarnings("unchecked")
      SocketOption<Integer> option =
          (SocketOption<Integer>)
              Class.forName("jdk.net.ExtendedSocketOptions").getField(optionField).get(null);
      channel.setOption(option, value);
    } catch (UnsupportedOperationException e) {
      log.debug("Socket option {} is not supported on this platform", optionField);
    } catch (ReflectiveOperationException | IOException e) {
      log.debug("Could not set socket option {} to {}", optionField, value, e);
    }
  }
}

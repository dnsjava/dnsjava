// SPDX-License-Identifier: BSD-3-Clause

package org.xbill.DNS;

import java.io.IOException;

/**
 * An exception thrown when zone data cannot be loaded into a zone.
 *
 * @since 3.7.2
 */
public class ZoneConsistencyException extends IOException {
  /**
   * Creates a zone loading exception.
   *
   * @param message The detail message.
   */
  public ZoneConsistencyException(String message) {
    super(message);
  }

  /**
   * Creates a zone loading exception with a cause.
   *
   * @param message The detail message.
   * @param cause The cause.
   */
  public ZoneConsistencyException(String message, Throwable cause) {
    super(message, cause);
  }
}

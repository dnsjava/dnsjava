// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 1999-2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS.utils;

import java.util.Arrays;
import java.util.Base64;

/**
 * Routines for converting between Strings of base64-encoded data and arrays of binary data.
 *
 * @author Brian Wellington
 */
public class base64 {
  /**
   * A lookup table mapping ASCII characters to their positions in the regular base64 alphabet
   * {@code ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=}.
   *
   * <p>The decoder uses this table to filter ignored characters and check padding bits that Java's
   * decoder accepts even when they are nonzero. Characters outside the alphabet map to -1 to ignore
   * them.
   */
  private static final int[] DECODE_BASE_64 = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1, -1, 63,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, 64, -1, -1, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8,
    9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1, -1, 26,
    27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50,
    51, -1, -1, -1, -1, -1
  };

  /**
   * A lookup table mapping ASCII characters to their positions in the base64 URL alphabet {@code
   * ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=}.
   *
   * <p>The decoder uses this table to filter ignored characters and check padding bits that Java's
   * decoder accepts even when they are nonzero. Characters outside the alphabet map to -1 to ignore
   * them.
   */
  private static final int[] DECODE_BASE_64_URL = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8,
    9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, 63, -1, 26,
    27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50,
    51, -1, -1, -1, -1, -1
  };

  private base64() {}

  /**
   * Convert binary data to a base64-encoded String.
   *
   * @param b An array containing binary data.
   * @return A String containing the encoded data.
   */
  public static String toString(byte[] b) {
    return toString(b, false);
  }

  /**
   * Convert binary data to a base64-encoded String.
   *
   * @param b An array containing binary data.
   * @param useUrl {@code true} to use Base64URL encoding (i.e. no trailing =, -_ instead of +/).
   * @return A String containing the encoded data.
   */
  public static String toString(byte[] b, boolean useUrl) {
    Base64.Encoder encoder = useUrl ? Base64.getUrlEncoder().withoutPadding() : Base64.getEncoder();
    return encoder.encodeToString(b);
  }

  /**
   * Formats data into a nicely formatted base64 encoded String.
   *
   * @param b An array containing binary data.
   * @param lineLength The number of characters per line.
   * @param prefix A string prefixing the characters on each line.
   * @param addClose Whether to add a close parenthesis or not.
   * @return A String representing the formatted output.
   */
  public static String formatString(byte[] b, int lineLength, String prefix, boolean addClose) {
    return BaseUtils.wrapLines(toString(b), lineLength, prefix, addClose);
  }

  /**
   * Convert a base64-encoded String to binary data. Assumes standard Base64 encoding, use {@link
   * #fromString(String, boolean)} for Base64 URL decoding.
   *
   * @param str A String containing the encoded data.
   * @return An array containing the binary data, or {@code null} if the string is invalid.
   */
  public static byte[] fromString(String str) {
    return fromString(str, false);
  }

  /**
   * Convert a base64-encoded String to binary data.
   *
   * @param str A String containing the encoded data.
   * @param useUrl {@code true} to use Base64URL encoding (i.e. no trailing =, -_ instead of +/).
   * @return An array containing the binary data, or {@code null} if the string is invalid.
   */
  public static byte[] fromString(String str, boolean useUrl) {
    int[] table = useUrl ? DECODE_BASE_64_URL : DECODE_BASE_64;
    // Filtering the default-charset bytes preserves the historical handling of non-ASCII input.
    byte[] raw = str.getBytes();
    int length = 0;
    for (byte b : raw) {
      if (b >= 0 && table[b] >= 0) {
        raw[length++] = b;
      }
    }

    if ((length & 3) != 0) {
      return null;
    }

    int padding = 0;
    if (length > 0 && raw[length - 1] == '=') {
      padding = raw[length - 2] == '=' ? 2 : 1;
      // The JDK decoder accepts nonzero unused bits, but this API has always rejected them.
      if ((table[raw[length - 1 - padding]] & (padding == 2 ? 15 : 3)) != 0) {
        return null;
      }
    }

    if (length != raw.length) {
      raw = Arrays.copyOf(raw, length);
    }

    byte[] decoded = new byte[length / 4 * 3 - padding];
    try {
      (useUrl ? Base64.getUrlDecoder() : Base64.getDecoder()).decode(raw, decoded);
      return decoded;
    } catch (IllegalArgumentException e) {
      return null;
    }
  }
}

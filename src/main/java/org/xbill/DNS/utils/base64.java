// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 1999-2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS.utils;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Arrays;

/**
 * Routines for converting between Strings of base64-encoded data and arrays of binary data.
 *
 * @author Brian Wellington
 */
public class base64 {

  private static final String BASE_64 =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
  private static final String BASE_64_URL =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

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
    String base = useUrl ? BASE_64_URL : BASE_64;
    ByteArrayOutputStream os = new ByteArrayOutputStream();
    for (int i = 0; i < (b.length + 2) / 3; i++) {
      short[] s = new short[3];
      short[] t = new short[4];
      for (int j = 0; j < 3; j++) {
        if ((i * 3 + j) < b.length) {
          s[j] = (short) (b[i * 3 + j] & 0xFF);
        } else {
          s[j] = -1;
        }
      }

      t[0] = (short) (s[0] >> 2);
      if (s[1] == -1) {
        t[1] = (short) ((s[0] & 0x3) << 4);
      } else {
        t[1] = (short) (((s[0] & 0x3) << 4) + (s[1] >> 4));
      }
      if (s[1] == -1) {
        t[2] = t[3] = 64;
      } else if (s[2] == -1) {
        t[2] = (short) ((s[1] & 0xF) << 2);
        t[3] = 64;
      } else {
        t[2] = (short) (((s[1] & 0xF) << 2) + (s[2] >> 6));
        t[3] = (short) (s[2] & 0x3F);
      }
      for (int j = 0; j < 4; j++) {
        if (t[j] == 64 && useUrl) {
          continue;
        }
        os.write(base.charAt(t[j]));
      }
    }
    return os.toString();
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
    String base = useUrl ? BASE_64_URL : BASE_64;
    ByteArrayOutputStream bs = new ByteArrayOutputStream();
    byte[] raw = str.getBytes();
    for (byte b : raw) {
      if (base.indexOf((char) b) > -1) {
        bs.write(b);
      }
    }

    if (bs.size() % 4 != 0) {
      return null;
    }

    byte[] in = bs.toByteArray();
    bs.reset();
    DataOutputStream ds = new DataOutputStream(bs);

    short[] s = new short[4];
    short[] t = new short[3];
    for (int i = 0; i < (in.length + 3) / 4; i++) {
      Arrays.fill(s, (short) 0);
      Arrays.fill(t, (short) 0);

      for (int j = 0; j < 4; j++) {
        s[j] = (short) base.indexOf(in[i * 4 + j]);
      }

      if (s[0] == 64
          || s[1] == 64
          || (s[2] == 64 && s[3] != 64)
          || (i < in.length / 4 - 1 && (s[2] == 64 || s[3] == 64))) {
        return null;
      }

      t[0] = (short) ((s[0] << 2) + (s[1] >> 4));
      if (s[2] == 64) {
        t[1] = t[2] = (short) -1;
        if ((s[1] & 0xF) != 0) {
          return null;
        }
      } else if (s[3] == 64) {
        t[1] = (short) (((s[1] << 4) + (s[2] >> 2)) & 0xFF);
        t[2] = (short) -1;
        if ((s[2] & 0x3) != 0) {
          return null;
        }
      } else {
        t[1] = (short) (((s[1] << 4) + (s[2] >> 2)) & 0xFF);
        t[2] = (short) (((s[2] << 6) + s[3]) & 0xFF);
      }

      try {
        for (int j = 0; j < 3; j++) {
          if (t[j] >= 0) {
            ds.writeByte(t[j]);
          }
        }
      } catch (IOException e) {
        // Ignore
      }
    }
    return bs.toByteArray();
  }
}

// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.util.Arrays;
import lombok.experimental.UtilityClass;

@UtilityClass
@SuppressWarnings({"java:S115", "java:S1168"})
class IPAddressUtils {
  static final int IPv4 = 1;
  static final int IPv6 = 2;
  static final int IPV4_BYTES = 4;
  static final int IPV6_BYTES = 16;
  static final byte[] IPV4_MAPPED_IPV6_PREFIX = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xff, (byte) 0xff
  };

  static byte[] parseV4(String s) {
    return parseV4(s, 0, new byte[IPV4_BYTES], 0);
  }

  private static byte[] parseV4(String s, int start, byte[] values, int offset) {
    int numDigits = 0;
    int currentOctet = 0;
    int currentValue = 0;
    int length = s.length();

    for (int i = start; i < length; i++) {
      char c = s.charAt(i);
      if (c >= '0' && c <= '9') {
        /* Can't have more than 3 digits per octet. */
        if (numDigits == 3) {
          return null;
        }
        /* Octets shouldn't start with 0, unless they are 0. */
        if (numDigits > 0 && currentValue == 0) {
          return null;
        }
        numDigits++;
        currentValue *= 10;
        currentValue += c - '0';
        /* 255 is the maximum value for an octet. */
        if (currentValue > 255) {
          return null;
        }
      } else if (c == '.') {
        /* Can't have more than 3 dots. */
        if (currentOctet == 3) {
          return null;
        }
        /* Two consecutive dots are bad. */
        if (numDigits == 0) {
          return null;
        }
        values[offset + currentOctet++] = (byte) currentValue;
        currentValue = 0;
        numDigits = 0;
      } else {
        return null;
      }
    }
    /* Must have 4 octets. */
    if (currentOctet != 3) {
      return null;
    }
    /* The fourth octet can't be empty. */
    if (numDigits == 0) {
      return null;
    }
    values[offset + currentOctet] = (byte) currentValue;
    return values;
  }

  static byte[] parseV6(String s) {
    byte[] data = new byte[IPV6_BYTES];
    int dataPos = 0;
    int gapPos = -1;
    int i = 0;
    if (s.startsWith("::")) {
      gapPos = 0;
      i = 2;
    }

    while (i < s.length()) {
      if (dataPos == IPV6_BYTES) {
        return null;
      }
      int start = i;
      i = parseV6Section(s, start, data, dataPos);
      if (i < 0) {
        return null;
      }

      // A dot means the last section was actually the first octet of an IPv4 address.
      if (i < s.length() && s.charAt(i) == '.') {
        if (dataPos + IPV4_BYTES > IPV6_BYTES || parseV4(s, start, data, dataPos) == null) {
          return null;
        }
        dataPos += IPV4_BYTES;
        break;
      }

      dataPos += 2;
      if (i == s.length()) {
        break;
      }
      if (i + 1 == s.length() || s.charAt(i) != ':') {
        return null;
      }
      i++;
      if (s.charAt(i) == ':') {
        if (gapPos >= 0) {
          return null;
        }
        gapPos = dataPos;
        i++;
      }
    }

    return expandV6(data, dataPos, gapPos);
  }

  /** Returns the index of the first unconsumed character, or -1 on failure. */
  private static int parseV6Section(String s, int start, byte[] data, int pos) {
    int value = 0;
    int i = start;
    for (; i < s.length() && i < start + 4; i++) {
      int digit = Utils.hexDigit(s.charAt(i));
      if (digit < 0) {
        break;
      }
      value = (value << 4) | digit;
    }
    if (i == start) {
      return -1;
    }
    data[pos] = (byte) (value >>> 8);
    data[pos + 1] = (byte) value;
    return i;
  }

  private static byte[] expandV6(byte[] data, int dataPos, int gapPos) {
    if (gapPos < 0) {
      return dataPos == IPV6_BYTES ? data : null;
    }
    int missing = IPV6_BYTES - dataPos;
    // The "::" must represent at least one group of zeros.
    if (missing == 0) {
      return null;
    }
    System.arraycopy(data, gapPos, data, gapPos + missing, dataPos - gapPos);
    Arrays.fill(data, gapPos, gapPos + missing, (byte) 0);
    return data;
  }
}

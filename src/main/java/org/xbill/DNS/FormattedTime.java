// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 1999-2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;

/**
 * Routines for converting time values to and from YYYYMMDDHHMMSS format.
 *
 * @author Brian Wellington
 */
final class FormattedTime {
  private static final DateTimeFormatter DEFAULT_FORMAT =
      DateTimeFormatter.ofPattern("yyyyMMddHHmmss").withZone(ZoneOffset.UTC);

  private FormattedTime() {}

  /**
   * Converts a Date into a formatted string.
   *
   * @param date The Instant to convert.
   * @return The formatted string.
   */
  public static String format(Instant date) {
    return DEFAULT_FORMAT.format(date);
  }

  /**
   * Parses a formatted time string into an Instant.
   *
   * @param s The string, in the form YYYYMMDDHHMMSS or seconds since epoch (1 January 1970 00:00:00
   *     UTC).
   * @return The Instant object.
   * @throws DateTimeParseException The string was invalid.
   */
  public static Instant parse(String s) throws DateTimeParseException {
    // rfc4034#section-3.2
    if (s.length() == 14) {
      int year = parseNumber(s, 0, 4);
      int month = parseNumber(s, 4, 6);
      int day = parseNumber(s, 6, 8);
      int hour = parseNumber(s, 8, 10);
      int minute = parseNumber(s, 10, 12);
      int second = parseNumber(s, 12, 14);
      try {
        return LocalDateTime.of(year, month, day, hour, minute, second).toInstant(ZoneOffset.UTC);
      } catch (DateTimeException e) {
        throw new DateTimeParseException("Invalid time encoding: ", s, 0, e);
      }
    } else if (s.length() <= 10) {
      try {
        return Instant.ofEpochSecond(Long.parseLong(s));
      } catch (NumberFormatException e) {
        throw new DateTimeParseException("Invalid time encoding: ", s, 0, e);
      }
    }

    throw new DateTimeParseException("Invalid time encoding: ", s, 0);
  }

  private static int parseNumber(String s, int start, int end) {
    int value = 0;
    for (int i = start; i < end; i++) {
      int digit = s.charAt(i) - '0';
      if (digit < 0 || digit > 9) {
        throw new DateTimeParseException("Invalid time encoding: ", s, i);
      }

      value = value * 10 + digit;
    }

    return value;
  }
}

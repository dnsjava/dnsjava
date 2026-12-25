// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

/**
 * Constants and functions relating to EDNS flags.
 *
 * @author Brian Wellington
 */
public final class ExtendedFlags {

  private static final Mnemonic extflags = new Mnemonic("EDNS Flag", Mnemonic.CASE_LOWER);

  /** DNSSEC answer OK. */
  public static final int DO = 0x8000;

  /**
   * Compact Answers OK.
   *
   * @since 3.6.5
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc9824">RFC 9824</a>
   */
  public static final int CO = 0x4000;

  /**
   * Delegation Extensions.
   *
   * @since 3.7.0
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-ietf-dnsop-delext-12">draft-ietf-dnsop-delext-12</a>
   */
  public static final int DE = 0x2000;

  static {
    extflags.setMaximum(0xFFFF);
    extflags.setPrefix("FLAG");
    extflags.setNumericAllowed(true);

    extflags.add(DO, "do");
    extflags.add(CO, "co");
    extflags.add(DE, "de");
  }

  private ExtendedFlags() {}

  /** Converts a numeric extended flag into a String. */
  public static String string(int i) {
    return extflags.getText(i);
  }

  /**
   * Converts a numeric extended flag into a String.
   *
   * @param bit the flag as a bit value according to IANA allocation.
   */
  public static String stringFromBit(int bit) {
    return extflags.getText((1 << (15 - bit)));
  }

  /** Converts a textual representation of an extended flag into its numeric value. */
  public static int value(String s) {
    return extflags.getValue(s);
  }
}

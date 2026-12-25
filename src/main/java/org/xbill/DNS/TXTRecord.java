// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 1999-2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

import java.util.List;

/**
 * Text - stores text strings.
 *
 * <p>Status: Common (widely deployed).
 *
 * @author Brian Wellington
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc1035">RFC 1035: Domain Names -
 *     Implementation and Specification</a>
 * @since 0.3.0
 */
public class TXTRecord extends TXTBase {
  TXTRecord() {}

  /**
   * Creates a TXT Record from the given data.
   *
   * <p><b>Important</b>: {@code strings} is interpreted as a Java string, in standard platform
   * encoding. Characters outside the ASCII-range will be encoded.
   *
   * @param strings The text strings.
   * @throws IllegalArgumentException One of the strings has invalid escapes.
   */
  public TXTRecord(Name name, int dclass, long ttl, List<String> strings) {
    super(name, Type.TXT, dclass, ttl, strings);
  }

  /**
   * Creates a TXT Record from the given data.
   *
   * <p><b>Important</b>: {@code string} is interpreted as a Java string, in standard platform
   * encoding. Characters outside the ASCII-range will be encoded.
   *
   * @param string One text string.
   * @throws IllegalArgumentException The string has invalid escapes.
   */
  public TXTRecord(Name name, int dclass, long ttl, String string) {
    super(name, Type.TXT, dclass, ttl, string);
  }
}

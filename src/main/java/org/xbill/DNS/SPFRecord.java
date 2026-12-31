// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 1999-2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

import java.util.List;

/**
 * Sender Policy Framework (discontinued in RFC 7208).
 *
 * <p>Status: Obsolete (obsolete, deprecated, superseded, or retained only for compatibility).
 *
 * @author Brian Wellington
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7208">RFC 7208: Sender Policy Framework
 *     (SPF) for Authorizing Use of Domains in Email, Version 1</a>
 * @since 2.0.3
 */
public class SPFRecord extends TXTBase {
  SPFRecord() {}

  /**
   * Creates a SPF Record from the given data.
   *
   * <p><b>Important</b>: {@code strings} is interpreted as a Java string, in standard platform
   * encoding. Characters outside the ASCII-range will be encoded.
   *
   * @param strings The text strings.
   * @throws IllegalArgumentException One of the strings has invalid escapes.
   */
  public SPFRecord(Name name, int dclass, long ttl, List<String> strings) {
    super(name, Type.SPF, dclass, ttl, strings);
  }

  /**
   * Creates an SPF Record from the given data.
   *
   * <p><b>Important</b>: {@code string} is interpreted as a Java string, in standard platform
   * encoding. Characters outside the ASCII-range will be encoded.
   *
   * @param string One text string.
   * @throws IllegalArgumentException The string has invalid escapes.
   */
  public SPFRecord(Name name, int dclass, long ttl, String string) {
    super(name, Type.SPF, dclass, ttl, string);
  }
}

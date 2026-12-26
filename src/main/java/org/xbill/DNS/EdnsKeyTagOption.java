// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

/**
 * EDNS Key Tag option.
 *
 * <p>This option lists DNSSEC key tags that a resolver knows or wants queried to the authoritative
 * server.
 *
 * @since 3.7.2
 * @see <a href="https://www.rfc-editor.org/rfc/rfc8145.html">RFC 8145</a>
 */
public class EdnsKeyTagOption extends EDNSOption {
  private final List<Integer> tags = new ArrayList<>();

  /** Creates an empty Key Tag option for parsing a response. */
  public EdnsKeyTagOption() {
    super(Code.EDNS_KEY_TAG);
  }

  /**
   * Creates a Key Tag option for the supplied DNSSEC key tags.
   *
   * @param tags the 16-bit key tags known to the resolver
   */
  public EdnsKeyTagOption(List<Integer> tags) {
    super(Code.EDNS_KEY_TAG);
    if (tags != null) {
      for (Integer tag : tags) {
        this.tags.add(Record.checkU16("key tag", tag));
      }
    }
  }

  /**
   * Creates a Key Tag option for the supplied DNSSEC key tags.
   *
   * @param tags the 16-bit key tags known to the resolver
   */
  public EdnsKeyTagOption(int... tags) {
    super(Code.EDNS_KEY_TAG);
    if (tags != null) {
      for (int tag : tags) {
        this.tags.add(Record.checkU16("key tag", tag));
      }
    }
  }

  /**
   * Returns the DNSSEC key tags carried by this option.
   *
   * @return an unmodifiable list of 16-bit key tags
   */
  public List<Integer> getKeyTags() {
    return Collections.unmodifiableList(tags);
  }

  @Override
  void optionFromWire(DNSInput in) throws WireParseException {
    tags.clear();
    if (in.remaining() % 2 != 0) {
      throw new WireParseException("Key Tag data must contain a list of 16-bit values");
    }
    while (in.remaining() > 0) {
      tags.add(in.readU16());
    }
  }

  @Override
  void optionToWire(DNSOutput out) {
    for (Integer tag : tags) {
      out.writeU16(tag);
    }
  }

  @Override
  String optionToString() {
    return "[" + tags.stream().map(String::valueOf).collect(Collectors.joining(", ")) + "]";
  }
}

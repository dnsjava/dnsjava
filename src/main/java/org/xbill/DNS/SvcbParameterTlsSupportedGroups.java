// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Ordered TLS named-group list.
 *
 * <p>This parameter advertises the TLS named groups that the service prefers, in priority order.
 *
 * @since 3.7.2
 * @see <a
 *     href="https://datatracker.ietf.org/doc/html/draft-ietf-tls-key-share-prediction-05#section-3.1">draft-ietf-tls-key-share-prediction-05,
 *     Section 3.1 (active work in progress)</a>
 */
public class SvcbParameterTlsSupportedGroups extends SVCBBase.ParameterBase {
  private final List<Integer> values = new ArrayList<>();

  /** Creates an empty tls-supported-groups parameter for parsing. */
  public SvcbParameterTlsSupportedGroups() {}

  /**
   * Creates a tls-supported-groups parameter from an ordered list of TLS named groups.
   *
   * @param values the 16-bit IANA TLS named-group identifiers
   */
  public SvcbParameterTlsSupportedGroups(List<Integer> values) {
    setValues(values);
  }

  /**
   * Returns the TLS named groups in preference order.
   *
   * @return a new list of 16-bit IANA TLS named-group identifiers
   */
  public List<Integer> getValues() {
    return new ArrayList<>(values);
  }

  private void setValues(List<Integer> input) {
    if (input == null || input.isEmpty()) {
      throw new IllegalArgumentException("tls-supported-groups requires a non-empty list");
    }

    values.clear();
    for (Integer value : input) {
      int group = Record.checkU16("TLS supported group", value);
      if (values.contains(group)) {
        throw new IllegalArgumentException("Duplicate TLS supported group " + group);
      }

      values.add(group);
    }
  }

  @Override
  public int getKey() {
    return SVCBBase.TLS_SUPPORTED_GROUPS;
  }

  @Override
  public void fromWire(byte[] bytes) throws WireParseException {
    values.clear();
    if (bytes == null || bytes.length == 0) {
      throw new WireParseException("tls-supported-groups requires a non-empty list");
    }

    DNSInput in = new DNSInput(bytes);
    while (in.remaining() > 0) {
      if (in.remaining() < 2) {
        throw new WireParseException("Truncated TLS supported group");
      }

      int group = in.readU16();
      if (values.contains(group)) {
        throw new WireParseException("Duplicate TLS supported group " + group);
      }

      values.add(group);
    }
  }

  @Override
  public void fromString(String string) throws TextParseException {
    values.clear();
    if (string == null || string.isEmpty()) {
      throw new TextParseException("tls-supported-groups requires a non-empty list");
    }

    for (String item : string.split(",")) {
      try {
        int group = Integer.parseInt(item.trim());
        Record.checkU16("TLS supported group", group);
        if (values.contains(group)) {
          throw new TextParseException("Duplicate TLS supported group " + group);
        }

        values.add(group);
      } catch (NumberFormatException e) {
        throw new TextParseException("Invalid TLS supported group: " + item, e);
      } catch (IllegalArgumentException e) {
        throw new TextParseException(e.getMessage(), e);
      }
    }
  }

  @Override
  public byte[] toWire() {
    DNSOutput out = new DNSOutput();
    for (Integer value : values) {
      out.writeU16(value);
    }

    return out.toByteArray();
  }

  @Override
  public String toString() {
    return values.stream().map(String::valueOf).collect(Collectors.joining(","));
  }
}

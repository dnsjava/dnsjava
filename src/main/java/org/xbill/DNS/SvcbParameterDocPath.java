// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.xbill.DNS.Record.byteArrayFromString;

import java.util.ArrayList;
import java.util.List;

/**
 * DNS over CoAP ordered path segments.
 *
 * <p>This parameter represents the ordered path segments used to construct a DNS-over-CoAP resource
 * URI.
 *
 * @since 3.7.2
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9953.html#section-3.2">RFC 9953, Section 3.2</a>
 */
public class SvcbParameterDocPath extends SVCBBase.ParameterBase {
  private final List<byte[]> segments = new ArrayList<>();

  /** Creates an empty docpath parameter for parsing. */
  public SvcbParameterDocPath() {}

  /**
   * Creates a docpath parameter from ordered DNS-over-CoAP resource path segments.
   *
   * @param segments the path segments, each containing 1 to 255 octets
   * @throws TextParseException if a segment is empty or longer than 255 octets
   */
  public SvcbParameterDocPath(List<String> segments) throws TextParseException {
    if (segments == null) {
      throw new TextParseException("Invalid docpath");
    }

    for (String segment : segments) {
      byte[] bytes = byteArrayFromString(segment);
      if (bytes.length == 0 || bytes.length > 255) {
        throw new TextParseException("docpath segments must contain 1-255 octets");
      }

      this.segments.add(bytes);
    }
  }

  /**
   * Returns the ordered resource path segments.
   *
   * @return a new list of byte arrays representing the docpath segments
   */
  public List<byte[]> getSegments() {
    return new ArrayList<>(segments);
  }

  @Override
  public int getKey() {
    return SVCBBase.DOCPATH;
  }

  @Override
  public void fromWire(byte[] bytes) throws WireParseException {
    segments.clear();
    if (bytes == null) {
      return;
    }

    DNSInput in = new DNSInput(bytes);
    while (in.remaining() > 0) {
      int length = in.readU8();
      if (length == 0) {
        throw new WireParseException("docpath segments must be non-empty");
      }

      if (in.remaining() < length) {
        throw new WireParseException("Truncated docpath segment");
      }

      segments.add(in.readByteArray(length));
    }
  }

  @Override
  public void fromString(String string) throws TextParseException {
    segments.clear();
    if (string == null || string.isEmpty()) {
      return;
    }

    for (byte[] bytes : parseCharStringList(string)) {
      if (bytes.length == 0 || bytes.length > 255) {
        throw new TextParseException("docpath segments must contain 1-255 octets");
      }

      segments.add(bytes);
    }
  }

  @Override
  public byte[] toWire() {
    DNSOutput out = new DNSOutput();
    for (byte[] segment : segments) {
      out.writeU8(segment.length);
      out.writeByteArray(segment);
    }

    return out.toByteArray();
  }

  @Override
  public String toString() {
    StringBuilder sb = new StringBuilder();
    for (byte[] segment : segments) {
      if (sb.length() > 0) {
        sb.append(",");
      }

      for (byte b : segment) {
        int c = b & 0xff;
        if (c == ',' || c == '\\') {
          sb.append('\\').append((char) c);
        } else if (c >= 32 && c <= 126) {
          sb.append((char) c);
        } else {
          sb.append('\\').append(String.format("%03d", c));
        }
      }
    }

    return sb.toString();
  }
}

// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

/**
 * EDNS MQTYPE-Query or MQTYPE-Response option.
 *
 * <p>MQTYPE-Query lists RR types that a resolver wants returned, while MQTYPE-Response lists RR
 * types that an authoritative server may include in a response.
 *
 * @since 3.7.2
 * @see <a href="https://www.rfc-editor.org/rfc/rfc10029.html#section-3">RFC 10029, Section 3</a>
 */
public final class EdnsMqTypeOption extends EDNSOption {
  private final List<Integer> types = new ArrayList<>();
  private final boolean query;

  EdnsMqTypeOption(int code) {
    super(code);
    if (code != Code.MQTYPE_QUERY && code != Code.MQTYPE_RESPONSE) {
      throw new IllegalArgumentException(
          "MQTYPE option code must be "
              + Code.string(Code.MQTYPE_QUERY)
              + " or "
              + Code.string(Code.MQTYPE_RESPONSE));
    }

    query = code == Code.MQTYPE_QUERY;
  }

  /**
   * Creates an MQTYPE option for the requested or response RR type list.
   *
   * @param code {@link Code#MQTYPE_QUERY} or {@link Code#MQTYPE_RESPONSE}
   * @param types the RR type codes in the option
   */
  public EdnsMqTypeOption(int code, List<Integer> types) {
    this(code);
    if (types != null) {
      for (Integer type : types) {
        int value = Record.checkU16("MQTYPE", type);
        if (this.types.contains(value)) {
          throw new IllegalArgumentException("Duplicate MQTYPE " + value);
        }

        this.types.add(value);
      }
    }
  }

  /**
   * Creates an MQTYPE option for the requested or response RR type list.
   *
   * @param code {@link Code#MQTYPE_QUERY} or {@link Code#MQTYPE_RESPONSE}
   * @param types the RR type codes in the option
   */
  public EdnsMqTypeOption(int code, int... types) {
    this(code);
    if (types != null) {
      for (int type : types) {
        int value = Record.checkU16("MQTYPE", type);
        if (this.types.contains(value)) {
          throw new IllegalArgumentException("Duplicate MQTYPE " + value);
        }

        this.types.add(value);
      }
    }
  }

  /**
   * Returns the RR types carried by this MQTYPE option.
   *
   * @return an unmodifiable list of 16-bit DNS RR type codes
   */
  public List<Integer> getTypes() {
    return Collections.unmodifiableList(types);
  }

  @Override
  void optionFromWire(DNSInput in) throws WireParseException {
    types.clear();
    if (in.remaining() % 2 != 0) {
      throw new WireParseException("MQTYPE data must contain 16-bit RR type values");
    }

    if (query && in.remaining() == 0) {
      throw new WireParseException("MQTYPE-Query list must be non-empty");
    }

    while (in.remaining() > 0) {
      int type = in.readU16();
      if (types.contains(type)) {
        throw new WireParseException("Duplicate MQTYPE " + type);
      }

      types.add(type);
    }
  }

  @Override
  void optionToWire(DNSOutput out) {
    if (query && types.isEmpty()) {
      throw new IllegalStateException("MQTYPE-Query list must be non-empty");
    }

    for (Integer type : types) {
      out.writeU16(type);
    }
  }

  @Override
  String optionToString() {
    return types.isEmpty()
        ? "[empty]"
        : "[" + types.stream().map(Type::string).collect(Collectors.joining(", ")) + "]";
  }
}

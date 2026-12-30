// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.nio.charset.StandardCharsets;

/**
 * DNS over HTTPS URI-template path.
 *
 * <p>This parameter provides the relative URI template used to construct a DNS-over-HTTPS request
 * and must include a {@code dns} variable.
 *
 * @since 3.7.2
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9461.html#section-5">RFC 9461, Section 5</a>
 */
public class SvcbParameterDohPath extends SVCBBase.ParameterBase {
  private String template;

  /** Creates an empty dohpath parameter for parsing. */
  public SvcbParameterDohPath() {}

  /**
   * Creates a dohpath parameter for the supplied URI template.
   *
   * @param template a relative URI template containing a {@code dns} variable
   * @throws TextParseException if the template is not a valid dohpath value
   */
  public SvcbParameterDohPath(String template) throws TextParseException {
    fromString(template);
  }

  /**
   * Returns the relative URI template used to construct a DNS-over-HTTPS request.
   *
   * @return the dohpath URI template
   */
  public String getTemplate() {
    return template;
  }

  @Override
  public int getKey() {
    return SVCBBase.DOHPATH;
  }

  @Override
  public void fromWire(byte[] bytes) throws WireParseException {
    if (bytes == null || bytes.length == 0) {
      throw new WireParseException("dohpath must be a non-empty URI template");
    }

    String value = new String(bytes, StandardCharsets.UTF_8);

    try {
      validate(value);
    } catch (TextParseException e) {
      throw new WireParseException(e.getMessage(), e);
    }

    template = value;
  }

  @Override
  public void fromString(String string) throws TextParseException {
    if (string == null) {
      throw new TextParseException("dohpath URI template is required");
    }

    validate(string);
    template = string;
  }

  private static void validate(String value) throws TextParseException {
    if (value.isEmpty()) {
      throw new TextParseException("dohpath URI template is required");
    }

    if (value.startsWith("/") && value.startsWith("//")) {
      throw new TextParseException("dohpath must be in relative form");
    }

    if (!value.startsWith("/") && value.contains("://")) {
      throw new TextParseException("dohpath must be in relative form");
    }

    if (!value.startsWith("/")) {
      int slash = value.indexOf('/');
      int query = value.indexOf('?');
      int end = slash >= 0 ? slash : query;
      if (end < 0) {
        end = value.length();
      }

      if (value.substring(0, end).indexOf(':') >= 0) {
        throw new TextParseException("dohpath must be in relative form");
      }
    }

    if (value.indexOf('#') >= 0) {
      throw new TextParseException("dohpath must not contain a fragment");
    }

    validateHasDnsInValue(value);
  }

  private static void validateHasDnsInValue(String value) throws TextParseException {
    boolean hasDns = false;
    int pos = 0;
    while ((pos = value.indexOf('{', pos)) >= 0) {
      int end = value.indexOf('}', pos + 1);
      if (end < 0) {
        throw new TextParseException("invalid URI template in dohpath");
      }

      String expression = value.substring(pos + 1, end);
      if (expression.startsWith("+")
          || expression.startsWith("#")
          || expression.startsWith(".")
          || expression.startsWith("/")
          || expression.startsWith(";")
          || expression.startsWith("?")
          || expression.startsWith("&")) {
        expression = expression.substring(1);
      }

      for (String part : expression.split(",")) {
        String name = part.replace("*", "").trim();
        if (name.equals("dns")) {
          hasDns = true;
          break;
        }
      }

      pos = end + 1;
    }

    if (!hasDns) {
      throw new TextParseException("dohpath URI template must contain a dns variable");
    }
  }

  @Override
  public byte[] toWire() {
    return template == null ? Utils.EMPTY_BYTES : template.getBytes(StandardCharsets.UTF_8);
  }

  @Override
  public String toString() {
    return template == null ? "" : template;
  }
}

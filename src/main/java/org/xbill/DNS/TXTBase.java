// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 1999-2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;

/**
 * Implements common functionality for the many record types whose format is a list of strings.
 *
 * @author Brian Wellington
 */
abstract class TXTBase extends Record {
  protected List<byte[]> strings;

  protected TXTBase() {}

  protected TXTBase(Name name, int type, int dclass, long ttl) {
    super(name, type, dclass, ttl);
  }

  protected TXTBase(Name name, int type, int dclass, long ttl, List<String> strings) {
    super(name, type, dclass, ttl);
    if (strings == null) {
      throw new IllegalArgumentException("strings must not be null");
    }
    this.strings = new ArrayList<>(strings.size());
    Iterator<String> it = strings.iterator();
    try {
      while (it.hasNext()) {
        String s = it.next();
        this.strings.add(byteArrayFromString(s));
      }
    } catch (TextParseException e) {
      throw new IllegalArgumentException(e.getMessage());
    }
  }

  protected TXTBase(Name name, int type, int dclass, long ttl, String string) {
    this(name, type, dclass, ttl, Collections.singletonList(string));
  }

  @Override
  protected void rrFromWire(DNSInput in) throws IOException {
    strings = new ArrayList<>(2);
    while (in.remaining() > 0) {
      byte[] b = in.readCountedString();
      strings.add(b);
    }
  }

  @Override
  protected void rdataFromString(Tokenizer st, Name origin) throws IOException {
    strings = new ArrayList<>(2);
    while (true) {
      Tokenizer.Token t = st.get();
      if (!t.isString()) {
        break;
      }
      try {
        strings.add(byteArrayFromString(t.value()));
      } catch (TextParseException e) {
        throw st.exception("invalid string", e);
      }
    }
    st.unget();
  }

  /** converts to a String. */
  @Override
  protected String rrToString() {
    if (strings.isEmpty()) {
      // always return at least an empty quoted String
      return "\"\"";
    }
    StringBuilder sb = new StringBuilder();
    Iterator<byte[]> it = strings.iterator();
    while (it.hasNext()) {
      byte[] array = it.next();
      sb.append(byteArrayToStringAutoQuote(array));
      if (it.hasNext()) {
        sb.append(" ");
      }
    }
    return sb.toString();
  }

  /**
   * Returns the text strings as a list of strings.
   *
   * @param escape if {@code true}, returns the RR textual representation of the underlying bytes
   *     for each string. If {@code false}, returns just the simple strings using the UTF-8 charset
   *     with no additional escaping.
   * @since 3.6.5
   */
  public List<String> getStrings(boolean escape) {
    List<String> list = new ArrayList<>(strings.size());
    for (byte[] string : strings) {
      list.add(
          escape ? byteArrayToString(string, false) : new String(string, StandardCharsets.UTF_8));
    }
    return list;
  }

  /** Returns the text strings as a list of strings, escaped for RR textual representation. */
  public List<String> getStrings() {
    return getStrings(true);
  }

  /**
   * Returns the text strings as a list of raw byte-arrays.
   *
   * @since 3.6.5
   */
  public List<byte[]> getStringsAsByteArrays() {
    return strings;
  }

  @Override
  protected void rrToWire(DNSOutput out, Compression c, boolean canonical) {
    for (byte[] b : strings) {
      out.writeCountedString(b);
    }
  }

  @Override
  public boolean equals(final Object o) {
    if (o == this) {
      return true;
    }

    if (!(o instanceof TXTBase) || !super.equals(o)) {
      return false;
    }

    TXTBase other = (TXTBase) o;
    if (this.strings == null && other.strings == null) {
      return true;
    } else if (this.strings == null || other.strings == null) {
      return false;
    } else if (this.strings.size() != other.strings.size()) {
      return false;
    }

    for (int i = 0; i < strings.size(); i++) {
      if (!Arrays.equals(strings.get(i), other.strings.get(i))) {
        return false;
      }
    }

    return true;
  }

  @Override
  public int hashCode() {
    final int PRIME = 59;
    int result = super.hashCode();
    if (strings == null) {
      result = result * PRIME + 43;
    } else {
      int stringsResult = 1;

      for (byte[] element : strings) {
        stringsResult = 31 * stringsResult + Arrays.hashCode(element);
      }

      result = result * PRIME + stringsResult;
    }

    return result;
  }
}

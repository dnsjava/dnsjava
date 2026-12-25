// SPDX-License-Identifier: BSD-3-Clause
// -*- Java -*-
//
// Copyright (c) 2005, Matthew J. Rutherford <rutherfo@cs.colorado.edu>
// Copyright (c) 2005, University of Colorado at Boulder
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
// * Redistributions of source code must retain the above copyright
//   notice, this list of conditions and the following disclaimer.
//
// * Redistributions in binary form must reproduce the above copyright
//   notice, this list of conditions and the following disclaimer in the
//   documentation and/or other materials provided with the distribution.
//
// * Neither the name of the University of Colorado at Boulder nor the
//   names of its contributors may be used to endorse or promote
//   products derived from this software without specific prior written
//   permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
// A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
// LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

class TypeTest {
  @Test
  void string() {
    // a regular one
    assertThat(Type.string(Type.CNAME)).isEqualTo("CNAME");

    // one that doesn't exist
    assertThat(Type.string(65535)).startsWith("TYPE");

    assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> Type.string(-1));
  }

  @Test
  void value() {
    // regular one
    assertThat(Type.value("MAILB")).isEqualTo(Type.MAILB);

    // one thats undefined but within range
    assertThat(Type.value("TYPE300")).isEqualTo(300);

    // something that unknown
    assertThat(Type.value("THIS IS DEFINITELY UNKNOWN")).isEqualTo(-1);

    // empty string
    assertThat(Type.value("")).isEqualTo(-1);
  }

  @Test
  void value_2arg() {
    assertThat(Type.value("301", true)).isEqualTo(301);
  }

  @Test
  void value_2arg_outOfRange() {
    assertThat(Type.value("TYPE65536", true)).isEqualTo(-1);
  }

  @Test
  void registeredIanaTypes() {
    String[] names = {
      "DELEGPARAM",
      "DSYNC",
      "HHIT",
      "BRID",
      "UNECE",
      "ISO",
      "NXNAME",
      "RESINFO",
      "WALLET",
      "CLA",
      "IPN",
      "AIDISCA",
      "AIINDEX",
      "DELEG"
    };
    int[] values = {
      Type.DELEGPARAM,
      Type.DSYNC,
      Type.HHIT,
      Type.BRID,
      Type.UNECE,
      Type.ISO,
      Type.NXNAME,
      Type.RESINFO,
      Type.WALLET,
      Type.CLA,
      Type.IPN,
      Type.AIDISCA,
      Type.AIINDEX,
      Type.DELEG
    };

    for (int i = 0; i < names.length; i++) {
      assertThat(Type.string(values[i])).isEqualTo(names[i]);
      assertThat(Type.value(names[i])).isEqualTo(values[i]);
    }
  }

  @Test
  void isRR() {
    assertThat(Type.isRR(Type.CNAME)).isTrue();
    assertThat(Type.isRR(Type.IXFR)).isFalse();
    assertThat(Type.isRR(Type.NXNAME)).isFalse();
  }

  private static final int MYTXT = 65534;
  private static final String MYTXTName = "MYTXT";

  private static class MYTXTRecord extends TXTBase {
    MYTXTRecord() {}

    public MYTXTRecord(Name name, int dclass, long ttl, List<String> strings) {
      super(name, MYTXT, dclass, ttl, strings);
    }

    public MYTXTRecord(Name name, int dclass, long ttl, String string) {
      super(name, MYTXT, dclass, ttl, string);
    }
  }

  private static class TXTRecordReplacement extends TXTBase {
    TXTRecordReplacement() {}

    public TXTRecordReplacement(Name name, int dclass, long ttl, List<String> strings) {
      super(name, Type.TXT, dclass, ttl, strings);
    }

    public TXTRecordReplacement(Name name, int dclass, long ttl, String string) {
      super(name, Type.TXT, dclass, ttl, string);
    }
  }

  @Test
  void checkCustomRecords() throws Exception {
    // test "private use" record

    Type.register(MYTXT, MYTXTName, MYTXTRecord::new);
    Name testOwner = Name.fromConstantString("example.");
    MYTXTRecord testRecord = new MYTXTRecord(testOwner, DClass.IN, 3600, "hello world");

    byte[] wireData = testRecord.toWire(Section.ANSWER);
    Record customRecord = Record.fromWire(new DNSInput(wireData), Section.ANSWER, false);
    assertThat(customRecord.getClass()).isEqualTo(MYTXTRecord.class);
    assertThat(customRecord.getType()).isEqualTo(MYTXT);

    byte[] textData = testRecord.toString().getBytes(StandardCharsets.US_ASCII);
    try (Master m = new Master(new ByteArrayInputStream(textData))) {
      customRecord = m.nextRecord();
      assertThat(customRecord).isNotNull();
      assertThat(customRecord.getClass()).isEqualTo(MYTXTRecord.class);
      assertThat(customRecord.getType()).isEqualTo(MYTXT);
    }

    Type.register(MYTXT, MYTXTName, null);
    customRecord = Record.fromWire(new DNSInput(wireData), Section.ANSWER, false);
    assertThat(customRecord.getClass()).isEqualTo(UNKRecord.class);
    assertThat(customRecord.getType()).isEqualTo(MYTXT);

    // test implementation replacement

    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> Type.register(Type.TXT, "SOA", TXTRecordReplacement::new));

    Type.register(Type.TXT, "TXT", TXTRecordReplacement::new);
    TXTRecord testRecord2 = new TXTRecord(testOwner, DClass.IN, 3600, "howdy");
    wireData = testRecord2.toWire(Section.ANSWER);
    customRecord = Record.fromWire(new DNSInput(wireData), Section.ANSWER, false);
    assertThat(customRecord.getClass()).isEqualTo(TXTRecordReplacement.class);
    assertThat(customRecord.getType()).isEqualTo(Type.TXT);

    byte[] textData2 = testRecord2.toString().getBytes(StandardCharsets.US_ASCII);
    try (Master m2 = new Master(new ByteArrayInputStream(textData2))) {
      customRecord = m2.nextRecord();
      assertThat(customRecord).isNotNull();
      assertThat(customRecord.getClass()).isEqualTo(TXTRecordReplacement.class);
      assertThat(customRecord.getType()).isEqualTo(Type.TXT);
    } finally {
      // restore default implementation as needed by other tests
      Type.register(Type.TXT, "TXT", TXTRecord::new);
    }
  }
}

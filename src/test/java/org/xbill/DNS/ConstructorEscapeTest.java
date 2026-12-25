// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class ConstructorEscapeTest {
  private static final Name NAME = Name.fromConstantString("example.com.");
  private static final Record RECORD = Record.newRecord(NAME, Type.A, DClass.IN, 60);

  private static class DerivedRRset extends RRset {
    DerivedRRset(Record record) {
      super(record);
    }

    DerivedRRset(Record... records) {
      super(records);
    }

    DerivedRRset(Iterable<Record> records) {
      super(records);
    }

    @Override
    public void addRR(Record record) {
      throw new AssertionError("constructor called overridden addRR");
    }
  }

  @Test
  void rrsetConstructorsDoNotDispatchToSubclass() {
    assertThat(new DerivedRRset(RECORD).first()).isEqualTo(RECORD);
    assertThat(new DerivedRRset(new Record[] {RECORD}).first()).isEqualTo(RECORD);
    assertThat(new DerivedRRset(Arrays.asList(RECORD)).first()).isEqualTo(RECORD);
  }

  @Test
  void cacheConstructorDoesNotDispatchToSubclass() throws IOException {
    byte[] data = "example.com. 60 IN A 192.0.2.1\n".getBytes(StandardCharsets.US_ASCII);
    Cache cache =
        new Cache(new ByteArrayInputStream(data)) {
          @Override
          public synchronized void addRecord(Record record, int credibility) {
            throw new AssertionError("constructor called overridden addRecord");
          }
        };
    assertThat(cache.lookupRecords(NAME, Type.A, Credibility.HINT).isSuccessful()).isTrue();
  }

  @Test
  void updateConstructorDoesNotDispatchToSubclass() {
    Update update =
        new Update(NAME) {
          @Override
          public Header getHeader() {
            throw new AssertionError("constructor called overridden getHeader");
          }

          @Override
          public void addRecord(Record record, int section) {
            throw new AssertionError("constructor called overridden addRecord");
          }
        };
    assertThat(update.getQuestion().getName()).isEqualTo(NAME);
  }

  @Test
  void gposConstructorDoesNotDispatchToSubclass() {
    GPOSRecord record =
        new GPOSRecord(NAME, DClass.IN, 60, "12", "34", "56") {
          @Override
          public double getLongitude() {
            throw new AssertionError("constructor called overridden getLongitude");
          }

          @Override
          public double getLatitude() {
            throw new AssertionError("constructor called overridden getLatitude");
          }
        };
    assertThat(record.getAltitude()).isEqualTo(56);
  }
}

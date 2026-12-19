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

import org.junit.jupiter.api.Test;

class SerialTest {
  @Test
  void compare_NegativeArg1() {
    long arg1 = -1;
    long arg2 = 1;
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> Serial.compare(arg1, arg2));
  }

  @Test
  void compare_OOBArg1() {
    long arg1 = 0xFFFFFFFFL + 1;
    long arg2 = 1;
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> Serial.compare(arg1, arg2));
  }

  @Test
  void compare_NegativeArg2() {
    long arg1 = 1;
    long arg2 = -1;
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> Serial.compare(arg1, arg2));
  }

  @Test
  void compare_OOBArg2() {
    long arg1 = 1;
    long arg2 = 0xFFFFFFFFL + 1;
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> Serial.compare(arg1, arg2));
  }

  @Test
  void compare_Arg1Greater() {
    long arg1 = 10;
    long arg2 = 9;
    int ret = Serial.compare(arg1, arg2);
    assertThat(ret).isGreaterThan(0);
  }

  @Test
  void compare_Arg2Greater() {
    long arg1 = 9;
    long arg2 = 10;
    int ret = Serial.compare(arg1, arg2);
    assertThat(ret).isLessThan(0);
  }

  @Test
  void compare_ArgsEqual() {
    long arg1 = 10;
    long arg2 = 10;
    int ret = Serial.compare(arg1, arg2);
    assertThat(ret).isZero();
  }

  @Test
  void compare_boundary() {
    // From rfc1982, 5.1
    // The simplest meaningful serial number space has SERIAL_BITS == 2.  In
    // this space, the integers that make up the serial number space are 0,
    // 1, 2, and 3.  That is, 3 == 2^SERIAL_BITS - 1.
    //
    // In this space, the largest integer that it is meaningful to add to a
    // sequence number is 2^(SERIAL_BITS - 1) - 1, or 1.
    //
    // Then, as defined 0+1 == 1, 1+1 == 2, 2+1 == 3, and 3+1 == 0.
    // Further, 1 > 0, 2 > 1, 3 > 2, and 0 > 3.  It is undefined whether
    // 2 > 0 or 0 > 2, and whether 1 > 3 or 3 > 1.
    //
    // -> In this example: 0xFFFFFFFFL < 0

    long arg1 = 0xFFFFFFFFL;
    long arg2 = 0;

    int ret = Serial.compare(arg1, arg2);
    assertThat(ret).isEqualTo(-1);

    ret = Serial.compare(arg2, arg1);
    assertThat(ret).isOne();
  }

  @Test
  void increment_NegativeArg() {
    long arg = -1;
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> Serial.increment(arg));
  }

  @Test
  void increment_OOBArg() {
    long arg = 0xFFFFFFFFL + 1;
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> Serial.increment(arg));
  }

  @Test
  void increment_reset() {
    long arg = 0xFFFFFFFFL;
    long ret = Serial.increment(arg);
    assertThat(ret).isOne();
  }

  @Test
  void increment_normal() {
    long arg = 10;
    long ret = Serial.increment(arg);
    assertThat(ret).isEqualTo(arg + 1);
  }
}

/*
 * Which clock an absolute FUTEX_WAIT_BITSET deadline is read on
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Linux reads the deadline on CLOCK_MONOTONIC unless FUTEX_CLOCK_REALTIME is
 * set. Read as realtime, a monotonic deadline lies decades in the past, so the
 * wait times out at once and a glibc, libuv or Rust waiter spins at full CPU
 * for as long as it meant to sleep. The word always matches here, so only the
 * deadline can end a wait, and the assertion is how long the call took.
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#include <linux/futex.h>

#include "raw-syscall.h"
#include "test-harness.h"

int passes = 0, fails = 0;

#define BITSET_OP (FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG)
#define BITSET_REALTIME_OP (BITSET_OP | FUTEX_CLOCK_REALTIME)

/* Long enough that an immediate return is unmistakable, short enough that the
 * file runs in about a second. The lower bound allows for a timer that fires a
 * little early; the upper one for a loaded host.
 */
#define HOLD_NS 250000000LL
#define HOLD_MIN_NS 200000000LL
#define HOLD_MAX_NS 3000000000LL
#define PROMPT_NS 100000000LL

static int64_t ns_of(const struct timespec *t)
{
    return (int64_t) t->tv_sec * 1000000000LL + t->tv_nsec;
}

static struct timespec ts_of(int64_t ns)
{
    struct timespec t = {(time_t) (ns / 1000000000LL),
                         (long) (ns % 1000000000LL)};
    return t;
}

/* Wait on a word that matches, until deadline_ns on whichever clock op names.
 * Reports the raw return in *ret and how long the call took on CLOCK_MONOTONIC.
 */
static int64_t timed_wait(int op, int64_t deadline_ns, long *ret)
{
    static int word = 1;
    struct timespec dl = ts_of(deadline_ns), t0, t1;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    *ret = raw_syscall6(__NR_futex, (long) &word, op, 1, (long) &dl, 0,
                        FUTEX_BITSET_MATCH_ANY);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    return ns_of(&t1) - ns_of(&t0);
}

static int64_t now_ns(clockid_t clock)
{
    struct timespec t;

    clock_gettime(clock, &t);
    return ns_of(&t);
}

int main(void)
{
    long ret;
    int64_t took;

    TEST("future monotonic deadline holds");
    took = timed_wait(BITSET_OP, now_ns(CLOCK_MONOTONIC) + HOLD_NS, &ret);
    EXPECT_TRUE(ret == -ETIMEDOUT && took >= HOLD_MIN_NS && took < HOLD_MAX_NS,
                "returned before a monotonic deadline passed");

    TEST("future realtime deadline holds");
    took = timed_wait(BITSET_REALTIME_OP, now_ns(CLOCK_REALTIME) + HOLD_NS, &ret);
    EXPECT_TRUE(ret == -ETIMEDOUT && took >= HOLD_MIN_NS && took < HOLD_MAX_NS,
                "returned before a realtime deadline passed");

    TEST("past monotonic deadline is prompt");
    took = timed_wait(BITSET_OP, now_ns(CLOCK_MONOTONIC) - 1000000000LL, &ret);
    EXPECT_TRUE(ret == -ETIMEDOUT && took < PROMPT_NS,
                "a past monotonic deadline did not time out at once");

    TEST("past realtime deadline is prompt");
    took = timed_wait(BITSET_REALTIME_OP, now_ns(CLOCK_REALTIME) - 1000000000LL, &ret);
    EXPECT_TRUE(ret == -ETIMEDOUT && took < PROMPT_NS,
                "a past realtime deadline did not time out at once");

    SUMMARY("test-futex-clock");
    return fails ? 1 : 0;
}

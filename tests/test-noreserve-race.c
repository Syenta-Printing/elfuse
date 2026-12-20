/*
 * Concurrent first touch of a MAP_NORESERVE block
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Several threads fault on the same untouched 2 MiB block at once, each storing
 * to its own page. The block is zero-filled on the first touch only; a sibling
 * whose fault was queued behind it must not fill it again over those stores.
 *
 * Syscalls exercised: mmap(222), munmap(215), clone(220), futex(98)
 */

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/mman.h>

#include "test-harness.h"

#define THREADS 8
#define ROUNDS 200
#define BLOCK (2UL << 20)
#define PAGE 4096UL

int passes = 0, fails = 0;

static _Atomic int round_no;
static _Atomic int arrived;
static uint8_t *volatile block;

static volatile uint64_t *slot_of(uintptr_t id)
{
    /* Pages spread across the block, so no two threads share one. */
    return (volatile uint64_t *) (block + (id * 61 + 7) % (BLOCK / PAGE) * PAGE);
}

static void *toucher(void *arg)
{
    uintptr_t id = (uintptr_t) arg;
    for (int r = 1; r <= ROUNDS; r++) {
        while (atomic_load_explicit(&round_no, memory_order_acquire) != r)
            ;
        *slot_of(id) = ((uint64_t) r << 8) | (id + 1);
        atomic_fetch_add_explicit(&arrived, 1, memory_order_release);
    }
    return NULL;
}

int main(void)
{
    printf("test-noreserve-race: concurrent MAP_NORESERVE first touch\n");

    pthread_t tids[THREADS];
    for (uintptr_t i = 0; i < THREADS; i++)
        pthread_create(&tids[i], NULL, toucher, (void *) i);

    int lost_rounds = 0;
    for (int r = 1; r <= ROUNDS; r++) {
        uint8_t *m = mmap(NULL, 2 * BLOCK, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (m == MAP_FAILED) {
            FAIL("mmap");
            break;
        }
        block = (uint8_t *) (((uintptr_t) m + BLOCK - 1) & ~(BLOCK - 1));

        atomic_store_explicit(&arrived, 0, memory_order_relaxed);
        atomic_store_explicit(&round_no, r, memory_order_release);
        while (atomic_load_explicit(&arrived, memory_order_acquire) != THREADS)
            ;

        for (uintptr_t i = 0; i < THREADS; i++) {
            if (*slot_of(i) != (((uint64_t) r << 8) | (i + 1))) {
                lost_rounds++;
                break;
            }
        }
        munmap(m, 2 * BLOCK);
    }

    for (int i = 0; i < THREADS; i++)
        pthread_join(tids[i], NULL);

    TEST("first-touch stores survive");
    if (lost_rounds)
        printf("(%d of %d rounds lost a store) ", lost_rounds, ROUNDS);
    if (lost_rounds == 0)
        PASS();
    else
        FAIL("a sibling's lazy fault zeroed the block again");

    SUMMARY("test-noreserve-race");
    return fails ? 1 : 0;
}

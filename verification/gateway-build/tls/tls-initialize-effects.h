// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* HyperWatch finite initializer ordering. AGPL-3.0-only. No timer renewal or I/O here. */
#ifndef HYPERWATCH_TLS_INITIALIZE_EFFECTS_H
#define HYPERWATCH_TLS_INITIALIZE_EFFECTS_H
#include <stddef.h>
#include <stdint.h>
/* This helper runs once and cannot be repeated, so a very busy server gets more
 * time here than for a TLS handshake. Its caller has a longer limit. */
#define HW_INIT_MILLISECONDS 30000
static int hw_init_observe(int64_t accepted, int64_t now, int64_t* observed,
        int* failed) {
    if (failed == NULL || *failed)
        return 0;
    if (observed == NULL || accepted < 0 || *observed < accepted || now < *observed
            || now - accepted >= HW_INIT_MILLISECONDS) {
        *failed = 1;
        return 0;
    }
    *observed = now;
    return 1;
}
typedef int (*hw_init_effect)(void*);
/* Each callback owns an effect before returning. A late or uncertain effect
 * stays owned for cleanup; it never authorizes the following operation. The
 * actual caller's fence uses its one original accepted monotonic timestamp. */
static int hw_init_sequence(void* context, hw_init_effect fence,
        const hw_init_effect* operations, size_t count) {
    if (context == NULL || fence == NULL || operations == NULL || count == 0)
        return 0;
    for (size_t i = 0; i < count; i++) {
        if (operations[i] == NULL || !fence(context)
                || !operations[i](context) || !fence(context))
            return 0;
    }
    return 1;
}
#endif

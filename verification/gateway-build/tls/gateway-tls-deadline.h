// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* HyperWatch private bundle policy. AGPL-3.0-only, see repository LICENSE. */
#ifndef HYPERWATCH_TLS_DEADLINE_H
#define HYPERWATCH_TLS_DEADLINE_H
#include <stdint.h>
#include <limits.h>
/* Return remaining milliseconds, or -1. No clock/reset/factory authority. */
static int hw_tls_remaining(int64_t accepted, int64_t now) {
    if (accepted < 0 || accepted > INT64_MAX - 5000 || now < accepted
            || now - accepted >= 5000)
        return -1;
    return (int) (5000 - (now - accepted));
}
static int hw_tls_observe(int64_t accepted,int64_t now,int64_t* last) {
    if(last==0)return -1;
    int remaining=hw_tls_remaining(accepted,now);
    if(*last<accepted || now<*last || remaining<1){*last=-1;return -1;}
    *last=now;return remaining;
}
#endif

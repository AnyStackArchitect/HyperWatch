// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* Small limits for storage-limits.c and print-limits.c only. The gateway uses those in fs.h. This
 * file comes before config.h, so it must not include anything. */
#define GUAC_RDP_STORAGE_ROOT "/build/transfer-smoke-root"
#define GUAC_RDP_STORAGE_TOTAL (UINT64_C(10) << 20)
#define GUAC_RDP_STORAGE_SESSION (UINT64_C(4) << 20)
#define GUAC_RDP_STORAGE_PRINT_JOB (UINT64_C(3) << 20)
#define GUAC_RDP_STORAGE_PRINT_RESERVED ((UINT64_C(3) << 20) + (UINT64_C(128) << 10))
#define GUAC_RDP_STORAGE_STEP (UINT64_C(1) << 20)
#define GUAC_RDP_STORAGE_ENTRIES 60

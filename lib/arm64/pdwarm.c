/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* pd_run_warm: pd_run once more, for what the JIT has not translated yet
 * (pdrun.h, "heat"). One source, compiled twice, and not one function that
 * asks which it is: the tier is the default engine, and the count would cost it
 * a few percent on code that branches a lot. */
#define PD_WARM 1
#include "pdrun.c"

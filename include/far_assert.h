/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2023-2026 James Tirta Halim <tirtajames45 at gmail dot com> */

#ifndef FAR_ASSERT_H
#define FAR_ASSERT_H

#include <stdio.h>
#include <stdlib.h>

/* Debug-only contract check. Disabled by default; test builds opt in with
 * ENABLE_ASSERTS. cond is evaluated exactly once when asserts are enabled
 * and not at all otherwise, so it must be free of side effects. Failure
 * reports file:line:function and the expression, then aborts. */
#if defined(ENABLE_ASSERTS)
#define FAR_ASSERT(cond)                                                        \
	do {                                                                    \
		if (!(cond)) {                                                  \
			fprintf(stderr, "%s:%d: %s: Assertion '%s' failed.\n",   \
			        __FILE__, __LINE__, __func__, #cond);            \
			abort();                                                \
		}                                                               \
	} while (0)
#else
#define FAR_ASSERT(cond) ((void)0)
#endif

#endif /* FAR_ASSERT_H */

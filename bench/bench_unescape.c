/* SPDX-License-Identifier: MIT */
/* Benchmark: jstr_unescape_copy — full copy+unescape vs dirty-flag skip.
 *
 * Measures the cost of unescape on every redraw (current approach)
 * vs skipping the copy+unescape when only non-Find/Rplc fields changed. */

#include "common.h"
#include <string.h>
#include <ctype.h>

/* Simulate unescape: process \t, \n, \r, etc. in-place. Returns new length. */
static size_t
unescape_inplace(char *s, size_t len)
{
	char *dst = s;
	const char *src = s;
	const char *end = s + len;
	while (src < end) {
		if (*src == '\\' && src + 1 < end) {
			switch (src[1]) {
			case 't':  *dst++ = '\t'; src += 2; break;
			case 'n':  *dst++ = '\n'; src += 2; break;
			case 'r':  *dst++ = '\r'; src += 2; break;
			case 'b':  *dst++ = '\b'; src += 2; break;
			case 'f':  *dst++ = '\f'; src += 2; break;
			case 'v':  *dst++ = '\v'; src += 2; break;
			case '\\': *dst++ = '\\'; src += 2; break;
			default:   *dst++ = *src++; break;
			}
		} else {
			*dst++ = *src++;
		}
	}
	return (size_t)(dst - s);
}

/* Simulate jstr_unescape_copy: malloc + memcpy + unescape. */
static size_t
unescape_copy_full(char *dst, size_t dst_cap, const char *src, size_t src_len)
{
	if (src_len > dst_cap)
		src_len = dst_cap;
	memcpy(dst, src, src_len);
	return unescape_inplace(dst, src_len);
}

int
main(void)
{
	printf("=== Benchmark: unescape_copy vs dirty-flag skip ===\n\n");

	/* Typical find/replace strings are short (< 100 bytes) */
	const char *find_raw = "\\thello\\nworld\\t";
	const size_t find_len = strlen(find_raw);
	const char *rplc_raw = "\\rfoo\\\\bar\\n";
	const size_t rplc_len = strlen(rplc_raw);

	char find_buf[256];
	char rplc_buf[256];

	/* --- Full copy + unescape (current) --- */
	BENCH_BEGIN("Full copy+unescape (100K redraws, find only)");
	BENCH_RUN(100, {
		for (int i = 0; i < 100000; ++i) {
			unescape_copy_full(find_buf, sizeof(find_buf), find_raw, find_len);
		}
	})
	BENCH_END();

	BENCH_BEGIN("Full copy+unescape (100K redraws, find + rplc)");
	BENCH_RUN(100, {
		for (int i = 0; i < 100000; ++i) {
			unescape_copy_full(find_buf, sizeof(find_buf), find_raw, find_len);
			unescape_copy_full(rplc_buf, sizeof(rplc_buf), rplc_raw, rplc_len);
		}
	})
	BENCH_END();

	/* --- Dirty flag: only copy+unescape when needed --- */
	BENCH_BEGIN("Dirty flag skip (100K redraws, no change)");
	BENCH_RUN(100, {
		int find_dirty = 0;
		int rplc_dirty = 0;
		for (int i = 0; i < 100000; ++i) {
			/* Simulate: only Files/Include/Exclude field edited */
			if (find_dirty) {
				unescape_copy_full(find_buf, sizeof(find_buf), find_raw, find_len);
				find_dirty = 0;
			}
			if (rplc_dirty) {
				unescape_copy_full(rplc_buf, sizeof(rplc_buf), rplc_raw, rplc_len);
				rplc_dirty = 0;
			}
		}
	})
	BENCH_END();

	/* --- Dirty flag with actual change (every 10th redraw) --- */
	BENCH_BEGIN("Dirty flag (find changes every 10th redraw)");
	BENCH_RUN(100, {
		int find_dirty = 0;
		int rplc_dirty = 0;
		for (int i = 0; i < 100000; ++i) {
			if (i % 10 == 0)
				find_dirty = 1;
			if (find_dirty) {
				unescape_copy_full(find_buf, sizeof(find_buf), find_raw, find_len);
				find_dirty = 0;
			}
			if (rplc_dirty) {
				unescape_copy_full(rplc_buf, sizeof(rplc_buf), rplc_raw, rplc_len);
				rplc_dirty = 0;
			}
		}
	})
	BENCH_END();

	/* --- Longer strings (200 bytes, simulating user typing) --- */
	const char *long_find = "\\t\\tfunction\\n\\treturn\\tvalue;\\r\\n\\0";
	const size_t long_find_len = strlen(long_find);
	char long_buf[512];

	BENCH_BEGIN("Full copy+unescape (long string, 100K)");
	BENCH_RUN(100, {
		for (int i = 0; i < 100000; ++i)
			unescape_copy_full(long_buf, sizeof(long_buf), long_find, long_find_len);
	})
	BENCH_END();

	BENCH_BEGIN("Dirty flag skip (long string, no change, 100K)");
	BENCH_RUN(100, {
		int dirty = 0;
		for (int i = 0; i < 100000; ++i) {
			if (dirty) {
				unescape_copy_full(long_buf, sizeof(long_buf), long_find, long_find_len);
				dirty = 0;
			}
		}
	})
	BENCH_END();

	return 0;
}

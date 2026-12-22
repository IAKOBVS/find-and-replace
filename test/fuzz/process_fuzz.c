/* SPDX-License-Identifier: MIT */
/* libFuzzer harness for the pure process.c core: process_buffer_compute
 * (fixed-string and regex), far_compile backreference validation, and the
 * FIND/REPLACE unescape path (jstr_unescape_p).
 *
 * Input layout: one selector byte, then up to three NUL-separated fields
 * (FIND, REPLACE, SUBJECT). Missing fields are empty.
 *   selector bit 0: regex mode (else fixed string)
 *   selector bit 1: global (n = SIZE_MAX) instead of first-only
 *   selector bit 2: unescape FIND and REPLACE first
 *   selector bit 3: also exercise the already-compiled no-op path
 */
#include "unit_harness.h"
#include "../../src/process.c"

#include <stdint.h>

#define FIELD_MAX 4096

static size_t
field_cut(const uint8_t *p, size_t len)
{
	return len > FIELD_MAX ? FIELD_MAX : len;
}

static void
copy_field(char *dst, const uint8_t *src, size_t len)
{
	if (len > 0)
		memcpy(dst, src, len);
	dst[len] = '\0';
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1)
		return 0;
	const unsigned sel = data[0];
	const uint8_t *p = data + 1;
	size_t rem = size - 1;
	const uint8_t *field[3] = { p, p, p };
	size_t flen[3] = { 0, 0, 0 };

	for (int i = 0; i < 3 && rem > 0; ++i) {
		const uint8_t *nul = memchr(p, '\0', rem);
		const size_t len = field_cut(p, nul ? (size_t)(nul - p) : rem);
		field[i] = p;
		flen[i] = len;
		if (!nul) {
			p += rem;
			rem = 0;
		} else {
			const size_t adv = (size_t)(nul - p) + 1;
			p += adv;
			rem -= adv;
		}
	}

	char find[FIELD_MAX + 1], rplc[FIELD_MAX + 1], subject[FIELD_MAX + 1];
	copy_field(find, field[0], flen[0]);
	copy_field(rplc, field[1], flen[1]);
	copy_field(subject, field[2], flen[2]);
	size_t find_len = flen[0], rplc_len = flen[1], subject_len = flen[2];

	if (sel & 4) {
		find_len = strlen(jstr_unescape_p(find));
		rplc_len = strlen(jstr_unescape_p(rplc));
	}

	memset(&G, 0, sizeof G);
	G.n = (sel & 2) ? (size_t)-1 : 1;
	G.mode = (sel & 1) ? MODE_USE_REGEX : 0;

	jstr_twoway_ty t;
	memset(&t, 0, sizeof t);
	char err[256];

	/* Compile with an empty replacement first: if the pattern is invalid
	 * regcomp fails and no regex is live, so nothing may be freed. */
	if (far_compile(&t, find, find_len, "", 0, 1, err, sizeof err) != JSTR_RET_SUCC)
		return 0;
	const int regex_live = (G.mode & MODE_USE_REGEX) && find_len > 0;
	/* Recompile with the real replacement to run backreference validation. */
	if (far_compile(&t, find, find_len, rplc, rplc_len, 1, err, sizeof err) != JSTR_RET_SUCC) {
		if (regex_live)
			jstr_re_free(&G.regex);
		return 0;
	}
	/* Optional third call: the already-compiled no-op path. */
	if (sel & 8)
		(void)far_compile(&t, find, find_len, rplc, rplc_len, 0, err, sizeof err);

	if ((G.mode & MODE_USE_REGEX) && find_len == 0)
		return 0;

	jstr_ty buf = JSTR_INIT;
	if (jstr_append_len_j(&buf, subject, subject_len) == JSTR_RET_SUCC) {
		size_t changed = 0;
		(void)process_buffer_compute(&t, &buf, find, find_len, rplc, rplc_len, &changed);
	}
	jstr_free_j(&buf);
	if (regex_live)
		jstr_re_free(&G.regex);
	return 0;
}

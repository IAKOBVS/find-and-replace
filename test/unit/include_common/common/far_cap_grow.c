#include "unit_harness.h"


int
main(void)
{
	size_t cap = 0;

	/* Empty container starts at min_cap. */
	CHECK(far_cap_grow(&cap, 8, sizeof(int), 1) == 0);
	CHECK(cap == 8);

	/* Already large enough: unchanged. */
	CHECK(far_cap_grow(&cap, 8, sizeof(int), 8) == 0);
	CHECK(cap == 8);

	/* Exact need stays, need + 1 doubles. */
	CHECK(far_cap_grow(&cap, 8, sizeof(int), 9) == 0);
	CHECK(cap == 16);
	CHECK(far_cap_grow(&cap, 8, sizeof(int), 16) == 0);
	CHECK(cap == 16);
	CHECK(far_cap_grow(&cap, 8, sizeof(int), 17) == 0);
	CHECK(cap == 32);

	/* Doubling overflow: cap unchanged on failure. */
	cap = SIZE_MAX / 2 + 1;
	CHECK(far_cap_grow(&cap, 8, 1, SIZE_MAX) == -1);
	CHECK(cap == SIZE_MAX / 2 + 1);

	/* Element-size overflow: cap would be large enough but cap * elem wraps. */
	cap = SIZE_MAX / 4;
	CHECK(far_cap_grow(&cap, 8, 8, SIZE_MAX / 4) == -1);
	CHECK(cap == SIZE_MAX / 4);
	/* Same cap with elem_size 4 fits exactly. */
	CHECK(far_cap_grow(&cap, 8, 4, SIZE_MAX / 4) == 0);
	CHECK(cap == SIZE_MAX / 4);

	/* Zero element size and zero min_cap are rejected. */
	cap = 0;
	CHECK(far_cap_grow(&cap, 8, 0, 1) == -1);
	CHECK(cap == 0);
	CHECK(far_cap_grow(&cap, 0, 4, 1) == -1);
	CHECK(cap == 0);

	/* A need of zero never grows. */
	cap = 4;
	CHECK(far_cap_grow(&cap, 8, 4, 0) == 0);
	CHECK(cap == 4);

	SPEC_SYMBOL(far_cap_grow);
	UNIT_DONE();
}

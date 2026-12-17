/* SPDX-License-Identifier: MIT */
#include "pipeline_core_case.h"

int
tsan_stress_stress_rounds_case(int argc, char **argv)
{
	int before = integration_failures;
	jstr_twoway_ty twoway;
	int rounds = argc > 2 ? atoi(argv[2]) : 20;
	int round;

	if (rounds < 1)
		rounds = 1;
	if (rounds > 100)
		rounds = 100;
	memset(&twoway, 0, sizeof twoway);
	jstr_memmem_comp(&twoway, "a", 1);
	pipeline_shutdown();
	for (round = 0; round < rounds; ++round)
		CHECK(run_round((size_t)round, (size_t)(round % 4) + 1, &twoway) == 0);
	pipeline_shutdown();
	return integration_failures != before;
}

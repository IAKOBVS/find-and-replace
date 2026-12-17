/* SPDX-License-Identifier: MIT */
#include "pipeline_core_case.h"

int
pipeline_unit_mem_root_three_workers_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	CHECK(run_mem_root(3) == 0);
case_done:
	return integration_failures != before;
}

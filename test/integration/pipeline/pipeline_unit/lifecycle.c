/* SPDX-License-Identifier: MIT */
#include "pipeline_core_case.h"

int
pipeline_unit_lifecycle_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	pipeline_shutdown();
	CHECK(pipeline_start() == 0);
	CHECK(pipeline_start() == 0);
	pipeline_shutdown();
	pipeline_shutdown();

case_done:
	return integration_failures != before;
}

/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_literal_backref_pair() {\n"
    "\ttd=$1\n"
    "\tno_group=$(printf 'foo\\n' | \"$PROG\" foo '\\\\\\\\1' -R -E 2>/dev/null)\n"
    "\tno_group_rc=$?\n"
    "\twith_group=$(printf 'foo\\n' | \"$PROG\" '(foo)' '\\\\\\\\1' -R -E 2>/dev/null)\n"
    "\twant='\\\\1'\n"
    "\tif [ \"$no_group_rc\" -eq 0 ] && [ \"$no_group\" = \"$want\" ] && [ \"$with_group\" = \"$want\" ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: want [$want] no_group=[$no_group] rc=$no_group_rc with_group=[$with_group]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_literal_backref_pair \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_literal_backref_pair_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_literal_backref_pair", case_script);
}

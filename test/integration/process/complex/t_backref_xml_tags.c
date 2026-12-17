/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_backref_xml_tags() {\n"
    "\ttd=$1; out=$(printf '<div>content</div>\\n' | \"$PROG\" '<([a-z]+)>(.*)</\\\\1>' '[\\\\1: \\\\2]' -RE 2>/dev/null)\n"
    "\t[ \"$out\" = '[div: content]' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [[div: content]] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_backref_xml_tags \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_backref_xml_tags_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_backref_xml_tags", case_script);
}

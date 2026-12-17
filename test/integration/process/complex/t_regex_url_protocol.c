/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_regex_url_protocol() {\n"
    "\ttd=$1; out=$(printf 'https://www.example.com\\n' | \"$PROG\" '^(https?)://(www\\.)?([a-z0-9-]+)\\.([a-z]+)$' 'Proto:\\\\1 Domain:\\\\3 Ext:\\\\4' -RE 2>/dev/null)\n"
    "\t[ \"$out\" = 'Proto:https Domain:example Ext:com' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [Proto:https Domain:example Ext:com] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_regex_url_protocol \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_regex_url_protocol_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_regex_url_protocol", case_script);
}

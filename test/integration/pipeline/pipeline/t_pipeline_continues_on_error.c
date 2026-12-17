/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_continues_on_error() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'old\\n' > \"$td/sub/a\"\n"
    "\tprintf 'old\\n' > \"$td/sub/b\"\n"
    "\tchmod 000 \"$td/sub/b\"\n"
    "\tprintf 'old\\n' > \"$td/sub/c\"\n"
    "\trc=0; \"$PROG\" old new -i -r \"$td/sub\" > /dev/null 2> \"$td/err\" || rc=$?\n"
    "\tca=$(cat \"$td/sub/a\"); cb=$(cat \"$td/sub/b\" 2>/dev/null); cc=$(cat \"$td/sub/c\")\n"
    "\terr=$(cat \"$td/err\")\n"
    "\tcase \"$err\" in\n"
    "\t\t*\"file(s) failed during processing\"*) msg=1 ;;\n"
    "\t\t*) msg=0 ;;\n"
    "\tesac\n"
    "\tchmod 644 \"$td/sub/b\"\n"
    "\t[ \"$rc\" -ne 0 ] && [ \"$ca\" = 'new' ] && [ \"$cb\" != 'new' ] && [ \"$cc\" = 'new' ] && [ \"$msg\" -eq 1 ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc a[$ca] b[$cb] c[$cc] msg=$msg\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_continues_on_error \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_continues_on_error_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_continues_on_error", case_script);
}

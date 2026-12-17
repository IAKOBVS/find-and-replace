/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "PDRV=\"$PROG_DIR/tests/pty_drive\"\n"
    "\n"
    "pdrive() {\n"
    "\t\"$PDRV\" \"$@\" >/dev/null 2>&1\n"
    "}\n"
    "\n"
    "t_out_multiline() {\n"
    "\ttd=$1\n"
    "\tpdrive --prog /bin/printf --out \"$td/out\" --rc \"$td/rc\" -- /bin/printf 'line1\\nline2\\n'\n"
    "\tout=$(cat \"$td/out\" 2>/dev/null)\n"
    "\tr=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\tcase \"$out\" in\n"
    "\t\t*line1*line2*) [ \"$r\" = \"0\" ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$r\" > \"$td/result\" ;;\n"
    "\t\t*) echo \"FAIL: out=[$out], expected line1+line2\" > \"$td/result\" ;;\n"
    "\tesac\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_out_multiline \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_out_multiline_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_out_multiline", case_script);
}

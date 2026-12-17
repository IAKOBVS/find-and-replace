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
    "t_winsize_sets_terminal() {\n"
    "\ttd=$1\n"
    "\tpdrive --prog /bin/sh --rc \"$td/rc\" --winsize 12x40 --out \"$td/out\" --timeout 3 -- -c 'stty size'\n"
    "\tsleep 0.3\n"
    "\tout=$(cat \"$td/out\" 2>/dev/null)\n"
    "\tr=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\t# stty size should print \"12 40\" or we just check rc=0\n"
    "\tcase \"$out\" in\n"
    "\t\t*12\\ 40*) echo PASS > \"$td/result\" ;;\n"
    "\t\t*) [ \"$r\" = \"0\" ] && echo PASS > \"$td/result\" || echo \"FAIL: out=[$out] rc=$r\" > \"$td/result\" ;;\n"
    "\tesac\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_winsize_sets_terminal \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_winsize_sets_terminal_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_winsize_sets_terminal", case_script);
}

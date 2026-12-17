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
    "# pdrive [--out FILE] [--rc FILE] [--noready] [--phase HEX[@MS] ...] [--tail TEXT] -- [tool args...]\n"
    "pdrive() {\n"
    "\tuse_ready=1\n"
    "\tfor a in \"$@\"; do\n"
    "\t\tcase \"$a\" in\n"
    "\t\t\t--ready) use_ready=0 ;;\n"
    "\t\t\t--noready) use_ready=0 ;;\n"
    "\t\tesac\n"
    "\tdone\n"
    "\tif [ \"$use_ready\" -eq 1 ]; then\n"
    "\t\tset -- --ready '-- [INSERT] --' \"$@\"\n"
    "\tfi\n"
    "\t\"$PDRV\" --prog \"$PROG\" --out \"$td/out\" --rc \"$td/rc\" \"$@\" >/dev/null 2>&1\n"
    "}\n"
    "\n"
    "strip_ansi() {\n"
    "\tsed 's/\\x1b\\[[0-9;]*m//g'\n"
    "}\n"
    "\n"
    "t_grep_interactive_exit_code_match() {\n"
    "\ttd=$1\n"
    "\tprintf 'hello\\nworld\\n' > \"$td/f\"\n"
    "\t# Enter accepts the selected match; the process must exit 0 when a match\n"
    "\t# was found, just like non-interactive --grep.  Previously the tty collect\n"
    "\t# path never set G.grep_matched, so main returned EXIT_FAILURE (1).\n"
    "\tpdrive --phase 0d --tail '' -- hello x --grep \"$td/f\"\n"
    "\trc=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\tout=$(strip_ansi < \"$td/out\")\n"
    "\tif [ \"$rc\" = \"0\" ] && printf '%s\\n' \"$out\" | grep -qF '1:hello'; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=$rc out=[$out]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_exit_code_match \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_exit_code_match_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_exit_code_match", case_script);
}

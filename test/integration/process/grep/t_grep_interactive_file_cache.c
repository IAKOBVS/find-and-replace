/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    FAR_CASE_PTY_DRIVER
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
    "# Regression: G.grep_collect was set AFTER the file loop, so process_file\n"
    "# never cached files and the TUI opened with 0 matches.  Verify that files\n"
    "# on the command line are cached and the TUI shows correct match stats.\n"
    "t_grep_interactive_file_cache() {\n"
    "\ttd=$1\n"
    "\tprintf 'aaa\\nbbb\\naaa\\n' > \"$td/f1\"\n"
    "\tprintf 'ccc\\naaa\\n' > \"$td/f2\"\n"
    "pdrive --phase 0d --tail '' -- aaa x --grep \"$td/f1\" \"$td/f2\"\n"
    "\tout=$(strip_ansi < \"$td/out\")\n"
    "\t# Must have entered TUI (the marker was seen) and stats must show 3 matches 2 files\n"
    "\t# Line numbers are per-file: f1:1 aaa, f1:3 aaa, f2:2 aaa\n"
    "\tif printf '%s\\n' \"$out\" | grep -qF '3 matches, 2 files' && \\\n"
    "\t   printf '%s\\n' \"$out\" | grep -qF 'f1:1:aaa' && \\\n"
    "\t   printf '%s\\n' \"$out\" | grep -qF 'f1:3:aaa' && \\\n"
    "\t   printf '%s\\n' \"$out\" | grep -qF 'f2:2:aaa'; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: out=[$out]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_file_cache \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_file_cache_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_file_cache", case_script);
}

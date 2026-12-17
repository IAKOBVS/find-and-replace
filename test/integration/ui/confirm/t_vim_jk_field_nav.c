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
    "# Runs the tool under a pty, feeding --phase hex bytes (default 100ms sleep\n"
    "# before each; @MS overrides) and --tail literal text, capturing pty output to\n"
    "# $td/out and the child outcome (0 / 1 / sig:<N> / timeout) to $td/rc. Waits\n"
    "# for the TUI's '-- [INSERT] --' render by default (--noready disables).\n"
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
    "t_vim_jk_field_nav() {\n"
    "\ttd=$1\n"
    "\tgood=1\n"
    "\t# j: down to Replace, i inserts at cursor (clamped to end-1), type zz\n"
    "\tprintf 'hello world\\n' > \"$td/f1\"\n"
    "pdrive --phase 1b --phase 6a@150 --phase 69 --phase 7a --phase 7a --phase 0d --tail 'y\\n' -- 'hello' 'replacement' -c -i \"$td/f1\"\n"
    "\t[ \"$(cat \"$td/f1\")\" = 'replacemenzzt world' ] || good=0\n"
    "\t# k k j: up to Backup (wrap), down to Exclude... then j to Backup, type bak suffix\n"
    "\tprintf 'hello world\\n' > \"$td/f2\"\n"
    "pdrive --phase 1b --phase 6b@150 --phase 6b --phase 6a --phase 69 --phase 62616b --phase 0d --tail 'y\\n' -- 'hello' 'replacement' -c -i \"$td/f2\"\n"
    "\t[ \"$(cat \"$td/f2\")\" = 'replacement world' ] || good=0\n"
    "\t[ \"$(cat \"$td/f2bak\" 2>/dev/null)\" = 'hello world' ] || good=0\n"
    "\tif [ \"$good\" -eq 1 ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: f1=[$(cat \"$td/f1\")] f2=[$(cat \"$td/f2\")] f2bak=[$(cat \"$td/f2bak\" 2>/dev/null)]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_vim_jk_field_nav \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_vim_jk_field_nav_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_vim_jk_field_nav", case_script);
}

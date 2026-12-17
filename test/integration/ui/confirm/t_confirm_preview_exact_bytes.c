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
    "t_confirm_preview_exact_bytes() {\n"
    "\ttd=$1; printf 'XhelloX world\\n' > \"$td/f\"\n"
    "\t\"$PROG\" hello bye -c -i \"$td/f\" < /dev/null > \"$td/out\" 2>/dev/null\n"
    "\tred=$(printf '\\033[31m')\n"
    "\tgreen=$(printf '\\033[32m')\n"
    "\tneg=$(printf '\\033[7m')\n"
    "\tpos=$(printf '\\033[27m')\n"
    "\treset=$(printf '\\033[0m')\n"
    "\t{\n"
    "\t\tprintf '%s%s%s%s%s:%s1%s:X%shello%sX world\\n' \"$red\" \"$neg\" \"$td/f\" \"$pos\" \"$reset\" \"$red\" \"$reset\" \"$red\" \"$reset\"\n"
    "\t\tprintf '%s%s%s%s%s:%s1%s:X%sbye%sX world\\n' \"$green\" \"$neg\" \"$td/f\" \"$pos\" \"$reset\" \"$green\" \"$reset\" \"$green\" \"$reset\"\n"
    "\t\tprintf 'Confirm changes? [y/N]: '\n"
    "\t} > \"$td/exp\"\n"
    "\tcmp -s \"$td/out\" \"$td/exp\" && echo PASS > \"$td/result\" || echo \"FAIL: preview bytes changed; expected [$(od -An -tx1 -v \"$td/exp\")] got [$(od -An -tx1 -v \"$td/out\")]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_confirm_preview_exact_bytes \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_confirm_preview_exact_bytes_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_confirm_preview_exact_bytes", case_script);
}

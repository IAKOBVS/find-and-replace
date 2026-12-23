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
    "# Selecting a match retires the live root early. The second root reuses the\n"
    "# same stack root_ctx_ty, so the UI must wait for the first root's B workers\n"
    "# to leave before acking; otherwise the second root reinitializes storage the\n"
    "# workers still read (TSan: main.c:754 vs process.c:759). Acks are also\n"
    "# tagged per root generation, so the ack of a later Enter cannot retire the\n"
    "# next root before its UI command was served (ASan: stack-use-after-return\n"
    "# of far_ui_cmd_ty at terminal_ui_thread).\n"
    "t_grep_interactive_root_reuse_retire() {\n"
    "\ttd=$1\n"
    "\tmkdir -p \"$td/d1\" \"$td/d2\"\n"
    "\ti=1\n"
    "\twhile [ \"$i\" -le 4 ]; do\n"
    "\t\tawk 'BEGIN { for (j = 1; j <= 100000; j++) print \"hit line \" j }' > \"$td/d1/f$i\"\n"
    "\t\ti=$((i + 1))\n"
    "\tdone\n"
    "\tprintf 'hit two\\n' > \"$td/d2/g\"\n"
    "\tpdrive --phase 0d@0 --phase 04@5000 --tail '' -- hit x --grep -r \"$td/d1\" \"$td/d2\"\n"
    "\trc=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\tout=$(sed -n '/\\x1b\\[?1049l/,$p' \"$td/out\" | strip_ansi)\n"
    "\tif [ \"$rc\" = \"0\" ] && printf '%s\\n' \"$out\" | grep -qE ':[0-9]+:hit line'; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=$rc out=[$out]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_root_reuse_retire \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_root_reuse_retire_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_root_reuse_retire", case_script);
}

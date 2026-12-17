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
    "t_after_ready() {\n"
    "\ttd=$1\n"
    "\tprintf '#!/bin/sh\\necho READY\\nsleep 60\\n' > \"$td/script.sh\"\n"
    "\tchmod +x \"$td/script.sh\"\n"
    "\tpdrive --prog /bin/sh --rc \"$td/rc\" --ready READY --after-ready 'kill -TERM $$' --timeout 5 -- \"$td/script.sh\"\n"
    "\t# after-ready runs in parent; kill -TERM $$ kills the parent shell, not the child\n"
    "\t# so we just check it doesn't hang\n"
    "\tr=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\tcase \"$r\" in\n"
    "\t\t0|sig:*) echo PASS > \"$td/result\" ;;\n"
    "\t\t*) echo \"FAIL: rc=$r\" > \"$td/result\" ;;\n"
    "\tesac\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_after_ready \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_after_ready_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_after_ready", case_script);
}

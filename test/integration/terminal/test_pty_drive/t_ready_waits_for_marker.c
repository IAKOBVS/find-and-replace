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
    "t_ready_waits_for_marker() {\n"
    "\ttd=$1\n"
    "\tprintf '#!/bin/sh\\nsleep 0.2\\necho READY_MARKER\\nexit 0\\n' > \"$td/script.sh\"\n"
    "\tchmod +x \"$td/script.sh\"\n"
    "\tpdrive --prog /bin/sh --rc \"$td/rc\" --ready READY_MARKER --timeout 5 -- \"$td/script.sh\"\n"
    "\tr=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\t[ \"$r\" = \"0\" ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$r, expected 0 (ready should wait then child exits)\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_ready_waits_for_marker \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_ready_waits_for_marker_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_ready_waits_for_marker", case_script);
}

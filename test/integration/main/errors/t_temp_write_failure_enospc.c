/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_temp_write_failure_enospc() {\n"
    "\ttd=$1\n"
    "\tpython3 - \"$PROG\" \"$td\" <<'PYEOF'\n"
    "import os, signal, resource, sys\n"
    "prog, td = sys.argv[1], sys.argv[2]\n"
    "with open(td + \"/f\", \"w\") as f:\n"
    "    f.write(\"x\" * 2000 + \"\\n\")\n"
    "signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n"
    "resource.setrlimit(resource.RLIMIT_FSIZE, (512, 512))\n"
    "errlog = os.open(td + \"/errlog\", os.O_WRONLY | os.O_CREAT | os.O_TRUNC)\n"
    "os.dup2(errlog, 2)\n"
    "os.execv(prog, [prog, \"x\", \"y\", \"-i\", td + \"/f\"])\n"
    "PYEOF\n"
    "\trc=$?\n"
    "\t[ \"$rc\" -ne 0 ] && grep -q 'temp file' \"$td/errlog\" && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc errlog=[$(cat \"$td/errlog\" 2>/dev/null)]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_temp_write_failure_enospc \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_temp_write_failure_enospc_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_temp_write_failure_enospc", case_script);
}

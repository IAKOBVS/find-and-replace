/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_closed_stdout_pipe() {\n"
    "\ttd=$1\n"
    "\tpython3 - \"$PROG\" \"$td\" 2>/dev/null <<'PYEOF'\n"
    "import os, signal, sys\n"
    "prog, td = sys.argv[1], sys.argv[2]\n"
    "with open(td + \"/in\", \"w\") as f:\n"
    "    f.write(\"x\" * 100000 + \"\\n\")\n"
    "signal.signal(signal.SIGPIPE, signal.SIG_IGN)\n"
    "fin = os.open(td + \"/in\", os.O_RDONLY)\n"
    "os.dup2(fin, 0)\n"
    "r, w = os.pipe()\n"
    "os.close(r)\n"
    "os.dup2(w, 1)\n"
    "os.close(w)\n"
    "os.execv(prog, [prog, \"x\", \"y\"])\n"
    "PYEOF\n"
    "\trc=$?\n"
    "\t[ \"$rc\" -ne 0 ] && echo PASS > \"$td/result\" || echo \"FAIL: closed stdout pipe should error (rc=$rc)\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_closed_stdout_pipe \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_closed_stdout_pipe_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_closed_stdout_pipe", case_script);
}

/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_backup_write_failure_enospc() {\n"
    "\ttd=$1\n"
    "\tpython3 - \"$PROG\" \"$td\" <<'PYEOF'\n"
    "import os, signal, resource, sys\n"
    "prog, td = sys.argv[1], sys.argv[2]\n"
    "orig = b\"x\" * 2000 + b\"\\n\"\n"
    "with open(td + \"/f\", \"wb\") as f:\n"
    "    f.write(orig)\n"
    "signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n"
    "resource.setrlimit(resource.RLIMIT_FSIZE, (512, 512))\n"
    "errlog = os.open(td + \"/errlog\", os.O_WRONLY | os.O_CREAT | os.O_TRUNC)\n"
    "os.dup2(errlog, 2)\n"
    "pid = os.fork()\n"
    "if pid == 0:\n"
    "    os.execv(prog, [prog, \"x\", \"y\", \"-i.bak\", td + \"/f\"])\n"
    "_, status = os.waitpid(pid, 0)\n"
    "rc = os.waitstatus_to_exitcode(status)\n"
    "with open(td + \"/f\", \"rb\") as f:\n"
    "    restored = f.read() == orig\n"
    "backup_gone = not os.path.exists(td + \"/f.bak\")\n"
    "if rc == 0:\n"
    "    sys.exit(1)\n"
    "if not restored:\n"
    "    sys.exit(2)\n"
    "if not backup_gone:\n"
    "    sys.exit(3)\n"
    "PYEOF\n"
    "\trc=$?\n"
    "\tcase $rc in\n"
    "\t0) echo PASS > \"$td/result\" ;;\n"
    "\t1) echo \"FAIL: backup write failure should exit nonzero\" > \"$td/result\" ;;\n"
    "\t2) echo \"FAIL: original content not restored after backup write failure\" > \"$td/result\" ;;\n"
    "\t3) echo \"FAIL: backup file left behind after backup write failure\" > \"$td/result\" ;;\n"
    "\t*) echo \"FAIL: unexpected result ($rc)\" > \"$td/result\" ;;\n"
    "\tesac\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_backup_write_failure_enospc \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_backup_write_failure_enospc_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_backup_write_failure_enospc", case_script);
}

/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "# Unit tests: fake /proc/meminfo via LD_PRELOAD to exercise get_free_ram_size\n"
    "# branches (open/read failure, MemAvailable parsing, edge-case parsing) and\n"
    "# the pass-2 disk re-read when a file's content is not cached.\n"
    "\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "SHIM=\"$td_root/fake_meminfo.so\"\n"
    "cc -shared -fPIC -O2 -o \"$SHIM\" \"$PROG_DIR/test/support/fake_meminfo.c\" -ldl 2>/dev/null || {\n"
    "\techo \"FAIL: could not compile fake_meminfo shim\" > \"$td_root/shim.result\"\n"
    "\techo \"FAIL: could not compile fake_meminfo shim\"\n"
    "\texit 1\n"
    "}\n"
    "\n"
    "# Run the tool non-interactively through the -c confirm pass with fake meminfo.\n"
    "# $1 = find, $2 = replace, $3 = file path; env: FAKE_MEMINFO / FAKE_MEMINFO_*_FAIL\n"
    "run_confirm() {\n"
    "\tfind_=\"$1\"; rplc_=\"$2\"; f_=\"$3\"\n"
    "\tprintf 'y\\n' | LD_PRELOAD=\"$SHIM\" \"$PROG\" \"$find_\" \"$rplc_\" -c -i \"$f_\" > /dev/null 2>&1\n"
    "}\n"
    "\n"
    "t_meminfo_edge_parsing() {\n"
    "\ttd=$1\n"
    "\tprintf 'hello world\\n' > \"$td/f\"\n"
    "\t# Leading/trailing spaces in key and value, blank line, no-colon line,\n"
    "\t# no trailing newline on the last line (procfs lines 19-21/28/33/35/41-42).\n"
    "\tFAKE_MEMINFO=\"  MemTotal :  100000 \n"
    "\n"
    "NoColonLine\n"
    "MemAvailable:  300000  \" run_confirm hello goodbye \"$td/f\"\n"
    "\tif [ \"$(cat \"$td/f\")\" = 'goodbye world' ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: replacement did not happen with edge meminfo (got [$(cat \"$td/f\")])\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_meminfo_edge_parsing \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_meminfo_edge_parsing_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_meminfo_edge_parsing", case_script);
}

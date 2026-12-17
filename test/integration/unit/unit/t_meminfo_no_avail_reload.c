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
    "t_meminfo_no_avail_reload() {\n"
    "\ttd=$1\n"
    "\tprintf 'hello world\\n' > \"$td/f\"\n"
    "\t# No MemAvailable: free_ram stays 0, cache_max becomes 0, so the content\n"
    "\t# is not cached and pass 2 must re-read the file from disk (main.c).\n"
    "\tFAKE_MEMINFO=\"MemTotal:   1000000 kB\n"
    "MemFree:    50000 kB\n"
    "\" run_confirm hello goodbye \"$td/f\"\n"
    "\tif [ \"$(cat \"$td/f\")\" = 'goodbye world' ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: re-read replacement did not happen (got [$(cat \"$td/f\")])\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_meminfo_no_avail_reload \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_meminfo_no_avail_reload_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_meminfo_no_avail_reload", case_script);
}

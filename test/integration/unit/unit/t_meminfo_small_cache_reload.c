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
    "t_meminfo_small_cache_reload() {\n"
    "\ttd=$1\n"
    "\ti=0; : > \"$td/f\"\n"
    "\twhile [ $i -lt 20000 ]; do printf 'aaaaaaaaaaaaaaaaa\\n' >> \"$td/f\"; i=$((i + 1)); done\n"
    "\tprintf 'hello world\\n' >> \"$td/f\"\n"
    "\t# 200 kB file, 100 kB cache_max: content not cached, pass 2 re-reads disk.\n"
    "\tFAKE_MEMINFO=\"MemAvailable: 100 kB\n"
    "\" run_confirm hello goodbye \"$td/f\"\n"
    "\tif [ \"$(grep -c '^goodbye world$' \"$td/f\")\" -eq 1 ] && [ \"$(grep -c '^hello world$' \"$td/f\")\" -eq 0 ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: small-cache re-read replacement did not happen\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_meminfo_small_cache_reload \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_meminfo_small_cache_reload_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_meminfo_small_cache_reload", case_script);
}

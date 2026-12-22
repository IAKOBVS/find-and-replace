/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_inplace_preserves_mode() {\n"
    "\ttd=$1; printf 'hello world\\n' > \"$td/f\"\n"
    "\tchmod 0644 \"$td/f\"\n"
    "\tchmod g+s \"$td/f\" 2>/dev/null || true\n"
    "\tbefore=$(stat -c '%a' \"$td/f\")\n"
    "\t\"$PROG\" hello hi -i \"$td/f\" > /dev/null 2>&1\n"
    "\tafter=$(stat -c '%a' \"$td/f\")\n"
    "\tif [ \"$before\" = \"$after\" ] && [ \"$(cat \"$td/f\")\" = 'hi world' ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: mode before=$before after=$after content=[$(cat \"$td/f\")]\" > \"$td/result\"\n"
    "\t\treturn\n"
    "\tfi\n"
    "\tprintf 'hello world\\n' > \"$td/f\"\n"
    "\tchmod 4755 \"$td/f\" 2>/dev/null || true\n"
    "\tbefore=$(stat -c '%a' \"$td/f\")\n"
    "\t\"$PROG\" hello hi -i.bak \"$td/f\" > /dev/null 2>&1\n"
    "\tafter=$(stat -c '%a' \"$td/f\")\n"
    "\tif [ \"$before\" != \"$after\" ] || [ \"$(cat \"$td/f\")\" != 'hi world' ]; then\n"
    "\t\techo \"FAIL: backup mode before=$before after=$after content=[$(cat \"$td/f\")]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_inplace_preserves_mode \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_inplace_preserves_mode_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_inplace_preserves_mode", case_script);
}

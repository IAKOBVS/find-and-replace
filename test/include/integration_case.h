/* SPDX-License-Identifier: MIT */

#ifndef FAR_INTEGRATION_CASE_H
#define FAR_INTEGRATION_CASE_H

#define FAR_TEST_PATH_MAX 4096

#define FAR_CASE_ROOT                                                         \
	"PROG_DIR=${PROG_DIR:-${FAR_TEST_ROOT:?FAR_TEST_ROOT not set}}\n"

#define FAR_CASE_PTY_DRIVER                                                    \
	"PDRV=${PDRV:-${FAR_PTY_DRIVE:?FAR_PTY_DRIVE not set}}\n"

#define FAR_CASE_PTY_DRIVER_SELFTEST                                           \
	"SELFTEST=${SELFTEST:-${FAR_PTY_DRIVE_SELFTEST:?FAR_PTY_DRIVE_SELFTEST not set}}\n"

#define FAR_CASE_PIPELINE_BIN                                                  \
	"TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-${FAR_PIPELINE_BIN_DIR:?FAR_PIPELINE_BIN_DIR not set}}\n"

typedef int (*far_case_fn_ty)(int, char **);

typedef struct {
	const char *name;
	const char *suite;
	far_case_fn_ty fn;
} far_case_entry_ty;

extern const char *far_integration_root;
extern int integration_failures;
extern int integration_argc;
extern char **integration_argv;
extern const far_case_entry_ty far_cases[];

int far_shell_case(const char *name, const char *script);
int far_run_cases(const char *suite, int argc, char **argv);

#endif

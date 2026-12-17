/* SPDX-License-Identifier: MIT */

#ifndef FAR_INTEGRATION_CASE_H
#define FAR_INTEGRATION_CASE_H

#define FAR_TEST_PATH_MAX 4096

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

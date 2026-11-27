# SPDX-License-Identifier: MIT
# find-and-replace build system.
#
# Default target compiles the tool against the globally-installed jstring
# (/usr/local/include + /usr/local/lib). Objects and dependency files (.d) are
# emitted into BUILD_DIR (current dir by default). Dependencies are tracked
# automatically via -MMD/-MP, so any header change triggers exactly the
# translation units that include it.
#
# Usage:
#   make                 # build find-and-replace (objects + binary in BUILD_DIR)
#   make COVERAGE=1      # build with --coverage (-.gcno) for gcov analysis
#   make BUILD_DIR=/out  # place objects/binary elsewhere
#   make tests           # build the pty_drive C driver + its unit-test harness
#   make clean           # remove objects, deps, and binary
#   make install         # copy binary to $(PREFIX)/bin (default $(HOME)/.local/bin)

PROG       := find-and-replace
PREFIX     ?= $(HOME)/.local/bin

BUILD_DIR  ?= .
FZ         ?= 250
SRC_DIR    := src
INCLUDE_DIR := include
SRCS       := $(SRC_DIR)/main.c $(SRC_DIR)/io.c $(SRC_DIR)/traverse.c $(SRC_DIR)/process.c $(SRC_DIR)/terminal.c $(SRC_DIR)/vim.c $(SRC_DIR)/procfs.c $(SRC_DIR)/grep_worker.c $(SRC_DIR)/spsc.c $(SRC_DIR)/spmc.c $(SRC_DIR)/pipeline.c $(SRC_DIR)/ui.c
OBJS       := $(SRCS:$(SRC_DIR)/%.c=$(BUILD_DIR)/%.o)
DEPS       := $(OBJS:.o=.d)

PDRV_SRC     := tests/pty_drive.c
PDRV         := tests/pty_drive
PDRV_TEST_SRC := tests/test_pty_drive.c
PDRV_TEST    := tests/test_pty_drive
TEST_BIN_DIR ?= tests/pipeline
SPSC_TEST_SRC := tests/pipeline/spsc_unit.c
SPSC_TEST    := $(TEST_BIN_DIR)/spsc_unit
SPMC_TEST_SRC := tests/pipeline/spmc_unit.c
SPMC_TEST    := $(TEST_BIN_DIR)/spmc_unit
PIPE_TEST_SRC := tests/pipeline/pipeline_unit.c
PIPE_TEST    := $(TEST_BIN_DIR)/pipeline_unit
TSAN_STRESS_SRC := tests/pipeline/tsan_stress.c
TSAN_STRESS    := $(TEST_BIN_DIR)/tsan_stress

CC         ?= cc
CCACHE     := $(shell command -v ccache 2>/dev/null)
CC_COMPILE := $(if $(CCACHE),$(CCACHE) $(CC),$(CC))
JSTRING_INC := /usr/local/include
JSTRING_LIB := /usr/local/lib

OPT        ?= -O2 -march=native
WARN       := -Wpedantic -pedantic -Wall -Wextra -Wuninitialized -Wshadow \
             -Warray-bounds -Wnull-dereference -Wformat -Wunused -Wwrite-strings

CFLAGS     := -I$(INCLUDE_DIR) -I$(JSTRING_INC) $(OPT) $(WARN) -pthread $(EXTRA_CFLAGS)
LDFLAGS    := -L$(JSTRING_LIB) -pthread
LDLIBS     := -ljstr

ifeq ($(COVERAGE),1)
CFLAGS     += -O0 --coverage
LDFLAGS    += --coverage
endif

ifeq ($(TSAN),1)
CFLAGS     += -fsanitize=thread -g -DFAR_USE_PTHREAD=1
LDFLAGS    += -fsanitize=thread
endif

.DEFAULT_GOAL := compile

compile: $(BUILD_DIR)/$(PROG) $(PDRV) $(PDRV_TEST) $(SPSC_TEST) $(SPMC_TEST) $(PIPE_TEST) $(TSAN_STRESS)

$(BUILD_DIR)/$(PROG): $(OBJS)
	$(CC) $(OBJS) -o $@ $(LDFLAGS) $(LDLIBS)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC_COMPILE) $(CFLAGS) -MMD -MP -c $(abspath $<) -o $@

$(PDRV): $(PDRV_SRC)
	$(CC_COMPILE) $(WARN) -O2 $< -o $@

$(PDRV_TEST): $(PDRV_TEST_SRC)
	$(CC_COMPILE) $(WARN) -O2 $< -o $@

$(SPSC_TEST): $(SPSC_TEST_SRC) $(BUILD_DIR)/spsc.o $(INCLUDE_DIR)/spsc.h
	@mkdir -p $(dir $@)
	$(CC_COMPILE) $(CFLAGS) $(SPSC_TEST_SRC) $(BUILD_DIR)/spsc.o -o $@ $(LDFLAGS)

$(SPMC_TEST): $(SPMC_TEST_SRC) $(BUILD_DIR)/spmc.o $(BUILD_DIR)/spsc.o $(INCLUDE_DIR)/spmc.h $(INCLUDE_DIR)/spsc.h
	@mkdir -p $(dir $@)
	$(CC_COMPILE) $(CFLAGS) $(SPMC_TEST_SRC) $(BUILD_DIR)/spmc.o $(BUILD_DIR)/spsc.o -o $@ $(LDFLAGS)

$(PIPE_TEST): $(PIPE_TEST_SRC) $(filter-out $(BUILD_DIR)/main.o,$(OBJS))
	@mkdir -p $(dir $@)
	$(CC_COMPILE) $(CFLAGS) $(PIPE_TEST_SRC) $(filter-out $(BUILD_DIR)/main.o,$(OBJS)) -o $@ $(LDFLAGS) $(LDLIBS)

$(TSAN_STRESS): $(TSAN_STRESS_SRC) $(filter-out $(BUILD_DIR)/main.o,$(OBJS))
	@mkdir -p $(dir $@)
	$(CC_COMPILE) $(CFLAGS) $(TSAN_STRESS_SRC) $(filter-out $(BUILD_DIR)/main.o,$(OBJS)) -o $@ $(LDFLAGS) $(LDLIBS)

compile-commands:
	./generate-compile-commands

doc-check:
	python3 docs/spec_check.py
	doxygen docs/Doxyfile

tests: $(PDRV) $(PDRV_TEST) $(SPSC_TEST) $(SPMC_TEST) $(PIPE_TEST) $(TSAN_STRESS)

# Compile and run the generated per-function unit tests.
unit: compile
	./tests/unit/run.sh

# Run the full deterministic suite, then fuzz with $(FZ) iterations (default 250).
test: compile
	./tests/run.sh
	./tests/fuzz.sh $(FZ)

-include $(DEPS)

install: compile
	@mkdir -p $(PREFIX)
	cp $(BUILD_DIR)/$(PROG) $(PREFIX)/$(PROG)
	@echo "Installed $(PROG) to $(PREFIX)/$(PROG)"

clean:
	rm -f $(OBJS) $(DEPS) $(BUILD_DIR)/$(PROG) $(PDRV) $(PDRV_TEST) $(SPSC_TEST) $(SPMC_TEST) $(PIPE_TEST) $(TSAN_STRESS)

.PHONY: compile install clean tests test unit compile-commands doc-check
.DEFAULT_GOAL := compile
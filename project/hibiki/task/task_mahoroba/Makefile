# required variables:
# WORK_DIR, build workflow dir
# SRC_DIR, project src dir, usually ../../src
# TOOL_DIR, external tool dir, usually ../../tool

# optional variables
# BASE_DIR, project basedir
# GAME_EXEC, use which command to launch game
# GAME_FILE, origin game package path
# GAME_DIR, game dir for testing

# usage:
# in linux, "source ./_env.sh && make -s 2>&1 | tee ${WORK_DIR}/last_build.txt"
# in windows, "msys2_shell -here -no-start -defterm -full-path" to activate, then "source ./_env.sh"

# _env.sh example:
# if [ -n "$(uname -a | grep Msys)" ]; then
#     export BASE_DIR=/d/path/to/Mahoroba
#     export GAME_EXEC=start
# else
#     export LOCPATH=~/.wine/locale
#     if ! [ -d $LOCPATH/zh_CN.UTF-8 ]; then
#         mkdir -p $LOCPATH
#         localedef -f UTF-8 -i zh_CN $LOCPATH/zh_CN.UTF-8
#     fi
#     export BASE_DIR=~/path/to/Mahoroba
#     export GAME_EXEC=LOCPATH=$LOCPATH\ LANG=zh_CN.UTF-8\ wine
#     # export GAME_EXEC=wine
# fi

# source activate.sh

SHELL := /bin/bash

all:
	@echo build mahoXroba chspatch
	@make build_1fot
	@make build_2ks
	@make build_3patch
	@make build_3dat
	@make build_4dll
	@make build_4exe

open:
	@if [ -n "$(uname -a | grep Msys)" ]; then \
		start explorer $(BASE_DIR); \
	else \
		bash -c "nemo $(BASE_DIR) &"; \
	fi

init_gamedir init_workdir:
	@./init.sh $@

build_1fot build_2ks build_3patch build_3dat build_4dll build_4exe: init_workdir
	@./build.sh $@

release_patch:
	@./build.sh $@

run:
	@cd $(GAME_DIR);$(GAME_EXEC) mahoXroba_chs.exe

# vscode launch.json config
# can not pause while running, can only set breakpoint on pause or before launch
# "name": "linux sorairo",
# "type": "cppdbg",
# "request": "launch",
# "program": "sorairo_chs.exe",
# "args": [],
# "cwd": "~/Downloads/Sorairo/vndb-v1914_rebuild/",
# "stopAtEntry": false,
# "environment": [],
# "MIMode": "gdb",
# "miDebuggerPath": "/usr/bin/i686-w64-mingw32-gdb",
# "miDebuggerServerAddress": "localhost:1234",
run_gdbserver:
	@cd $(GAME_DIR); LOCPATH=~/.wine/locale LANG=zh_CN.UTF-8 \
		wine Z:/usr/share/win32/gdbserver.exe localhost:1234 mahoXroba_chs.exe

send: init_gamedir
	@cp -rf $(WORK_DIR)/5.result/* $(GAME_DIR)

test:
	@make send
	@make run

clean:
	@rm -rf ${WORK_DIR}/4.post/*
	@rm -rf ${WORK_DIR}/5.result/*
	@rm -rf ${WORK_DIR}/*.7z

.PHONY: all release_patch run send test clean \
	init_gamedir init_workdir \
	build_1fot build_2ks build_3patch build_3dat build_4dll build_4exe
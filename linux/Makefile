# Linux i386 build for ins_utilities
#
# Requires the local hl2sdk-episode1 tree and a 32-bit-capable g++ toolchain.
CC := g++
SDK ?= ../../../hl2sdk-episode1/hl2sdk-episode1
SRC := ../source/src
BUILD := build
OUT := ../ins_utilities_i486.so

BUILD_TIME ?= $(shell LC_ALL=C date -u '+%b %d %Y %H:%M:%S')
VERSION_NUM ?=
VERSION_SUFFIX ?=
ARCH := -m32 -mtune=i686 -march=pentium3 -mmmx -O2
DEFS := -D_LINUX -DARCH=i486 -DNDEBUG -DBUILD_TIMESTAMP="\"$(BUILD_TIME)\""
ifneq ($(strip $(VERSION_NUM)),)
DEFS += -DINSUTIL_VERSION_NUM="\"$(VERSION_NUM)\""
endif
ifneq ($(strip $(VERSION_SUFFIX)),)
DEFS += -DINSUTIL_VERSION_SUFFIX="\"$(VERSION_SUFFIX)\""
endif
DEFS += -Dstricmp=strcasecmp -D_stricmp=strcasecmp -D_strnicmp=strncasecmp -Dstrnicmp=strncasecmp
DEFS += -Dstrcmpi=strcasecmp -D_vsnprintf=vsnprintf -D_snprintf=snprintf
DEFS += -D_strdup=strdup -D_alloca=alloca
WARN := -w -fno-strict-aliasing
INC := -I$(SRC)
INC += -I$(SDK)/public -I$(SDK)/public/tier0 -I$(SDK)/public/tier1 -I$(SDK)/public/dlls -I$(SDK)/dlls
INC += -I$(SDK)/public/engine -I$(SDK)/public/vstdlib -I$(SDK)/public/mathlib
INC += -I$(SDK)/game_shared -I$(SDK)/tier1
CFLAGS := $(ARCH) $(DEFS) $(WARN) $(INC) -fPIC

OBJS := $(BUILD)/sdk_glue.o $(BUILD)/cfgvar.o $(BUILD)/voice_fix.o $(BUILD)/vehicle_exit_fix.o $(BUILD)/edict_guard.o $(BUILD)/ins_utilities.o $(BUILD)/convar.o

all: $(OUT)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: $(SRC)/%.cpp | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/convar.o: $(SDK)/tier1/convar.cpp | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT): $(OBJS)
	# -Wl,--no-undefined turns a missing object file into a hard link error.
	# Without it `-shared` happily emits a plugin with unresolved symbols,
	# which then fails at runtime instead of at build time.
	$(CC) -m32 -shared -Wl,--no-undefined -o $@ $(OBJS) -L$(SDK)/linux_sdk -l:tier0_i486.so -l:vstdlib_i486.so -lm -ldl

clean:
	rm -rf $(BUILD) $(OUT)

.PHONY: all clean

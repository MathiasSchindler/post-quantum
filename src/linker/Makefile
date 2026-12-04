CC := clang
BUILD ?= ../../.build/macos-arm64/linker
GREENFIELD := greenfield
NEWOS := newos

NEWOS_SOURCES := $(NEWOS)/src/tools/linker.c $(wildcard $(NEWOS)/src/compiler/linker*.c) \
	$(NEWOS)/src/shared/crypto/sha256.c $(NEWOS)/src/shared/compression/lzss.c \
	$(addprefix $(NEWOS)/src/shared/runtime/,memory.c string.c parse.c io.c) \
	$(addprefix $(NEWOS)/src/shared/,tool_cli.c tool_path.c tool_text.c tool_json.c tool_terminal.c) \
	$(addprefix $(NEWOS)/src/platform/posix/,fs.c process.c identity.c)
NEWOS_HEADERS := $(shell find $(NEWOS) -type f \( -name '*.h' -o -name '*.inc' \))
GREENFIELD_HEADERS := $(wildcard $(GREENFIELD)/src/shared/*.h $(GREENFIELD)/src/linker/*.h)
GREENFIELD_NAMES := linker sha256 base memory os_macos arch
OBJECTS := $(addprefix $(BUILD)/,$(addsuffix .o,$(GREENFIELD_NAMES)))
SEED_OBJECTS := $(addprefix $(BUILD)/seed-obj/,$(addsuffix .o,$(GREENFIELD_NAMES)))

HOST_FLAGS := -std=c11 -O2 -Wall -Wextra -Wpedantic -ffunction-sections -fdata-sections \
	-I$(NEWOS)/src/compiler -I$(NEWOS)/src/platform/posix -I$(NEWOS)/src/platform/common \
	-idirafter $(NEWOS)/src/shared -DCOMPILER_LINKER_ENABLE_REPORTING=1
FLAGS := --target=arm64-apple-macos14 -march=armv8.1-a -mno-outline-atomics -ffixed-x18 \
	-mbranch-protection=standard -O2 -std=c11 -ffreestanding -fno-builtin -fPIE \
	-fvisibility=hidden -fno-common -ffunction-sections -fdata-sections \
	-fno-unwind-tables -fno-asynchronous-unwind-tables \
	-fstack-protector-strong -mstack-protector-guard=global \
	-Wall -Wextra -Werror -Wconversion -Wshadow -Wstrict-prototypes \
	-Wvla -Wframe-larger-than=32768 -MMD -MP -I$(GREENFIELD)/src/shared

.PHONY: all
.DELETE_ON_ERROR:
all: $(BUILD)/linker

$(BUILD) $(BUILD)/seed-obj:
	mkdir -p "$@"

$(BUILD)/newos-linker: $(NEWOS_SOURCES) $(NEWOS_HEADERS) Makefile | $(BUILD)
	$(CC) $(HOST_FLAGS) $(NEWOS_SOURCES) -Wl,-dead_strip -o "$@"

define greenfield_objects
$(1)/linker.o: $(GREENFIELD)/src/linker/linker.c $(GREENFIELD_HEADERS) Makefile | $(1)
	$(CC) $(FLAGS) $(2) -c $$< -o $$@
$(1)/sha256.o: $(GREENFIELD)/src/linker/sha256.c $(GREENFIELD_HEADERS) Makefile | $(1)
	$(CC) $(FLAGS) $(2) -c $$< -o $$@
$(1)/%.o: $(GREENFIELD)/src/shared/%.c $(GREENFIELD_HEADERS) Makefile | $(1)
	$(CC) $(FLAGS) $(2) -c $$< -o $$@
$(1)/arch.o: $(GREENFIELD)/src/shared/arch_macos.S Makefile | $(1)
	$(CC) --target=arm64-apple-macos14 -c $$< -o $$@
endef
$(eval $(call greenfield_objects,$(BUILD),))
$(eval $(call greenfield_objects,$(BUILD)/seed-obj,-fno-stack-protector))

$(BUILD)/linker.seed: $(SEED_OBJECTS) $(BUILD)/newos-linker
	$(BUILD)/newos-linker --target=mach-o-arm64 --macho-compact -o "$@" $(SEED_OBJECTS)

$(BUILD)/linker: $(OBJECTS) $(BUILD)/linker.seed
	$(BUILD)/linker.seed -o "$@.stage1" $(OBJECTS)
	"$@.stage1" -o "$@" $(OBJECTS)
	rm -f "$@.stage1"

-include $(OBJECTS:.o=.d) $(SEED_OBJECTS:.o=.d)

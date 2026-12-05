CC := clang
BUILD ?= ../../.build/macos-arm64/linker
GREENFIELD := greenfield

GREENFIELD_HEADERS := $(wildcard $(GREENFIELD)/src/shared/*.h $(GREENFIELD)/src/linker/*.h)
GREENFIELD_NAMES := linker sha256 base memory os_macos arch
OBJECTS := $(addprefix $(BUILD)/,$(addsuffix .o,$(GREENFIELD_NAMES)))
SEED_OBJECTS := $(addprefix $(BUILD)/seed-obj/,$(addsuffix .o,$(GREENFIELD_NAMES)))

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

# The seed is linked once by the host system linker; dyld starts it through
# LC_MAIN, whose argc/argv registers match Greenfield's __start.
$(BUILD)/linker.seed: $(SEED_OBJECTS)
	$(CC) --target=arm64-apple-macos14 -nostdlib -Wl,-e,__start -Wl,-dead_strip \
		-o "$@" $(SEED_OBJECTS) -lSystem

$(BUILD)/linker: $(OBJECTS) $(BUILD)/linker.seed
	$(BUILD)/linker.seed -o "$@.stage1" $(OBJECTS)
	"$@.stage1" -o "$@" $(OBJECTS)
	rm -f "$@.stage1"

-include $(OBJECTS:.o=.d) $(SEED_OBJECTS:.o=.d)

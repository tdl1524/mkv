MKV_CORE_DIR ?= ../src

CC ?= gcc

CFLAGS ?= -O2 -fPIC \
          -I$(MKV_CORE_DIR) \
          -I$(MKV_CORE_DIR)/include

LDFLAGS ?= -shared

# Các file nguồn trong src
SRC = $(MKV_CORE_DIR)/mkv_ccm.c \
      $(MKV_CORE_DIR)/mkv_core.c

# Các file C của MKV Core
MKV_CORE_SRC = $(filter-out $(SRC),$(wildcard $(MKV_CORE_DIR)/*.c))

all: libmkv_ccm.so

libmkv_ccm.so: $(SRC) $(MKV_CORE_SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRC) $(MKV_CORE_SRC)

clean:
	rm -f libmkv_ccm.so

.PHONY: all clean


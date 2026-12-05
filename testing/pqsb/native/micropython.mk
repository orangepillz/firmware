# Research probe only; absent from ordinary builds and wallet flows.
ifeq ($(PQSB_FEASIBILITY),1)
PQSB_PROBE_DIR := $(USERMOD_DIR)
PQSB_CIFRA_DIR := $(realpath $(PQSB_PROBE_DIR)/../../../external/libngu/libs/cifra/src)
CFLAGS_USERMOD += -I$(PQSB_PROBE_DIR) -I$(PQSB_CIFRA_DIR) -I$(PQSB_CIFRA_DIR)/ext
SRC_USERMOD += $(PQSB_PROBE_DIR)/predicate.c $(PQSB_PROBE_DIR)/module.c
endif

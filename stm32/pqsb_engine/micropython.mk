# Native engine is Q-only on hardware; unix builds exercise the same implementation.
PQSB_ENGINE_ENABLED := 0
ifeq ($(BOARD),COLDCARD_Q1)
PQSB_ENGINE_ENABLED := 1
endif
ifndef BOARD
PQSB_ENGINE_ENABLED := 1
endif
ifeq ($(PQSB_ENGINE_ENABLED),1)
PQSB_ENGINE_DIR := $(USERMOD_DIR)
# USERMOD_DIR is external/c-modules/pqsb-engine; resolve via canonical source.
PQSB_ENGINE_ROOT := $(realpath $(PQSB_ENGINE_DIR)/../..)
PQSB_ENGINE_NGU := $(PQSB_ENGINE_ROOT)/external/libngu/ngu
PQSB_ENGINE_CIFRA := $(PQSB_ENGINE_ROOT)/external/libngu/libs/cifra/src
CFLAGS_USERMOD += -I$(PQSB_ENGINE_DIR) -I$(PQSB_ENGINE_NGU) -I$(PQSB_ENGINE_ROOT)/external/libngu/libs -I$(PQSB_ENGINE_CIFRA) -I$(PQSB_ENGINE_CIFRA)/ext
SRC_USERMOD += $(PQSB_ENGINE_DIR)/arithmetic.c $(PQSB_ENGINE_DIR)/engine.c $(PQSB_ENGINE_DIR)/module.c
endif

# Fixed-address raw journal is available only on Q, never other boards/simulator.
ifeq ($(BOARD),COLDCARD_Q1)
PQSB_JOURNAL_DIR := $(USERMOD_DIR)
SRC_USERMOD += $(PQSB_JOURNAL_DIR)/module.c
CFLAGS_USERMOD += -DPQSB_JOURNAL_Q_ONLY=1
endif

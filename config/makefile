-include $(STAGINGDIR)/components.config
include ../makefile.inc

# TARGETS
SRCDIR = ./
SOURCES = $(wildcard $(SRCDIR)/*.m4)
TARGETS = $(SOURCES:.m4=)

# targets
all: $(TARGETS)

%.firewall: %.firewall.m4
	m4 -D NOT_OFFLOAD_MARK=$(CONFIG_SAH_AMX_PACKET_INTERCEPTION_NOT_OFFLOAD_MARK) -D TCP_RESET_MARK=$(CONFIG_SAH_AMX_PACKET_INTERCEPTION_TCPRESET_MARK) -D SKIPLOG_SUPPORT=$(CONFIG_SAH_AMX_PACKET_INTERCEPTION_SUPPORT_SKIPLOG) $< > $@

clean:
	rm -rf ./*.firewall

.PHONY: all clean
